# SPDX-License-Identifier: GPL-3.0-or-later
"""Load, verify and summarise a ledger (SPEC.md sections 6 and 7)."""

from __future__ import annotations

import hashlib
import os
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from . import entry as E
from . import sshkeys


@dataclass
class Result:
    path: Path
    entry: E.Entry | None
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def find_entries(ledger_root: Path) -> list[Path]:
    base = ledger_root / "ledger"
    if not base.is_dir():
        return []
    return sorted(p for p in base.rglob("*") if p.is_file())


def verify_file(path: Path, ledger_root: Path, signers: list[sshkeys.Signer], allowed_signers: Path) -> Result:
    """Run SPEC.md section 6 checks 1 to 4 on one entry file. (Check 5, the signed commit and
    approved pull request, is enforced by the repository's rules, not by this tool.)"""
    if path.suffix != ".entry":
        return Result(path, None, ["only .entry files may be stored under ledger/"])
    try:
        ent = E.parse(path.read_bytes(), source=path)
    except E.EntryError as exc:
        return Result(path, None, [str(exc)])

    problems = E.check_location(ent, ledger_root) + E.check_values(ent)

    reviewer = ent["reviewer"]
    keys = [s for s in signers if s.principal == reviewer and (not s.namespaces or E.NAMESPACE in s.namespaces)]
    if not keys:
        problems.append(f"reviewer '{reviewer}' is not registered in allowed_signers for {E.NAMESPACE}")
    elif ent["reviewer-key"] not in {s.fingerprint for s in keys}:
        problems.append("reviewer-key does not match any key registered for this reviewer")
    else:
        ok, out = sshkeys.verify(ent.payload, ent.signature, reviewer, allowed_signers)
        if not ok:
            problems.append(f"signature does not verify: {out}")

    return Result(path, ent, problems)


def verify_all(ledger_root: Path, allowed_signers: Path, paths: list[Path] | None = None) -> list[Result]:
    signers = sshkeys.read_allowed_signers(allowed_signers)
    targets = paths if paths is not None else find_entries(ledger_root)
    results = [verify_file(p, ledger_root, signers, allowed_signers) for p in targets]

    # Cross-entry check: a correction must point at an existing entry for the same content.
    by_name = {r.path.name: r for r in results if r.entry}
    all_names = {p.name: p for p in find_entries(ledger_root)}
    for r in results:
        if not r.entry or r.entry["supersedes"] == "none":
            continue
        target = r.entry["supersedes"]
        if target not in all_names:
            r.problems.append(f"supersedes '{target}', which is not in the ledger")
        elif target == r.path.name:
            r.problems.append("an entry cannot supersede itself")
        elif not target.startswith(r.entry.sha256 + "-"):
            r.problems.append("supersedes an entry for different file content")
    return results


# --- Review status (SPEC.md section 7) -------------------------------------------------------

STATUS_ORDER = ["fail", "concern", "reviewed", "scanned", "unreviewed"]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_tree(tree: Path, skip: tuple[str, ...] = (".pc",)) -> dict[str, str]:
    """SHA-256 of every regular file in an unpacked source tree, keyed by SPEC.md 'path'.
    Symbolic links are not followed and are skipped. Top-level directories named in skip are
    skipped too: by default .pc, which quilt leaves behind."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(tree, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not (Path(dirpath) == tree and d in skip))
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file():
                continue
            out[p.relative_to(tree).as_posix()] = sha256_file(p)
    return out


class StatusIndex:
    """Valid, non-superseded entries indexed for status lookups.

    An entry applies to a file of the same package and path, in any version, whose current
    content has the entry's SHA-256 (SPEC.md section 7)."""

    def __init__(self, results: list[Result]):
        valid = [r.entry for r in results if r.ok and r.entry]
        superseded = {e["supersedes"] for e in valid if e["supersedes"] != "none"}
        self.entries = [e for e in valid if e.name not in superseded]
        self.by_key: dict[tuple[str, str, str], list[E.Entry]] = defaultdict(list)
        for e in self.entries:
            self.by_key[(e["package"], e["path"], e.sha256)].append(e)

    def status(self, package: str, path: str, sha: str, _seen: frozenset = frozenset()) -> str:
        entries = self.by_key.get((package, path, sha), [])
        if not entries:
            return "unreviewed"
        verdicts = {e["verdict"] for e in entries}
        if "fail" in verdicts:
            return "fail"
        if "concern" in verdicts:
            return "concern"
        seen = _seen | {sha}
        for e in entries:
            if e["scope"] == "full":
                return "reviewed"
            if e["scope"] == "delta":
                base = e["base-sha256"]
                if base not in seen and self.status(package, path, base, seen) == "reviewed":
                    return "reviewed"
        if all(e["scope"] == "automated" for e in entries):
            return "scanned"
        return "unreviewed"  # e.g. a delta whose base is not reviewed


def package_status(index: StatusIndex, package: str, hashes: dict[str, str]) -> dict[str, str]:
    return {path: index.status(package, path, sha) for path, sha in hashes.items()}

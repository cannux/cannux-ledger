# SPDX-License-Identifier: GPL-3.0-or-later
"""Delta review: what changed between a reviewed version of a package and a new one.

Ledger entries only hold hashes, so the old version's unpacked source tree is needed to show the
actual changes. For each file in the new tree, the delta says whether it can keep its review
(unchanged), needs a delta review against a reviewed base (changed), or needs a full review (new,
or changed from content that was never reviewed)."""

from __future__ import annotations

import difflib
from dataclasses import dataclass
from pathlib import Path

from .ledger import StatusIndex, hash_tree

# Decide whether a file is text by looking at its first bytes.
_SNIFF = 8192


def is_binary(path: Path) -> bool:
    with path.open("rb") as fh:
        head = fh.read(_SNIFF)
    if b"\0" in head:
        return True
    try:
        head.decode("utf-8")
    except UnicodeDecodeError as exc:
        # A multi-byte character cut off at the end of the sample is still text.
        return exc.start < len(head) - 4
    return False


@dataclass
class Change:
    path: str
    kind: str  # unchanged | changed | added | removed
    old_sha: str | None
    new_sha: str | None
    new_status: str  # status of the new content (SPEC.md section 7)
    old_status: str | None  # status of the old content, if any

    @property
    def action(self) -> str:
        """What a reviewer needs to do with this file."""
        if self.kind == "removed":
            return "none (removed)"
        if self.new_status in ("reviewed", "fail", "concern"):
            return f"none ({self.new_status})"
        if self.kind == "changed" and self.old_status == "reviewed":
            return "delta review"
        return "full review"


def compare(index: StatusIndex, package: str, old_tree: Path, new_tree: Path) -> list[Change]:
    old = hash_tree(old_tree)
    new = hash_tree(new_tree)
    changes = []
    for path in sorted(set(old) | set(new)):
        o, n = old.get(path), new.get(path)
        if o and not n:
            kind = "removed"
        elif n and not o:
            kind = "added"
        elif o == n:
            kind = "unchanged"
        else:
            kind = "changed"
        changes.append(Change(
            path=path,
            kind=kind,
            old_sha=o,
            new_sha=n,
            new_status=index.status(package, path, n) if n else "-",
            old_status=index.status(package, path, o) if o else None,
        ))
    return changes


def unified_diff(old_tree: Path, new_tree: Path, path: str, context: int = 3) -> str:
    """A unified diff of one file between the two trees, or a note if either side is binary."""
    a, b = old_tree / path, new_tree / path
    if (a.exists() and is_binary(a)) or (b.exists() and is_binary(b)):
        return f"Binary file {path} changed: review it with a suitable tool.\n"
    old_lines = a.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if a.exists() else []
    new_lines = b.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if b.exists() else []
    diff = difflib.unified_diff(old_lines, new_lines, f"a/{path}", f"b/{path}", n=context)
    out = "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n" for line in diff)
    return out

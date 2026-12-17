# SPDX-License-Identifier: GPL-3.0-or-later
"""cannux-ledger: work with the Cannux audit ledger (SPEC.md, format cannux-ledger/0.1)."""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import sys
from collections import Counter
from pathlib import Path

from . import __version__
from . import entry as E
from . import ledger as L
from . import delta as D
from . import scan as S
from . import sshkeys


def _allowed(args) -> Path:
    return Path(args.allowed_signers) if args.allowed_signers else Path(args.ledger) / "reviewers" / "allowed_signers"


def cmd_hash(args) -> int:
    tree = Path(args.tree)
    if not tree.is_dir():
        print(f"error: {tree} is not a directory", file=sys.stderr)
        return 2
    for path, sha in L.hash_tree(tree).items():
        print(f"{sha}  {path}")
    return 0


def cmd_new(args) -> int:
    ledger_root = Path(args.ledger)
    tree = Path(args.tree)
    target = tree / args.path
    if not target.is_file() or target.is_symlink():
        print(f"error: {target} is not a regular file in the source tree", file=sys.stderr)
        return 2
    sha = L.sha256_file(target)

    key = Path(args.key).expanduser()
    fp = sshkeys.fingerprint(sshkeys.public_key_for(key) if key.suffix != ".pub" else key.read_text())

    notes = Path(args.notes_file).read_text(encoding="utf-8") if args.notes_file else args.notes
    if not notes or not notes.strip():
        print("error: give the review notes with --notes or --notes-file", file=sys.stderr)
        return 2

    base_sha = args.base_sha256
    if args.base_tree:
        if args.scope != "delta":
            print("error: --base-tree is only for --scope delta", file=sys.stderr)
            return 2
        base_file = Path(args.base_tree) / args.path
        if not base_file.is_file() or base_file.is_symlink():
            print(f"error: {base_file} is not a regular file in the base tree", file=sys.stderr)
            return 2
        computed = L.sha256_file(base_file)
        if base_sha and base_sha != computed:
            print("error: --base-sha256 does not match the file in --base-tree", file=sys.stderr)
            return 2
        base_sha = computed

    fields = {
        "format": E.FORMAT,
        "package": args.package,
        "version": args.version,
        "path": args.path,
        "sha256": sha,
        "tier": args.tier,
        "verdict": args.verdict,
        "scope": args.scope,
        "base-sha256": base_sha or "none",
        "reviewer": args.reviewer.lower().lstrip("@"),
        "reviewer-key": fp,
        "date": args.date or _dt.datetime.now(_dt.timezone.utc).date().isoformat(),
        "supersedes": args.supersedes or "none",
    }
    draft = E.Entry(fields=fields, notes=notes)
    problems = E.check_values(draft)
    if problems:
        for p in problems:
            print(f"error: {p}", file=sys.stderr)
        return 2

    payload = E.render_payload(fields, notes)
    n = 1
    while (out := ledger_root / E.entry_relpath(args.package, args.version, sha, fields["reviewer"], n)).exists():
        n += 1

    print(f"Signing review of {args.package} {args.version} {args.path}")
    print(f"  sha256  {sha}\n  verdict {args.verdict} ({args.scope})\n  key     {fp}")
    signature = sshkeys.sign(payload, key)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(E.render_entry(payload, signature))
    print(f"Wrote {out.relative_to(ledger_root)}")

    allowed = _allowed(args)
    if allowed.exists():
        r = L.verify_all(ledger_root, allowed, [out])[0]
        if r.ok:
            print("Verified against allowed_signers.")
        else:
            print("warning: the new entry does not verify yet:", file=sys.stderr)
            for p in r.problems:
                print(f"  - {p}", file=sys.stderr)
    return 0


def cmd_verify(args) -> int:
    ledger_root = Path(args.ledger)
    allowed = _allowed(args)
    if not allowed.exists():
        print(f"error: {allowed} not found", file=sys.stderr)
        return 2
    paths = [Path(p) for p in args.entries] if args.entries else None
    results = L.verify_all(ledger_root, allowed, paths)
    bad = [r for r in results if not r.ok]
    for r in results:
        try:
            rel = r.path.resolve().relative_to(ledger_root.resolve())
        except ValueError:
            rel = r.path
        if r.ok:
            if args.verbose:
                print(f"ok    {rel}")
        else:
            print(f"FAIL  {rel}")
            for p in r.problems:
                print(f"      - {p}")
    print(f"{len(results)} entries checked, {len(results) - len(bad)} valid, {len(bad)} invalid.")
    return 1 if bad else 0


def cmd_status(args) -> int:
    ledger_root = Path(args.ledger)
    allowed = _allowed(args)
    if not allowed.exists():
        print(f"error: {allowed} not found", file=sys.stderr)
        return 2
    results = L.verify_all(ledger_root, allowed)
    invalid = sum(1 for r in results if not r.ok)
    index = L.StatusIndex(results)
    hashes = L.hash_tree(Path(args.tree))
    statuses = L.package_status(index, args.package, hashes)
    counts = Counter(statuses.values())
    total = len(statuses)

    if args.json:
        print(json.dumps({
            "package": args.package,
            "files": total,
            "counts": {s: counts.get(s, 0) for s in L.STATUS_ORDER},
            "reviewed_percent": round(100 * counts.get("reviewed", 0) / total, 1) if total else 0.0,
            "invalid_entries_ignored": invalid,
            "files_status": statuses if args.files else None,
        }, indent=2))
        return 0

    if args.files:
        for path, st in sorted(statuses.items(), key=lambda kv: (L.STATUS_ORDER.index(kv[1]), kv[0])):
            print(f"{st:<11} {path}")
        print()
    print(f"{args.package}: {total} files")
    for s in L.STATUS_ORDER:
        c = counts.get(s, 0)
        pct = 100 * c / total if total else 0
        print(f"  {s:<11} {c:>6}  {pct:5.1f}%")
    if invalid:
        print(f"note: {invalid} invalid ledger entries were ignored (run 'cannux-ledger verify')")
    return 0


def cmd_delta(args) -> int:
    ledger_root = Path(args.ledger)
    allowed = _allowed(args)
    if not allowed.exists():
        print(f"error: {allowed} not found", file=sys.stderr)
        return 2
    old_tree, new_tree = Path(args.base_tree), Path(args.tree)
    for t in (old_tree, new_tree):
        if not t.is_dir():
            print(f"error: {t} is not a directory", file=sys.stderr)
            return 2
    index = L.StatusIndex(L.verify_all(ledger_root, allowed))
    changes = D.compare(index, args.package, old_tree, new_tree)
    if args.path:
        changes = [c for c in changes if c.path == args.path or c.path.startswith(args.path.rstrip("/") + "/")]
    todo = [c for c in changes if c.kind != "unchanged" or not c.action.startswith("none")]

    if args.json:
        print(json.dumps([{**c.__dict__, "action": c.action} for c in changes], indent=2))
        return 0

    kinds = Counter(c.kind for c in changes)
    in_delta = [c for c in changes if c.kind in ("changed", "added")]
    delta_n = sum(1 for c in in_delta if c.action == "delta review")
    full_n = sum(1 for c in in_delta if c.action == "full review")
    kept = sum(1 for c in changes if c.kind == "unchanged" and c.new_status == "reviewed")
    backlog = sum(1 for c in changes if c.kind == "unchanged" and c.action == "full review")
    print(f"{args.package}: {len(changes)} files compared "
          f"({kinds.get('unchanged', 0)} unchanged, {kinds.get('changed', 0)} changed, "
          f"{kinds.get('added', 0)} added, {kinds.get('removed', 0)} removed)")
    print(f"  keep their review (unchanged)        {kept:>6}")
    print(f"  need a delta review                  {delta_n:>6}")
    print(f"  need a full review (changed or new)  {full_n:>6}")
    print(f"  never reviewed and unchanged         {backlog:>6}" + ("" if args.all else "  (list them with --all)"))
    print()
    for c in todo:
        if c.kind == "unchanged" and c.action == "full review" and not args.all:
            continue  # never reviewed and not changed: not part of this delta
        print(f"{c.kind:<9} {c.action:<18} {c.path}")
        if c.action == "delta review":
            print(f"          base-sha256 {c.old_sha}")
    if args.diff:
        print()
        for c in todo:
            if c.kind in ("changed", "added") and c.action in ("delta review", "full review"):
                print(D.unified_diff(old_tree, new_tree, c.path, args.context), end="")
    return 0


def cmd_scan(args) -> int:
    tree = Path(args.tree)
    if not tree.is_dir():
        print(f"error: {tree} is not a directory", file=sys.stderr)
        return 2
    scanners = set(args.only.split(",")) if args.only else set(S.SCANNERS)
    unknown = scanners - set(S.SCANNERS)
    if unknown:
        print(f"error: unknown scanner(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    findings = S.scan_tree(tree, scanners)
    summary = S.summarise(findings)
    if args.json:
        print(json.dumps({"summary": summary, "findings": S.as_dicts(findings)}, indent=2))
    else:
        for f in findings:
            if args.min_severity == "warning" and f.severity != "warning":
                continue
            if args.min_severity == "notice" and f.severity == "info":
                continue
            where = f"{f.path}:{f.line}" if f.line else f.path
            detail = f"  ({f.detail})" if f.detail else ""
            print(f"{f.severity:<7} {f.scanner:<7} {where}  {f.value}{detail}")
        print()
        counts = ", ".join(f"{k} {v}" for k, v in sorted(summary["by_scanner"].items()))
        print(f"Findings by scanner: {counts or 'none'}")
        if summary["url_hosts"]:
            print("URL hosts: " + ", ".join(f"{h} ({n})" for h, n in list(summary["url_hosts"].items())[:20]))
        if summary["opaque_binaries"]:
            print(f"Executable or compressed binaries to inspect: {len(summary['opaque_binaries'])}")
        print("These are leads for a reviewer, not verdicts.")
    if args.fail_on:
        sev = {"notice": ("notice", "warning"), "warning": ("warning",)}[args.fail_on]
        return 1 if any(f.severity in sev for f in findings) else 0
    return 0


def cmd_compare(args) -> int:
    release, upstream = Path(args.release), Path(args.upstream)
    for t in (release, upstream):
        if not t.is_dir():
            print(f"error: {t} is not a directory", file=sys.stderr)
            return 2
    d = S.compare_trees(release, upstream)
    if args.json:
        print(json.dumps(d.__dict__, indent=2))
    else:
        for title, items in (("Only in the release (review these first)", d.only_in_release),
                             ("Different in the release", d.differ),
                             ("Only in upstream", d.only_in_upstream)):
            print(f"{title}: {len(items)}")
            for p in items:
                print(f"  {p}")
    return 1 if (d.only_in_release or d.differ) and args.fail_on_difference else 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="cannux-ledger", description=__doc__)
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__} ({E.FORMAT})")
    sub = ap.add_subparsers(dest="command", required=True)

    def ledger_opts(p):
        p.add_argument("--ledger", default=".", help="path to a cannux-audit checkout (default: current folder)")
        p.add_argument("--allowed-signers", help="default: <ledger>/reviewers/allowed_signers")

    p = sub.add_parser("hash", help="print the SHA-256 of every file in an unpacked source tree")
    p.add_argument("tree", help="unpacked source tree (from dpkg-source -x or dgit)")
    p.set_defaults(func=cmd_hash)

    p = sub.add_parser("new", help="create and sign a ledger entry for one file")
    ledger_opts(p)
    p.add_argument("--tree", required=True, help="unpacked source tree")
    p.add_argument("--package", required=True)
    p.add_argument("--version", dest="version", required=True, help="Debian version, e.g. 1:10.0p1-7")
    p.add_argument("--path", required=True, help="file path within the source tree")
    p.add_argument("--tier", required=True, choices=sorted(E.TIERS))
    p.add_argument("--verdict", required=True, choices=sorted(E.VERDICTS))
    p.add_argument("--scope", required=True, choices=sorted(E.SCOPES))
    p.add_argument("--base-sha256", help="for --scope delta: SHA-256 of the reviewed version compared against")
    p.add_argument("--base-tree", help="for --scope delta: the reviewed version's source tree (fills in --base-sha256)")
    p.add_argument("--reviewer", required=True, help="your GitHub username")
    p.add_argument("--key", required=True, help="your SSH signing key (private key, or .pub to use the SSH agent)")
    notes = p.add_mutually_exclusive_group(required=True)
    notes.add_argument("--notes")
    notes.add_argument("--notes-file")
    p.add_argument("--date", help="YYYY-MM-DD, default today (UTC)")
    p.add_argument("--supersedes", help="file name of the entry this corrects")
    p.set_defaults(func=cmd_new)

    p = sub.add_parser("verify", help="check entries against SPEC.md and verify their signatures")
    ledger_opts(p)
    p.add_argument("entries", nargs="*", help="entry files to check (default: the whole ledger)")
    p.add_argument("-v", "--verbose", action="store_true", help="also list valid entries")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("delta", help="what changed since a reviewed version, and what needs reviewing")
    ledger_opts(p)
    p.add_argument("--base-tree", required=True, help="unpacked source tree of the earlier, reviewed version")
    p.add_argument("--tree", required=True, help="unpacked source tree of the new version")
    p.add_argument("--package", required=True)
    p.add_argument("--path", help="only this file or folder")
    p.add_argument("--diff", action="store_true", help="print a unified diff of each file to review")
    p.add_argument("--context", type=int, default=3, help="lines of context in diffs (default 3)")
    p.add_argument("--all", action="store_true", help="also list unchanged files that were never reviewed")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_delta)

    p = sub.add_parser("scan", help="flag URLs, IP addresses, binaries and random-looking strings")
    p.add_argument("tree", help="unpacked source tree")
    p.add_argument("--only", help=f"comma-separated scanners to run (default all: {','.join(S.SCANNERS)})")
    p.add_argument("--min-severity", choices=["info", "notice", "warning"], default="info",
                   help="hide findings below this level in text output")
    p.add_argument("--fail-on", choices=["notice", "warning"], help="exit 1 if any finding is at least this level")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("compare", help="compare a release tarball's tree with the upstream repository")
    p.add_argument("release", help="unpacked upstream release tarball")
    p.add_argument("upstream", help="checkout of the upstream repository at the same tag")
    p.add_argument("--fail-on-difference", action="store_true", help="exit 1 if the release adds or changes files")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser("status", help="review status of a source package")
    ledger_opts(p)
    p.add_argument("--tree", required=True, help="unpacked source tree")
    p.add_argument("--package", required=True)
    p.add_argument("--files", action="store_true", help="list every file with its status")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_status)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except BrokenPipeError:
        # Output was piped into something like `head` that stopped reading: not an error.
        sys.stderr.close()
        return 0
    except (sshkeys.SSHError, E.EntryError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

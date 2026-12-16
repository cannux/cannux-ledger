# SPDX-License-Identifier: GPL-3.0-or-later
"""Read, write and validate Cannux audit ledger entries (SPEC.md, format cannux-ledger/0.1)."""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass, field
from pathlib import Path

FORMAT = "cannux-ledger/0.1"
NAMESPACE = "cannux-ledger@cannux.ca"

# Single-line fields, in the exact order SPEC.md section 4 requires.
FIELDS = [
    "format",
    "package",
    "version",
    "path",
    "sha256",
    "tier",
    "verdict",
    "scope",
    "base-sha256",
    "reviewer",
    "reviewer-key",
    "date",
    "supersedes",
]

TIERS = {"tier-0", "tier-1", "tier-2", "tier-3", "tier-4"}
VERDICTS = {"pass", "concern", "fail"}
SCOPES = {"full", "delta", "automated"}

HEX64 = re.compile(r"^[0-9a-f]{64}$")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
VERSION_RE = re.compile(r"^(?:[0-9]+:)?[0-9][A-Za-z0-9.+~-]*$")
REVIEWER_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$")
KEY_FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ENTRY_NAME_RE = re.compile(r"^(?P<sha>[0-9a-f]{64})-(?P<reviewer>[a-z0-9-]+?)(?:-(?P<n>[2-9]|[1-9][0-9]+))?\.entry$")

SIG_BEGIN = "-----BEGIN SSH SIGNATURE-----"
SIG_END = "-----END SSH SIGNATURE-----"


class EntryError(ValueError):
    """An entry does not follow SPEC.md."""


def version_dir(version: str) -> str:
    """Debian version to directory name: epoch ':' becomes '_' (SPEC.md section 3)."""
    return version.replace(":", "_")


def entry_relpath(package: str, version: str, sha256: str, reviewer: str, n: int = 1) -> Path:
    suffix = "" if n == 1 else f"-{n}"
    return Path("ledger") / package / version_dir(version) / f"{sha256}-{reviewer}{suffix}.entry"


@dataclass
class Entry:
    fields: dict[str, str]
    notes: str  # notes text without the two-space indent, lines joined by "\n"
    signature: str = ""  # armoured SSH signature, without indent
    payload: bytes = b""  # the exact signed bytes (SPEC.md section 5.1)
    source: Path | None = None

    def __getitem__(self, key: str) -> str:
        return self.fields[key]

    @property
    def sha256(self) -> str:
        return self.fields["sha256"]

    @property
    def name(self) -> str:
        return self.source.name if self.source else ""


def render_payload(fields: dict[str, str], notes: str) -> bytes:
    """Build the signed payload: every field in order, then the notes block (SPEC.md 4 and 5.1)."""
    lines = []
    for name in FIELDS:
        value = fields[name]
        if value != value.strip() or "\n" in value or "\r" in value or "\t" in value:
            raise EntryError(f"field '{name}' must be a single line with no leading or trailing spaces")
        lines.append(f"{name}: {value}")
    note_lines = notes.replace("\r\n", "\n").rstrip("\n").split("\n")
    if not any(line.strip() for line in note_lines):
        raise EntryError("notes must not be empty")
    lines.append("notes: |")
    lines.extend(f"  {line}".rstrip() if line.strip() else "" for line in note_lines)
    return ("\n".join(lines) + "\n").encode("utf-8")


def render_entry(payload: bytes, signature: str) -> bytes:
    sig_lines = signature.strip().split("\n")
    return payload + b"signature: |\n" + ("\n".join(f"  {l}" for l in sig_lines) + "\n").encode("utf-8")


def parse(data: bytes, source: Path | None = None) -> Entry:
    """Parse an entry, checking its layout strictly. Does not check values or the signature."""
    where = str(source) if source else "entry"
    if data.startswith(b"\xef\xbb\xbf"):
        raise EntryError(f"{where}: must not start with a byte order mark")
    if b"\r" in data:
        raise EntryError(f"{where}: must use LF line endings, not CRLF")
    if not data.endswith(b"\n"):
        raise EntryError(f"{where}: must end with a newline")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EntryError(f"{where}: not valid UTF-8 ({exc})") from None

    marker = "\nsignature: |\n"
    if text.count(marker) != 1:
        raise EntryError(f"{where}: must contain exactly one 'signature: |' line")
    head, sig_block = text.split(marker)
    payload = (head + "\n").encode("utf-8")

    lines = head.split("\n")
    fields: dict[str, str] = {}
    for i, name in enumerate(FIELDS):
        if i >= len(lines) or not lines[i].startswith(f"{name}: "):
            found = lines[i].split(":", 1)[0] if i < len(lines) else "end of file"
            raise EntryError(f"{where}: line {i + 1} must be '{name}: ...' (found '{found}')")
        value = lines[i][len(name) + 2:]
        if value != value.strip() or not value or "\t" in value:
            raise EntryError(f"{where}: field '{name}' is empty or has extra spaces")
        fields[name] = value

    rest = lines[len(FIELDS):]
    if not rest or rest[0] != "notes: |":
        raise EntryError(f"{where}: line {len(FIELDS) + 1} must be 'notes: |'")
    note_lines = rest[1:]
    if not note_lines or not any(l.strip() for l in note_lines):
        raise EntryError(f"{where}: notes must not be empty")
    for n, line in enumerate(note_lines, start=len(FIELDS) + 2):
        if line and not line.startswith("  "):
            raise EntryError(f"{where}: notes line {n} must be indented by two spaces")
    notes = "\n".join(l[2:] for l in note_lines)

    sig_lines = sig_block.rstrip("\n").split("\n")
    for line in sig_lines:
        if not line.startswith("  ") or line != line.rstrip():
            raise EntryError(f"{where}: every signature line must be indented by two spaces")
    signature = "\n".join(l[2:] for l in sig_lines)
    if not (signature.startswith(SIG_BEGIN) and signature.endswith(SIG_END)):
        raise EntryError(f"{where}: signature must be an SSH signature block")

    return Entry(fields=fields, notes=notes, signature=signature + "\n", payload=payload, source=source)


def check_values(entry: Entry, today: _dt.date | None = None) -> list[str]:
    """Check every field holds an allowed value (SPEC.md 4.1). Returns a list of problems."""
    f = entry.fields
    problems: list[str] = []

    def bad(msg: str) -> None:
        problems.append(msg)

    if f["format"] != FORMAT:
        bad(f"format must be {FORMAT}")
    if not PACKAGE_RE.match(f["package"]):
        bad("package is not a valid Debian source package name")
    if not VERSION_RE.match(f["version"]):
        bad("version is not a valid Debian version")
    p = f["path"]
    if p.startswith(("/", "./")) or "\\" in p or any(part in ("", ".", "..") for part in p.split("/")):
        bad("path must be relative, use '/', and contain no empty, '.' or '..' parts")
    if not HEX64.match(f["sha256"]):
        bad("sha256 must be 64 lowercase hex characters")
    if f["tier"] not in TIERS:
        bad("tier must be tier-0 to tier-4")
    if f["verdict"] not in VERDICTS:
        bad("verdict must be pass, concern or fail")
    if f["scope"] not in SCOPES:
        bad("scope must be full, delta or automated")
    base = f["base-sha256"]
    if f["scope"] == "delta":
        if not HEX64.match(base):
            bad("base-sha256 must be a SHA-256 for a delta review")
        elif base == f["sha256"]:
            bad("base-sha256 must differ from sha256")
    elif base != "none":
        bad("base-sha256 must be 'none' unless scope is delta")
    if not REVIEWER_RE.match(f["reviewer"]):
        bad("reviewer must be a lowercase GitHub username")
    if not KEY_FP_RE.match(f["reviewer-key"]):
        bad("reviewer-key must be an SSH key fingerprint like SHA256:...")
    if not DATE_RE.match(f["date"]):
        bad("date must be YYYY-MM-DD")
    else:
        try:
            d = _dt.date.fromisoformat(f["date"])
            limit = (today or _dt.datetime.now(_dt.timezone.utc).date()) + _dt.timedelta(days=1)
            if d > limit:
                bad("date is in the future")
        except ValueError:
            bad("date is not a real date")
    sup = f["supersedes"]
    if sup != "none" and not ENTRY_NAME_RE.match(sup):
        bad("supersedes must be an entry file name or 'none'")
    return problems


def check_location(entry: Entry, ledger_root: Path) -> list[str]:
    """Check the file sits where SPEC.md section 3 says it must."""
    if entry.source is None:
        return []
    problems = []
    try:
        rel = entry.source.resolve().relative_to(ledger_root.resolve())
    except ValueError:
        return ["entry is outside the ledger directory"]
    parts = rel.parts
    if len(parts) != 4 or parts[0] != "ledger":
        return ["entry must be at ledger/<package>/<version-dir>/<file>.entry"]
    _, package, vdir, name = parts
    f = entry.fields
    if package != f["package"]:
        problems.append("directory package does not match the package field")
    if vdir != version_dir(f["version"]):
        problems.append("directory version does not match the version field")
    # Compare against the fields directly: a username such as "abc-2" makes the
    # optional "-N" suffix ambiguous if the name is split by pattern alone.
    expected = re.compile(
        "^" + re.escape(f"{f['sha256']}-{f['reviewer']}") + r"(?:-(?:[2-9]|[1-9][0-9]+))?\.entry$"
    )
    if not expected.match(name):
        problems.append("file name must be <sha256>-<reviewer>.entry matching the sha256 and reviewer fields")
    return problems

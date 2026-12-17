# SPDX-License-Identifier: GPL-3.0-or-later
"""Automated scanners that point reviewers at things worth a closer look.

A finding is a lead, not a verdict: most URLs are documentation links and most binary files are
images. The scanners make sure nothing of these kinds goes unnoticed, so that a reviewer decides.

Scanners:
  url      URLs (http, https, ftp, git and similar), grouped by host
  ip       IPv4 and IPv6 addresses written into files
  binary   files that are not text, with their type when it can be recognised
  entropy  long random-looking strings (possible keys, tokens or encoded payloads)
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

from .delta import is_binary

SCANNERS = ("url", "ip", "binary", "entropy")

# Text files larger than this are only checked for being binary, not read line by line.
MAX_TEXT_BYTES = 4 * 1024 * 1024
MAX_FINDINGS_PER_FILE = 50

URL_RE = re.compile(r"\b(?:https?|ftps?|git|rsync|wss?|sftp)://[^\s\"'<>()\[\]{}`\\]+", re.IGNORECASE)
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6_RE = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}(?![\w:])|(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:[0-9A-Fa-f]{1,4})?(?![\w:])")
B64_RE = re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}")
HEX_RE = re.compile(r"\b[0-9a-fA-F]{40,}\b")

# Recognisable binary types, by their first bytes. Executable code is the most important to see.
MAGIC = [
    (b"\x7fELF", "ELF executable or library", True),
    (b"MZ", "Windows executable (PE)", True),
    (b"\xca\xfe\xba\xbe", "Java class or Mach-O executable", True),
    (b"\xcf\xfa\xed\xfe", "Mach-O executable", True),
    (b"\x00asm", "WebAssembly module", True),
    (b"!<arch>\n", "ar archive (static library or .deb)", True),
    (b"PK\x03\x04", "zip archive (or jar, odt, docx)", True),
    (b"\x1f\x8b", "gzip compressed data", True),
    (b"\xfd7zXZ\x00", "xz compressed data", True),
    (b"BZh", "bzip2 compressed data", True),
    (b"\x28\xb5\x2f\xfd", "zstd compressed data", True),
    (b"7z\xbc\xaf\x27\x1c", "7-zip archive", True),
    (b"\x89PNG", "PNG image", False),
    (b"\xff\xd8\xff", "JPEG image", False),
    (b"GIF8", "GIF image", False),
    (b"%PDF", "PDF document", False),
    (b"\x00\x00\x01\x00", "icon", False),
    (b"RIFF", "RIFF media (WAV, AVI, WebP)", False),
    (b"OggS", "Ogg media", False),
    (b"wOFF", "web font", False),
    (b"wOF2", "web font", False),
    (b"\x00\x01\x00\x00", "TrueType font", False),
    (b"OTTO", "OpenType font", False),
]


@dataclass
class Finding:
    scanner: str
    path: str
    line: int  # 0 for whole-file findings
    value: str
    detail: str = ""
    severity: str = "info"  # info | notice | warning


def shannon_entropy(s: str) -> float:
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _binary_type(path: Path) -> tuple[str, bool]:
    with path.open("rb") as fh:
        head = fh.read(16)
    for magic, name, opaque in MAGIC:
        if head.startswith(magic):
            return name, opaque
    return "unrecognised binary data", True


def _host(url: str) -> str:
    rest = url.split("://", 1)[1]
    host = re.split(r"[/?#]", rest, maxsplit=1)[0]
    host = host.rsplit("@", 1)[-1]
    if host.startswith("["):
        return host.split("]")[0] + "]"
    return host.split(":")[0].lower().rstrip(".")


def _valid_ip(text: str) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


# Well-known public resolvers: small numbers, but real addresses that matter.
WELL_KNOWN_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "4.2.2.2"}


def _looks_like_numbering(line: str, m: re.Match) -> bool:
    """Dotted numbers such as section 2.1.1.2 or C99 6.3.1.3 match the IPv4 pattern."""
    text = m.group(0)
    if text in WELL_KNOWN_IPS:
        return False
    if all(int(octet) <= 9 for octet in text.split(".")):
        return True
    before = line[max(0, m.start() - 12):m.start()].lower()
    return any(word in before for word in ("section", "sect.", "§", "chapter", "version", "v."))


def scan_text(path: str, text: str, scanners: set[str]) -> list[Finding]:
    out: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "url" in scanners:
            for m in URL_RE.finditer(line):
                url = m.group(0).rstrip(".,;:!?")
                out.append(Finding("url", path, lineno, url, _host(url)))
        if "ip" in scanners:
            for m in IPV4_RE.finditer(line):
                ip = _valid_ip(m.group(0))
                if ip is None:
                    continue  # e.g. 1.2.3.400 or a version number like 10.0.20.1000
                kind = "public" if ip.is_global else "loopback" if ip.is_loopback else "private or reserved"
                sev = "notice" if kind == "public" and not ip.is_unspecified else "info"
                if sev == "notice" and _looks_like_numbering(line, m):
                    kind, sev = "public, but probably a section or version number", "info"
                out.append(Finding("ip", path, lineno, m.group(0), kind, sev))
            for m in IPV6_RE.finditer(line):
                ip = _valid_ip(m.group(0))
                if ip is None or ip.version != 6:
                    continue
                kind = "public" if ip.is_global else "loopback" if ip.is_loopback else "private or reserved"
                out.append(Finding("ip", path, lineno, m.group(0), kind, "notice" if kind == "public" else "info"))
        if "entropy" in scanners:
            for m in HEX_RE.finditer(line):
                s = m.group(0)
                if shannon_entropy(s) >= 3.0:
                    # Hash-sized hex strings (checksums, commit IDs) are common and usually harmless.
                    hashlike = len(s) in (32, 40, 56, 64, 96, 128)
                    out.append(Finding("entropy", path, lineno, s[:80],
                                       f"hex, {len(s)} chars" + (", hash-sized" if hashlike else ""),
                                       "info" if hashlike else "notice"))
            for m in B64_RE.finditer(line):
                s = m.group(0)
                if HEX_RE.fullmatch(s) or "/" in s.strip("/") and s.count("/") > len(s) / 12:
                    continue  # hex handled above; long paths are not secrets
                e = shannon_entropy(s)
                if e >= 4.5:
                    out.append(Finding("entropy", path, lineno, s[:80], f"base64-like, {len(s)} chars, entropy {e:.2f}", "notice"))
        if len(out) >= MAX_FINDINGS_PER_FILE * 4:
            break
    # Keep each file's output readable; the counts in the summary still say how many there were.
    per: Counter = Counter()
    kept = []
    for f in out:
        per[f.scanner] += 1
        if per[f.scanner] <= MAX_FINDINGS_PER_FILE:
            kept.append(f)
    return kept


def scan_tree(tree: Path, scanners: set[str] | None = None) -> list[Finding]:
    scanners = set(scanners or SCANNERS)
    findings: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(tree, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not (Path(dirpath) == tree and d in (".pc", ".git")))
        for name in sorted(filenames):
            p = Path(dirpath) / name
            rel = p.relative_to(tree).as_posix()
            if p.is_symlink():
                if "binary" in scanners:
                    findings.append(Finding("binary", rel, 0, "symlink", f"points to {os.readlink(p)}", "info"))
                continue
            if not p.is_file():
                continue
            if is_binary(p):
                if "binary" in scanners:
                    kind, opaque = _binary_type(p)
                    findings.append(Finding("binary", rel, 0, kind, f"{p.stat().st_size} bytes",
                                            "warning" if opaque else "info"))
                continue
            if not scanners & {"url", "ip", "entropy"} or p.stat().st_size > MAX_TEXT_BYTES:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
            findings.extend(scan_text(rel, text, scanners))
    return findings


def summarise(findings: list[Finding]) -> dict:
    return {
        "by_scanner": dict(Counter(f.scanner for f in findings)),
        "by_severity": dict(Counter(f.severity for f in findings)),
        "url_hosts": dict(Counter(f.detail for f in findings if f.scanner == "url").most_common()),
        "opaque_binaries": sorted({f.path for f in findings if f.scanner == "binary" and f.severity == "warning"}),
    }


def as_dicts(findings: list[Finding]) -> list[dict]:
    return [asdict(f) for f in findings]


# --- Tarball versus upstream source (the xz backdoor case) ----------------------------------

@dataclass
class TreeDiff:
    only_in_release: list[str]
    only_in_upstream: list[str]
    differ: list[str]


def compare_trees(release: Path, upstream: Path) -> TreeDiff:
    """Compare a release tree (the unpacked upstream tarball) with the upstream repository at the
    same tag. Files only in the release are usually generated (configure, Makefile.in, *.m4), and
    that is exactly where the 2024 xz backdoor was hidden, so each one deserves a look."""
    from .ledger import hash_tree

    r = hash_tree(release)
    u = hash_tree(upstream, skip=(".pc", ".git"))
    return TreeDiff(
        only_in_release=sorted(set(r) - set(u)),
        only_in_upstream=sorted(set(u) - set(r)),
        differ=sorted(p for p in set(r) & set(u) if r[p] != u[p]),
    )

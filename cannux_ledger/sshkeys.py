# SPDX-License-Identifier: GPL-3.0-or-later
"""Signing and verification through OpenSSH's ssh-keygen, as SPEC.md section 5 and 6 describe.

Everything cryptographic is done by ssh-keygen itself, so this tool adds no crypto code of its own:
anyone can repeat each step by hand with the same commands.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .entry import NAMESPACE


class SSHError(RuntimeError):
    pass


def ssh_keygen() -> str:
    exe = shutil.which("ssh-keygen")
    if not exe:
        raise SSHError("ssh-keygen was not found: install the OpenSSH client (OpenSSH 8.2 or later)")
    return exe


def _run(args: list[str], stdin: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([ssh_keygen(), *args], input=stdin, capture_output=True)


def fingerprint(public_key_line: str) -> str:
    """SHA256 fingerprint of a public key line, as printed by `ssh-keygen -lf`."""
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "key.pub"
        p.write_text(public_key_line.strip() + "\n", encoding="utf-8")
        r = _run(["-l", "-E", "sha256", "-f", str(p)])
    if r.returncode != 0:
        raise SSHError(f"could not read public key: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout.decode().split()[1]


def public_key_for(key_path: Path) -> str:
    """The public key line for a private key file (uses key.pub if present)."""
    pub = Path(str(key_path) + ".pub")
    if pub.exists():
        return pub.read_text(encoding="utf-8").strip()
    r = _run(["-y", "-f", str(key_path)])
    if r.returncode != 0:
        raise SSHError(f"could not read key {key_path}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout.decode().strip()


def sign(payload: bytes, key_path: Path) -> str:
    """Sign the payload with the ledger namespace. ssh-keygen may ask for the key's passphrase,
    or use the SSH agent when key_path points at a public key."""
    with tempfile.TemporaryDirectory() as d:
        msg = Path(d) / "payload"
        msg.write_bytes(payload)
        # Inherit the terminal so ssh-keygen can prompt for a passphrase.
        r = subprocess.run([ssh_keygen(), "-Y", "sign", "-n", NAMESPACE, "-f", str(key_path), str(msg)])
        if r.returncode != 0:
            raise SSHError("ssh-keygen could not sign the entry")
        return (Path(d) / "payload.sig").read_text(encoding="utf-8")


@dataclass
class Signer:
    principal: str
    key_line: str  # "<type> <base64>"
    fingerprint: str
    namespaces: set[str]


def read_allowed_signers(path: Path) -> list[Signer]:
    """Parse an OpenSSH allowed_signers file (only the options SPEC.md uses)."""
    signers = []
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            raise SSHError(f"{path}:{n}: expected '<principal> [options] <key-type> <key>'")
        principal, rest = parts[0], parts[1:]
        namespaces: set[str] = set()
        if rest[0].startswith("namespaces="):
            value = rest.pop(0)[len("namespaces="):].strip('"')
            namespaces = set(value.split(","))
        if len(rest) < 2:
            raise SSHError(f"{path}:{n}: missing key")
        key_line = f"{rest[0]} {rest[1]}"
        signers.append(Signer(principal, key_line, fingerprint(key_line), namespaces))
    return signers


def verify(payload: bytes, signature: str, principal: str, allowed_signers: Path) -> tuple[bool, str]:
    """Verify a signature over payload for principal, using the ledger namespace."""
    with tempfile.TemporaryDirectory() as d:
        sig = Path(d) / "entry.sig"
        sig.write_text(signature, encoding="utf-8")
        r = _run(
            ["-Y", "verify", "-f", str(allowed_signers), "-I", principal, "-n", NAMESPACE, "-s", str(sig)],
            stdin=payload,
        )
    out = (r.stdout + r.stderr).decode(errors="replace").strip()
    return r.returncode == 0, out

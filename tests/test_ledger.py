# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end tests: real SSH keys, real ssh-keygen signatures. Run with: python -m unittest -v"""

import io
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from cannux_ledger import entry as E
from cannux_ledger import ledger as L
from cannux_ledger.cli import main

NS = E.NAMESPACE


def keygen(path: Path, comment: str) -> str:
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)], check=True)
    return (Path(str(path) + ".pub")).read_text().strip()


def run(*argv) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue() + err.getvalue()


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
class LedgerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.ledger = self.tmp / "cannux-audit"
        (self.ledger / "reviewers").mkdir(parents=True)
        self.key = self.tmp / "alice"
        self.otherkey = self.tmp / "mallory"
        pub = keygen(self.key, "alice")
        keygen(self.otherkey, "mallory")
        typ, b64 = pub.split()[:2]
        (self.ledger / "reviewers" / "allowed_signers").write_text(
            f'# test\nalice namespaces="{NS}" {typ} {b64}\n'
        )
        self.tree = self.tmp / "hello-2.10"
        (self.tree / "src").mkdir(parents=True)
        (self.tree / "src" / "hello.c").write_text("int main(void) { return 0; }\n")
        (self.tree / "configure").write_text("#!/bin/sh\necho ok\n")

    def new(self, path="src/hello.c", verdict="pass", scope="full", key=None, extra=()):
        return run(
            "new", "--ledger", str(self.ledger), "--tree", str(self.tree),
            "--package", "hello", "--version", "1:2.10-3", "--path", path,
            "--tier", "tier-2", "--verdict", verdict, "--scope", scope,
            "--reviewer", "alice", "--key", str(key or self.key),
            "--notes", "Read the whole file.\n\nNo network access, no unexpected behaviour.",
            "--date", "2026-12-16", *extra,
        )

    def entry_files(self):
        return sorted((self.ledger / "ledger").rglob("*.entry"))

    def test_new_writes_entry_where_spec_says(self):
        code, out = self.new()
        self.assertEqual(code, 0, out)
        (f,) = self.entry_files()
        sha = L.sha256_file(self.tree / "src" / "hello.c")
        self.assertEqual(f.relative_to(self.ledger).as_posix(), f"ledger/hello/1_2.10-3/{sha}-alice.entry")
        self.assertIn("Verified against allowed_signers.", out)

    def test_entry_is_valid_yaml_layout_and_verifies_by_hand(self):
        self.new()
        (f,) = self.entry_files()
        text = f.read_text()
        self.assertTrue(text.startswith("format: cannux-ledger/0.1\npackage: hello\nversion: 1:2.10-3\n"))
        # SPEC.md section 6 step 4, done by hand with ssh-keygen only.
        payload, sig = text.split("signature: |\n")
        sig = "".join(line[2:] + "\n" for line in sig.rstrip("\n").split("\n"))
        (self.tmp / "entry.sig").write_text(sig)
        r = subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", str(self.ledger / "reviewers" / "allowed_signers"),
             "-I", "alice", "-n", NS, "-s", str(self.tmp / "entry.sig")],
            input=payload.encode(), capture_output=True,
        )
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_verify_passes_for_good_ledger(self):
        self.new()
        code, out = run("verify", "--ledger", str(self.ledger))
        self.assertEqual(code, 0, out)
        self.assertIn("1 entries checked, 1 valid, 0 invalid.", out)

    def test_tampered_notes_fail(self):
        self.new()
        (f,) = self.entry_files()
        f.write_text(f.read_text().replace("No network access", "No network accesss"))
        code, out = run("verify", "--ledger", str(self.ledger))
        self.assertEqual(code, 1)
        self.assertIn("signature does not verify", out)

    def test_tampered_verdict_fails(self):
        self.new(verdict="fail")
        (f,) = self.entry_files()
        f.write_text(f.read_text().replace("verdict: fail", "verdict: pass"))
        code, out = run("verify", "--ledger", str(self.ledger))
        self.assertEqual(code, 1)
        self.assertIn("signature does not verify", out)

    def test_unregistered_key_fails(self):
        code, out = self.new(key=self.otherkey)
        (f,) = self.entry_files()
        code, out = run("verify", "--ledger", str(self.ledger))
        self.assertEqual(code, 1)
        self.assertIn("reviewer-key does not match", out)

    def test_moved_entry_fails(self):
        self.new()
        (f,) = self.entry_files()
        wrong = f.parent.parent / "9.9-1" / f.name
        wrong.parent.mkdir()
        f.rename(wrong)
        code, out = run("verify", "--ledger", str(self.ledger))
        self.assertEqual(code, 1)
        self.assertIn("directory version does not match", out)

    def test_crlf_and_stray_files_fail(self):
        self.new()
        (f,) = self.entry_files()
        f.write_bytes(f.read_bytes().replace(b"\n", b"\r\n"))
        (f.parent / "notes.txt").write_text("hello\n")
        code, out = run("verify", "--ledger", str(self.ledger))
        self.assertEqual(code, 1)
        self.assertIn("LF line endings", out)
        self.assertIn("only .entry files", out)

    def test_status_rules(self):
        self.new(path="src/hello.c", verdict="pass", scope="full")
        self.new(path="configure", verdict="pass", scope="automated")
        code, out = run("status", "--ledger", str(self.ledger), "--tree", str(self.tree),
                        "--package", "hello", "--files")
        self.assertEqual(code, 0, out)
        self.assertIn("reviewed    src/hello.c", out)
        self.assertIn("scanned     configure", out)

        # A concern on the same content outranks the pass.
        self.new(path="src/hello.c", verdict="concern", scope="full")
        code, out = run("status", "--ledger", str(self.ledger), "--tree", str(self.tree),
                        "--package", "hello", "--files")
        self.assertIn("concern     src/hello.c", out)

        # Changing the file makes the old entries stop applying.
        (self.tree / "src" / "hello.c").write_text("int main(void) { return 1; }\n")
        code, out = run("status", "--ledger", str(self.ledger), "--tree", str(self.tree),
                        "--package", "hello", "--files")
        self.assertIn("unreviewed  src/hello.c", out)

    def test_delta_needs_reviewed_base(self):
        old_sha = L.sha256_file(self.tree / "src" / "hello.c")
        self.new(path="src/hello.c", scope="full")
        (self.tree / "src" / "hello.c").write_text("int main(void) { return 2; }\n")
        code, out = self.new(path="src/hello.c", scope="delta", extra=("--base-sha256", old_sha))
        self.assertEqual(code, 0, out)
        code, out = run("status", "--ledger", str(self.ledger), "--tree", str(self.tree),
                        "--package", "hello", "--files")
        self.assertIn("reviewed    src/hello.c", out)

    def test_supersedes_must_exist_and_match(self):
        self.new()
        (first,) = self.entry_files()
        code, out = self.new(verdict="concern", extra=("--supersedes", first.name))
        self.assertEqual(code, 0, out)
        code, out = run("verify", "--ledger", str(self.ledger))
        self.assertEqual(code, 0, out)
        self.assertEqual(len(self.entry_files()), 2)
        code, out = run("status", "--ledger", str(self.ledger), "--tree", str(self.tree),
                        "--package", "hello", "--files")
        self.assertIn("concern     src/hello.c", out)

    def test_bad_values_rejected_before_signing(self):
        code, out = self.new(scope="delta")  # delta without --base-sha256
        self.assertEqual(code, 2)
        self.assertIn("base-sha256 must be a SHA-256", out)
        self.assertEqual(self.entry_files(), [])

    def test_hash_command(self):
        code, out = run("hash", str(self.tree))
        self.assertEqual(code, 0)
        self.assertIn(f"{L.sha256_file(self.tree / 'configure')}  configure", out)
        self.assertIn("  src/hello.c", out)


class ParseTest(unittest.TestCase):
    def test_version_dir(self):
        self.assertEqual(E.version_dir("1:10.0p1-7"), "1_10.0p1-7")

    def test_reviewer_with_digit_suffix_is_not_confused(self):
        f = dict.fromkeys(E.FIELDS, "x")
        f.update(sha256="a" * 64, reviewer="abc-2", package="p", version="1")
        ent = E.Entry(fields=f, notes="n", source=Path("/l/ledger/p/1") / f"{'a' * 64}-abc-2.entry")
        self.assertEqual(E.check_location(ent, Path("/l")), [])


if __name__ == "__main__":
    unittest.main()

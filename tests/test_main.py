"""Unit tests for SealBox."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from src.main import seal_path, unseal_archive, verify_archive


class TestSealBox(unittest.TestCase):
    def test_cli_help(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "src.main", "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("SealBox", result.stdout)
        self.assertIn("seal", result.stdout)
        self.assertIn("unseal", result.stdout)

    def test_seal_and_unseal_directory_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            src_dir = root / "backup"
            (src_dir / "nested").mkdir(parents=True)
            (src_dir / "notes.txt").write_text("top secret notes", encoding="utf-8")
            (src_dir / "nested" / "data.bin").write_bytes(b"\x00\x01\x02\xfe\xff")

            archive = root / "backup.sealbox"
            dest = root / "restored"

            size, digest = seal_path(src_dir, archive, password="correct-horse-battery", iterations=10_000)
            self.assertGreater(size, 0)
            self.assertEqual(len(digest), 64)

            verified_digest = verify_archive(archive, password="correct-horse-battery")
            self.assertEqual(verified_digest, digest)

            members = unseal_archive(archive, dest, password="correct-horse-battery")
            self.assertGreaterEqual(len(members), 3)
            self.assertEqual((dest / "backup" / "notes.txt").read_text(encoding="utf-8"), "top secret notes")
            self.assertEqual((dest / "backup" / "nested" / "data.bin").read_bytes(), b"\x00\x01\x02\xfe\xff")

    def test_wrong_password_and_tampering_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            src_file = root / "secret.txt"
            src_file.write_text("confidential", encoding="utf-8")
            archive = root / "secret.sealbox"

            seal_path(src_file, archive, password="right-password", iterations=10_000)

            with self.assertRaises(ValueError):
                verify_archive(archive, password="wrong-password")

            # Tamper with ciphertext byte
            raw = bytearray(archive.read_bytes())
            raw[-40] ^= 0xFF
            archive.write_bytes(bytes(raw))

            with self.assertRaises(ValueError):
                unseal_archive(archive, root / "out", password="right-password")


if __name__ == "__main__":
    unittest.main()

"""Tests for file hash verification (corruption detection)."""

import tempfile
import unittest
from pathlib import Path

from cryptoutil.errors import UtilityError
from cryptoutil.hashing import hash_file
from cryptoutil.integrity import detect_algorithm, normalize_hash, verify_file_hash

ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


class TestIntegrity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "data.bin"
        self.file.write_bytes(b"abc")

    def test_intact_file_passes(self):
        result = verify_file_hash(self.file, ABC_SHA256)
        self.assertTrue(result.matches)
        self.assertEqual(result.algorithm, "sha256")

    def test_sha512_detected_automatically(self):
        expected = hash_file(self.file, "sha512")
        result = verify_file_hash(self.file, expected)
        self.assertTrue(result.matches)
        self.assertEqual(result.algorithm, "sha512")

    def test_corruption_is_detected(self):
        """Flip a single byte: the check must fail."""
        self.file.write_bytes(b"abd")
        self.assertFalse(verify_file_hash(self.file, ABC_SHA256).matches)

    def test_truncated_file_is_detected(self):
        self.file.write_bytes(b"ab")
        self.assertFalse(verify_file_hash(self.file, ABC_SHA256).matches)

    def test_uppercase_hash_accepted(self):
        self.assertTrue(verify_file_hash(self.file, ABC_SHA256.upper()).matches)

    def test_bad_hash_formats(self):
        for bad in ("", "   ", "zzzz", "abc123", "g" * 64, None):
            with self.subTest(value=bad):
                with self.assertRaises(UtilityError):
                    verify_file_hash(self.file, bad)

    def test_algorithm_length_mismatch(self):
        with self.assertRaises(UtilityError):
            verify_file_hash(self.file, ABC_SHA256, "sha512")

    def test_missing_file(self):
        with self.assertRaises(UtilityError):
            verify_file_hash(self.file.parent / "gone", ABC_SHA256)

    def test_helpers(self):
        self.assertEqual(normalize_hash("  ABCDEF "), "abcdef")
        self.assertEqual(detect_algorithm("a" * 128), "sha512")


if __name__ == "__main__":
    unittest.main()

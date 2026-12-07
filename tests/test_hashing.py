"""Tests for SHA-256 / SHA-512 using published test vectors (NIST FIPS 180)."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from cryptoutil.errors import UtilityError
from cryptoutil.hashing import hash_bytes, hash_file, hash_text

# (input, SHA-256, SHA-512): standard vectors
VECTORS = [
    (
        "",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    ),
    (
        "abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    ),
]


class TestTextHashing(unittest.TestCase):
    def test_known_vectors(self):
        for text, sha256, sha512 in VECTORS:
            with self.subTest(text=text):
                self.assertEqual(hash_text(text, "sha256"), sha256)
                self.assertEqual(hash_text(text, "sha512"), sha512)

    def test_default_algorithm_is_sha256(self):
        self.assertEqual(hash_text("abc"), VECTORS[1][1])

    def test_algorithm_name_is_flexible(self):
        self.assertEqual(hash_text("abc", "SHA-256"), VECTORS[1][1])

    def test_unicode_text(self):
        expected = hashlib.sha256("héllo €".encode("utf-8")).hexdigest()
        self.assertEqual(hash_text("héllo €"), expected)

    def test_tiny_change_gives_different_hash(self):
        self.assertNotEqual(hash_text("hello"), hash_text("hellp"))

    def test_unsupported_algorithm(self):
        with self.assertRaises(UtilityError):
            hash_text("abc", "md5")

    def test_wrong_input_types(self):
        with self.assertRaises(UtilityError):
            hash_text(123)
        with self.assertRaises(UtilityError):
            hash_bytes("not bytes")


class TestFileHashing(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def test_file_matches_text_vector(self):
        f = self.dir / "abc.txt"
        f.write_bytes(b"abc")
        self.assertEqual(hash_file(f, "sha256"), VECTORS[1][1])
        self.assertEqual(hash_file(f, "sha512"), VECTORS[1][2])

    def test_empty_file(self):
        f = self.dir / "empty.bin"
        f.write_bytes(b"")
        self.assertEqual(hash_file(f), VECTORS[0][1])

    def test_large_file_uses_several_chunks(self):
        data = b"A" * (200 * 1024 + 7)  # bigger than the 64 KB chunk size
        f = self.dir / "big.bin"
        f.write_bytes(data)
        self.assertEqual(hash_file(f), hashlib.sha256(data).hexdigest())

    def test_accepts_string_path(self):
        f = self.dir / "abc.txt"
        f.write_bytes(b"abc")
        self.assertEqual(hash_file(str(f)), VECTORS[1][1])

    def test_missing_file(self):
        with self.assertRaises(UtilityError):
            hash_file(self.dir / "nope.txt")

    def test_directory_is_rejected(self):
        with self.assertRaises(UtilityError):
            hash_file(self.dir)


if __name__ == "__main__":
    unittest.main()

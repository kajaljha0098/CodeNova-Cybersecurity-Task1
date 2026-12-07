"""Tests for HMAC using RFC 4231 test vectors."""

import tempfile
import unittest
from pathlib import Path

from cryptoutil.errors import UtilityError
from cryptoutil.hmac_tools import (
    generate_hmac_bytes,
    generate_hmac_file,
    generate_hmac_text,
    verify_hmac_file,
    verify_hmac_text,
)

# RFC 4231 test case 1
KEY1, MSG1 = b"\x0b" * 20, b"Hi There"
T1_SHA256 = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
T1_SHA512 = (
    "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
    "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854")

# RFC 4231 test case 2
KEY2, MSG2 = "Jefe", "what do ya want for nothing?"
T2_SHA256 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
T2_SHA512 = (
    "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
    "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737")


class TestHmacGenerate(unittest.TestCase):
    def test_rfc4231_case1(self):
        self.assertEqual(generate_hmac_bytes(MSG1, KEY1, "sha256"), T1_SHA256)
        self.assertEqual(generate_hmac_bytes(MSG1, KEY1, "sha512"), T1_SHA512)

    def test_rfc4231_case2(self):
        self.assertEqual(generate_hmac_text(MSG2, KEY2, "sha256"), T2_SHA256)
        self.assertEqual(generate_hmac_text(MSG2, KEY2, "sha512"), T2_SHA512)

    def test_different_key_different_tag(self):
        self.assertNotEqual(generate_hmac_text("msg", "key1"), generate_hmac_text("msg", "key2"))

    def test_empty_key_rejected(self):
        with self.assertRaises(UtilityError):
            generate_hmac_text("msg", "")

    def test_bad_types_and_algorithm(self):
        with self.assertRaises(UtilityError):
            generate_hmac_text(123, "key")
        with self.assertRaises(UtilityError):
            generate_hmac_bytes("text", "key")
        with self.assertRaises(UtilityError):
            generate_hmac_text("msg", "key", "md5")


class TestHmacVerify(unittest.TestCase):
    def test_valid_tag(self):
        self.assertTrue(verify_hmac_text(MSG2, KEY2, T2_SHA256))

    def test_uppercase_and_spaces_tolerated(self):
        self.assertTrue(verify_hmac_text(MSG2, KEY2, "  " + T2_SHA256.upper() + " "))

    def test_wrong_key(self):
        self.assertFalse(verify_hmac_text(MSG2, "wrong", T2_SHA256))

    def test_tampered_message(self):
        self.assertFalse(verify_hmac_text(MSG2 + "!", KEY2, T2_SHA256))

    def test_garbage_and_non_ascii_tags_return_false(self):
        self.assertFalse(verify_hmac_text(MSG2, KEY2, "not-a-tag"))
        self.assertFalse(verify_hmac_text(MSG2, KEY2, "é" * 64))

    def test_non_string_tag_raises(self):
        with self.assertRaises(UtilityError):
            verify_hmac_text(MSG2, KEY2, None)


class TestHmacFiles(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "msg.txt"
        self.file.write_bytes(MSG2.encode())

    def test_file_hmac_matches_vector(self):
        self.assertEqual(generate_hmac_file(self.file, KEY2), T2_SHA256)

    def test_file_verify(self):
        self.assertTrue(verify_hmac_file(self.file, KEY2, T2_SHA256))
        self.file.write_bytes(b"changed")
        self.assertFalse(verify_hmac_file(self.file, KEY2, T2_SHA256))

    def test_missing_file(self):
        with self.assertRaises(UtilityError):
            generate_hmac_file(self.file.parent / "missing", KEY2)


if __name__ == "__main__":
    unittest.main()

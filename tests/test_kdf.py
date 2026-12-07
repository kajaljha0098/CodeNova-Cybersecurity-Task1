"""Tests for salts and PBKDF2 (PBKDF2-HMAC-SHA256/512 known-answer vectors)."""

import unittest

from cryptoutil.errors import UtilityError
from cryptoutil.kdf import derive_key, generate_salt, salt_from_hex


class TestSalt(unittest.TestCase):
    def test_default_length(self):
        self.assertEqual(len(generate_salt()), 16)

    def test_custom_length(self):
        self.assertEqual(len(generate_salt(32)), 32)

    def test_salts_are_unique(self):
        salts = {generate_salt() for _ in range(100)}
        self.assertEqual(len(salts), 100)

    def test_returns_bytes(self):
        self.assertIsInstance(generate_salt(), bytes)

    def test_invalid_lengths(self):
        for bad in (0, 4, -1, 5000, "16", 16.5, True):
            with self.subTest(length=bad):
                with self.assertRaises(UtilityError):
                    generate_salt(bad)

    def test_salt_from_hex(self):
        self.assertEqual(salt_from_hex("73616c74"), b"salt")
        with self.assertRaises(UtilityError):
            salt_from_hex("xyz")
        with self.assertRaises(UtilityError):
            salt_from_hex("")


class TestPBKDF2(unittest.TestCase):
    def test_sha256_vector_1_iteration(self):
        key = derive_key("password", b"salt", 1, 32, "sha256")
        self.assertEqual(
            key.hex(), "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")

    def test_sha256_vector_2_iterations(self):
        key = derive_key("password", b"salt", 2, 32, "sha256")
        self.assertEqual(
            key.hex(), "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")

    def test_sha256_vector_4096_iterations(self):
        key = derive_key("password", b"salt", 4096, 32, "sha256")
        self.assertEqual(
            key.hex(), "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")

    def test_sha512_vector_1_iteration(self):
        key = derive_key("password", b"salt", 1, 64, "sha512")
        self.assertEqual(
            key.hex(),
            "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252"
            "c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce")

    def test_same_inputs_same_key(self):
        a = derive_key("pw", b"saltsalt", 1000)
        b = derive_key("pw", b"saltsalt", 1000)
        self.assertEqual(a, b)

    def test_different_salt_different_key(self):
        self.assertNotEqual(derive_key("pw", b"salt-one", 1000), derive_key("pw", b"salt-two", 1000))

    def test_different_iterations_different_key(self):
        self.assertNotEqual(derive_key("pw", b"saltsalt", 1000), derive_key("pw", b"saltsalt", 1001))

    def test_key_length_is_configurable(self):
        self.assertEqual(len(derive_key("pw", b"saltsalt", 10, 48)), 48)

    def test_bytes_password_accepted(self):
        self.assertEqual(derive_key(b"pw", b"saltsalt", 10), derive_key("pw", b"saltsalt", 10))

    def test_invalid_inputs(self):
        bad_calls = [
            dict(password="", salt=b"saltsalt"),
            dict(password="pw", salt=b""),
            dict(password="pw", salt="text-not-bytes"),
            dict(password="pw", salt=b"saltsalt", iterations=0),
            dict(password="pw", salt=b"saltsalt", iterations=-5),
            dict(password="pw", salt=b"saltsalt", iterations=10**9),
            dict(password="pw", salt=b"saltsalt", iterations="100"),
            dict(password="pw", salt=b"saltsalt", iterations=10, key_length=0),
            dict(password="pw", salt=b"saltsalt", iterations=10, algorithm="md5"),
            dict(password=None, salt=b"saltsalt"),
        ]
        for kwargs in bad_calls:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(UtilityError):
                    derive_key(**kwargs)


if __name__ == "__main__":
    unittest.main()

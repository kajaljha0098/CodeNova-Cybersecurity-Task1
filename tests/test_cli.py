"""End-to-end tests of the command-line interface."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptoutil.cli import main

ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
JEFE_TAG = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


def run(*args):
    """Run the CLI and return (exit_code, stdout_text, stderr_text)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(args))
        except SystemExit as exc:  # argparse exits on usage errors / --help
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "abc.txt"
        self.file.write_bytes(b"abc")

    # ---- help and usage errors
    def test_help_menus(self):
        for args in (["--help"], ["hash", "--help"], ["pbkdf2", "--help"], ["hmac", "verify", "--help"]):
            with self.subTest(args=args):
                code, out, _ = run(*args)
                self.assertEqual(code, 0)
                self.assertIn("usage:", out)

    def test_no_command_is_an_error(self):
        code, _, _ = run()
        self.assertEqual(code, 2)

    def test_unknown_command(self):
        code, _, _ = run("explode")
        self.assertEqual(code, 2)

    def test_version(self):
        code, out, _ = run("--version")
        self.assertEqual(code, 0)
        self.assertIn("cryptoutil", out)

    # ---- hash
    def test_hash_text(self):
        code, out, _ = run("hash", "text", "abc")
        self.assertEqual(code, 0)
        self.assertIn(ABC_SHA256, out)

    def test_hash_text_sha512(self):
        code, out, _ = run("hash", "text", "abc", "-a", "sha512")
        self.assertEqual(code, 0)
        self.assertIn("ddaf35a193617abacc41", out)

    def test_hash_file(self):
        code, out, _ = run("hash", "file", str(self.file))
        self.assertEqual(code, 0)
        self.assertIn(ABC_SHA256, out)

    def test_hash_missing_file(self):
        code, _, err = run("hash", "file", str(self.file) + ".missing")
        self.assertEqual(code, 2)
        self.assertIn("File not found", err)

    def test_invalid_algorithm_rejected(self):
        code, _, _ = run("hash", "text", "abc", "-a", "md5")
        self.assertEqual(code, 2)

    # ---- salt
    def test_salt(self):
        code, out, _ = run("salt", "-n", "24")
        self.assertEqual(code, 0)
        hex_line = out.strip().splitlines()[-1]
        self.assertEqual(len(hex_line), 48)  # 24 bytes = 48 hex characters

    def test_salt_invalid_size(self):
        self.assertEqual(run("salt", "-n", "abc")[0], 2)
        self.assertEqual(run("salt", "-n", "0")[0], 2)
        code, _, err = run("salt", "-n", "3")  # too small: our own check
        self.assertEqual(code, 2)
        self.assertIn("Salt length", err)

    # ---- pbkdf2
    def test_pbkdf2_known_vector(self):
        code, out, _ = run("pbkdf2", "--password", "password", "--salt", "73616c74",
                           "-i", "1", "-l", "32")
        self.assertEqual(code, 0)
        self.assertIn("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b", out)

    def test_pbkdf2_generates_salt_when_missing(self):
        code, out, _ = run("pbkdf2", "--password", "pw", "-i", "1000")
        self.assertEqual(code, 0)
        self.assertIn("generated a random", out)

    def test_pbkdf2_prompts_for_password(self):
        with mock.patch("getpass.getpass", return_value="password"):
            code, out, err = run("pbkdf2", "--salt", "73616c74", "-i", "1")
        self.assertEqual(code, 0)
        self.assertIn("120fb6cf", out)
        self.assertNotIn("command line", err)  # no warning when prompted

    def test_pbkdf2_bad_salt_and_iterations(self):
        self.assertEqual(run("pbkdf2", "--password", "pw", "--salt", "zz")[0], 2)
        self.assertEqual(run("pbkdf2", "--password", "pw", "-i", "0")[0], 2)
        self.assertEqual(run("pbkdf2", "--password", "pw", "-i", "99999999999")[0], 2)

    def test_pbkdf2_weak_iteration_warning(self):
        _, _, err = run("pbkdf2", "--password", "pw", "--salt", "00" * 16, "-i", "10")
        self.assertIn("weak", err)

    # ---- hmac
    def test_hmac_generate_and_verify_text(self):
        msg = "what do ya want for nothing?"
        code, out, _ = run("hmac", "generate", "--text", msg, "--key", "Jefe")
        self.assertEqual(code, 0)
        self.assertIn(JEFE_TAG, out)

        code, out, _ = run("hmac", "verify", "--text", msg, "--key", "Jefe", "--mac", JEFE_TAG)
        self.assertEqual(code, 0)
        self.assertIn("[OK]", out)

    def test_hmac_verify_failure_exit_code(self):
        code, out, _ = run("hmac", "verify", "--text", "tampered", "--key", "Jefe", "--mac", JEFE_TAG)
        self.assertEqual(code, 1)
        self.assertIn("[FAIL]", out)

    def test_hmac_file(self):
        code, out, _ = run("hmac", "generate", "--file", str(self.file), "--key", "k")
        self.assertEqual(code, 0)
        tag = out.strip().splitlines()[-1].split(":")[1].strip()
        code, _, _ = run("hmac", "verify", "--file", str(self.file), "--key", "k", "--mac", tag)
        self.assertEqual(code, 0)

    def test_hmac_text_and_file_together_rejected(self):
        code, _, _ = run("hmac", "generate", "--text", "a", "--file", str(self.file), "--key", "k")
        self.assertEqual(code, 2)

    def test_hmac_needs_input_source(self):
        self.assertEqual(run("hmac", "generate", "--key", "k")[0], 2)

    def test_hmac_empty_key(self):
        code, _, err = run("hmac", "generate", "--text", "a", "--key", "")
        self.assertEqual(code, 2)
        self.assertIn("Secret key", err)

    # ---- verify
    def test_verify_ok(self):
        code, out, _ = run("verify", str(self.file), "--hash", ABC_SHA256)
        self.assertEqual(code, 0)
        self.assertIn("intact", out)

    def test_verify_detects_corruption(self):
        self.file.write_bytes(b"abX")
        code, out, _ = run("verify", str(self.file), "--hash", ABC_SHA256)
        self.assertEqual(code, 1)
        self.assertIn("corrupted", out)

    def test_verify_bad_hash(self):
        code, _, err = run("verify", str(self.file), "--hash", "12345")
        self.assertEqual(code, 2)
        self.assertIn("Error:", err)

    def test_verify_missing_file(self):
        code, _, err = run("verify", "no_such_file.bin", "--hash", ABC_SHA256)
        self.assertEqual(code, 2)
        self.assertIn("File not found", err)


if __name__ == "__main__":
    unittest.main()

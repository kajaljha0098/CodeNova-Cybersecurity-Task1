"""Requirements 6 and 7: command-line interface, clear help, safe error handling.

Exit codes (useful for scripts):
    0 = success / verification passed
    1 = verification FAILED (hash or HMAC does not match)
    2 = error (bad input, missing file, ...)
"""

import argparse
import getpass
import sys
import time

from . import __version__
from .errors import UtilityError
from .hashing import SUPPORTED_ALGORITHMS, ensure_readable_file, hash_file, hash_text
from .hmac_tools import (
    generate_hmac_file,
    generate_hmac_text,
    verify_hmac_file,
    verify_hmac_text,
)
from .integrity import verify_file_hash
from .kdf import (
    DEFAULT_ITERATIONS,
    DEFAULT_KEY_LENGTH,
    DEFAULT_SALT_BYTES,
    RECOMMENDED_SALT_BYTES,
    WEAK_ITERATIONS,
    derive_key,
    generate_salt,
    salt_from_hex,
)

EXIT_OK = 0
EXIT_VERIFY_FAILED = 1
EXIT_ERROR = 2

EPILOG = """\
examples:
  python -m cryptoutil hash text "hello world"
  python -m cryptoutil hash file samples/sample.txt -a sha512
  python -m cryptoutil salt -n 16
  python -m cryptoutil pbkdf2 --iterations 200000
  python -m cryptoutil hmac generate --text "pay 100" --key s3cret
  python -m cryptoutil hmac verify --text "pay 100" --key s3cret --mac <tag>
  python -m cryptoutil verify samples/sample.txt --hash <expected-hash>
"""


# ---------------------------------------------------------------- helpers
def pretty_name(algorithm: str) -> str:
    """'sha256' -> 'SHA-256'."""
    return algorithm.upper().replace("SHA", "SHA-")


def warn(message: str) -> None:
    """Print a warning to stderr so it never mixes with normal output."""
    print(f"Warning: {message}", file=sys.stderr)


def get_secret(value, prompt: str, label: str) -> str:
    """Return `value`, or ask for it without showing it on screen.

    Secrets typed on the command line end up in your shell history and in
    the process list, so prompting is the safer choice.
    """
    if value is None:
        return getpass.getpass(prompt)
    warn(f"passing the {label} on the command line may expose it in shell history. "
         f"Omit the option to be prompted securely instead.")
    return value


def positive_int(text: str) -> int:
    """argparse 'type' function: accept only whole numbers >= 1."""
    try:
        number = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not a whole number") from None
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or greater")
    return number


def add_algorithm_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-a", "--algorithm", choices=SUPPORTED_ALGORITHMS, default="sha256",
        help="hash algorithm (default: sha256)",
    )


# --------------------------------------------------------------- handlers
def handle_hash_text(args) -> int:
    digest = hash_text(args.text, args.algorithm)
    print(f"Algorithm : {pretty_name(args.algorithm)}")
    print(f"Input     : text ({len(args.text.encode('utf-8'))} bytes)")
    print(f"Digest    : {digest}")
    return EXIT_OK


def handle_hash_file(args) -> int:
    path = ensure_readable_file(args.path)
    digest = hash_file(path, args.algorithm)
    print(f"Algorithm : {pretty_name(args.algorithm)}")
    print(f"Input     : file '{path}' ({path.stat().st_size} bytes)")
    print(f"Digest    : {digest}")
    return EXIT_OK


def handle_salt(args) -> int:
    salt = generate_salt(args.bytes)
    print(f"Random salt ({len(salt)} bytes, hex):")
    print(salt.hex())
    return EXIT_OK


def handle_pbkdf2(args) -> int:
    password = get_secret(args.password, "Password: ", "password")

    if args.salt is None:
        salt = generate_salt(DEFAULT_SALT_BYTES)
        print(f"No salt given, generated a random {DEFAULT_SALT_BYTES}-byte salt.")
    else:
        salt = salt_from_hex(args.salt)
        if len(salt) < RECOMMENDED_SALT_BYTES:
            warn(f"salt is only {len(salt)} bytes; {RECOMMENDED_SALT_BYTES}+ is recommended.")

    if args.iterations < WEAK_ITERATIONS:
        warn(f"{args.iterations:,} iterations is weak. Use at least {WEAK_ITERATIONS:,} "
             f"(default {DEFAULT_ITERATIONS:,}) for real passwords.")

    start = time.perf_counter()
    key = derive_key(password, salt, args.iterations, args.length, args.algorithm)
    elapsed = time.perf_counter() - start

    print(f"Algorithm   : PBKDF2-HMAC-{pretty_name(args.algorithm)}")
    print(f"Iterations  : {args.iterations:,}")
    print(f"Salt (hex)  : {salt.hex()}")
    print(f"Key length  : {args.length} bytes")
    print(f"Derived key : {key.hex()}")
    print(f"Time taken  : {elapsed:.3f} s")
    print("Keep the salt: you need the same salt + iterations to get the same key again.")
    return EXIT_OK


def handle_hmac_generate(args) -> int:
    key = get_secret(args.key, "Shared secret: ", "secret key")
    if args.text is not None:
        tag = generate_hmac_text(args.text, key, args.algorithm)
        source = "text"
    else:
        path = ensure_readable_file(args.file)
        tag = generate_hmac_file(path, key, args.algorithm)
        source = f"file '{path}'"
    print(f"Algorithm : HMAC-{pretty_name(args.algorithm)}")
    print(f"Input     : {source}")
    print(f"HMAC tag  : {tag}")
    return EXIT_OK


def handle_hmac_verify(args) -> int:
    key = get_secret(args.key, "Shared secret: ", "secret key")
    if args.text is not None:
        valid = verify_hmac_text(args.text, key, args.mac, args.algorithm)
    else:
        valid = verify_hmac_file(ensure_readable_file(args.file), key, args.mac, args.algorithm)

    if valid:
        print("[OK]   HMAC is valid: the data is unchanged and the key is correct.")
        return EXIT_OK
    print("[FAIL] HMAC does NOT match: wrong key, wrong tag, or the data was changed.")
    return EXIT_VERIFY_FAILED


def handle_verify(args) -> int:
    path = ensure_readable_file(args.path)
    result = verify_file_hash(path, args.hash, args.algorithm)
    print(f"File      : {path}")
    print(f"Algorithm : {pretty_name(result.algorithm)}")
    print(f"Expected  : {result.expected}")
    print(f"Actual    : {result.actual}")
    if result.matches:
        print("[OK]   Hashes match: the file is intact.")
        return EXIT_OK
    print("[FAIL] Hashes differ: the file is corrupted or has been modified.")
    return EXIT_VERIFY_FAILED


# ----------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptoutil",
        description="Cryptographic Hash & Key Derivation Utility "
                    "(CodeNova Cybersecurity Internship, Batch 02).",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"cryptoutil {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="<command>", required=True)

    # --- hash text / hash file
    hash_cmd = commands.add_parser("hash", help="SHA-256 / SHA-512 hash of text or a file",
                                   description="Create a hash (digital fingerprint).")
    hash_sub = hash_cmd.add_subparsers(dest="target", metavar="<text|file>", required=True)

    p = hash_sub.add_parser("text", help="hash a piece of text")
    p.add_argument("text", help="the text to hash (use quotes if it has spaces)")
    add_algorithm_option(p)
    p.set_defaults(func=handle_hash_text)

    p = hash_sub.add_parser("file", help="hash a file")
    p.add_argument("path", help="path of the file")
    add_algorithm_option(p)
    p.set_defaults(func=handle_hash_file)

    # --- salt
    p = commands.add_parser("salt", help="generate a secure random salt",
                            description="Generate a random salt using Python's secrets module.")
    p.add_argument("-n", "--bytes", type=positive_int, default=DEFAULT_SALT_BYTES,
                   help=f"salt size in bytes (default: {DEFAULT_SALT_BYTES})")
    p.set_defaults(func=handle_salt)

    # --- pbkdf2
    p = commands.add_parser("pbkdf2", help="derive a key from a password (PBKDF2)",
                            description="PBKDF2 key derivation with configurable salt and iterations.")
    p.add_argument("--password", help="password (omit to be prompted securely)")
    p.add_argument("--salt", help="salt as a hex string (omit to generate a random one)")
    p.add_argument("-i", "--iterations", type=positive_int, default=DEFAULT_ITERATIONS,
                   help=f"number of iterations (default: {DEFAULT_ITERATIONS:,})")
    p.add_argument("-l", "--length", type=positive_int, default=DEFAULT_KEY_LENGTH,
                   help=f"derived key length in bytes (default: {DEFAULT_KEY_LENGTH})")
    add_algorithm_option(p)
    p.set_defaults(func=handle_pbkdf2)

    # --- hmac generate / verify
    hmac_cmd = commands.add_parser("hmac", help="generate or verify an HMAC",
                                   description="HMAC with a shared secret key.")
    hmac_sub = hmac_cmd.add_subparsers(dest="action", metavar="<generate|verify>", required=True)

    for name, helptext, handler in (
        ("generate", "create an HMAC tag", handle_hmac_generate),
        ("verify", "check an HMAC tag", handle_hmac_verify),
    ):
        p = hmac_sub.add_parser(name, help=helptext)
        source = p.add_mutually_exclusive_group(required=True)
        source.add_argument("--text", help="text message")
        source.add_argument("--file", help="path of a file")
        p.add_argument("--key", help="shared secret (omit to be prompted securely)")
        add_algorithm_option(p)
        if name == "verify":
            p.add_argument("--mac", required=True, help="the HMAC tag (hex) to check")
        p.set_defaults(func=handler)

    # --- verify (file hash check)
    p = commands.add_parser("verify", help="check a file against a known hash",
                            description="Detect file corruption by comparing hashes.")
    p.add_argument("path", help="path of the file to check")
    p.add_argument("--hash", required=True, help="the expected hash (hex)")
    p.add_argument("-a", "--algorithm", choices=SUPPORTED_ALGORITHMS, default=None,
                   help="algorithm (default: detected from the hash length)")
    p.set_defaults(func=handle_verify)

    return parser


# ------------------------------------------------------------------- main
def main(argv=None) -> int:
    """Parse arguments, run the chosen command, return an exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)  # prints help/usage and exits on bad usage
    try:
        return args.func(args)
    except UtilityError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (OSError, EOFError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())

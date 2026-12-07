"""Requirement 5: file hash verification (detect corruption or tampering).

Typical use: a website publishes the SHA-256 of a download. After
downloading, you hash your copy and compare. If even one bit changed, the
hashes differ and you know the file is damaged.
"""

from dataclasses import dataclass

from .errors import UtilityError
from .hashing import hash_file, validate_algorithm
from .hmac_tools import tags_match

# A SHA-256 hex digest has 64 characters, SHA-512 has 128.
ALGORITHM_BY_HEX_LENGTH = {64: "sha256", 128: "sha512"}
HEX_CHARACTERS = set("0123456789abcdef")


@dataclass(frozen=True)
class VerificationResult:
    """Everything the CLI needs to print a clear report."""

    matches: bool
    algorithm: str
    expected: str
    actual: str


def normalize_hash(hash_string: str) -> str:
    """Strip spaces, lowercase, and check that the text is real hex."""
    if not isinstance(hash_string, str) or not hash_string.strip():
        raise UtilityError("Expected hash must be a non-empty string.")
    cleaned = hash_string.strip().lower()
    if not set(cleaned) <= HEX_CHARACTERS:
        raise UtilityError("Expected hash contains non-hex characters (allowed: 0-9, a-f).")
    return cleaned


def detect_algorithm(hash_string: str) -> str:
    """Guess SHA-256 or SHA-512 from the length of the hash."""
    length = len(normalize_hash(hash_string))
    if length not in ALGORITHM_BY_HEX_LENGTH:
        raise UtilityError(
            f"Hash has {length} characters; expected 64 (SHA-256) or 128 (SHA-512)."
        )
    return ALGORITHM_BY_HEX_LENGTH[length]


def verify_file_hash(path, expected_hash: str, algorithm: str = None) -> VerificationResult:
    """Hash the file and compare it with `expected_hash`."""
    expected = normalize_hash(expected_hash)
    if algorithm is None:
        name = detect_algorithm(expected)
    else:
        name = validate_algorithm(algorithm)
        if ALGORITHM_BY_HEX_LENGTH.get(len(expected)) != name:
            raise UtilityError(f"Expected hash length does not match {name.upper()}.")

    actual = hash_file(path, name)
    return VerificationResult(
        matches=tags_match(actual, expected),
        algorithm=name,
        expected=expected,
        actual=actual,
    )

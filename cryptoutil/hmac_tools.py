"""Requirement 4: HMAC generation and verification with a shared secret.

A normal hash proves data did not change *by accident*. An HMAC also needs a
secret key, so only someone who knows the key can create a valid tag. That
proves the message is both unchanged (integrity) and from a key holder
(authenticity).
"""

import hashlib
import hmac

from .errors import UtilityError
from .hashing import read_file_in_chunks, validate_algorithm


def _key_to_bytes(key) -> bytes:
    """Accept a str or bytes secret and return non-empty bytes."""
    if isinstance(key, str):
        key = key.encode("utf-8")
    if not isinstance(key, (bytes, bytearray)) or len(key) == 0:
        raise UtilityError("Secret key must not be empty.")
    return bytes(key)


def generate_hmac_bytes(message: bytes, key, algorithm: str = "sha256") -> str:
    """Return the HMAC tag (hex) of raw bytes."""
    name = validate_algorithm(algorithm)
    if not isinstance(message, (bytes, bytearray)):
        raise UtilityError("Message must be bytes.")
    return hmac.new(_key_to_bytes(key), bytes(message), getattr(hashlib, name)).hexdigest()


def generate_hmac_text(text: str, key, algorithm: str = "sha256") -> str:
    """Return the HMAC tag (hex) of a text string (UTF-8)."""
    if not isinstance(text, str):
        raise UtilityError("Message must be a string.")
    return generate_hmac_bytes(text.encode("utf-8"), key, algorithm)


def generate_hmac_file(path, key, algorithm: str = "sha256") -> str:
    """Return the HMAC tag (hex) of a file, reading it in chunks."""
    name = validate_algorithm(algorithm)
    mac = hmac.new(_key_to_bytes(key), digestmod=getattr(hashlib, name))
    for chunk in read_file_in_chunks(path):
        mac.update(chunk)
    return mac.hexdigest()


def tags_match(computed_hex: str, expected_hex: str) -> bool:
    """Compare two hex tags in *constant time*.

    A normal `==` stops at the first different character. An attacker could
    measure that tiny timing difference to guess a tag one character at a
    time. hmac.compare_digest always takes the same time, so nothing leaks.
    """
    if not isinstance(expected_hex, str):
        raise UtilityError("Expected HMAC must be a string.")
    expected = expected_hex.strip().lower()
    return hmac.compare_digest(computed_hex.encode("ascii"), expected.encode("ascii", "replace"))


def verify_hmac_text(text: str, key, expected_hex: str, algorithm: str = "sha256") -> bool:
    """True if `expected_hex` is the correct HMAC of `text`."""
    return tags_match(generate_hmac_text(text, key, algorithm), expected_hex)


def verify_hmac_file(path, key, expected_hex: str, algorithm: str = "sha256") -> bool:
    """True if `expected_hex` is the correct HMAC of the file."""
    return tags_match(generate_hmac_file(path, key, algorithm), expected_hex)

"""Requirements 2 and 3: secure random salts and PBKDF2 key derivation.

Why salts?  Two users with the same password would otherwise get the same
hash. A random salt makes every hash unique and defeats pre-computed
("rainbow table") attacks.

Why PBKDF2?  A plain SHA-256 is *fast*, which helps attackers who guess
millions of passwords per second. PBKDF2 repeats the hashing many times
(the "iterations"), making every guess deliberately slow.
"""

import hashlib
import secrets

from .errors import UtilityError
from .hashing import validate_algorithm

DEFAULT_SALT_BYTES = 16          # 128-bit salt, a common recommendation
MIN_SALT_BYTES_GENERATED = 8     # refuse to *generate* very short salts
MAX_SALT_BYTES = 1024
RECOMMENDED_SALT_BYTES = 16      # CLI warns if a supplied salt is shorter

DEFAULT_ITERATIONS = 600_000     # OWASP 2023 guidance for PBKDF2-HMAC-SHA256
WEAK_ITERATIONS = 100_000        # CLI warns below this number
MAX_ITERATIONS = 10_000_000      # stops accidental "run forever" input

DEFAULT_KEY_LENGTH = 32          # bytes (256 bits)
MAX_KEY_LENGTH = 1024


def _require_int(value, name: str) -> int:
    """Make sure `value` is a real whole number (True/False do not count)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise UtilityError(f"{name} must be a whole number.")
    return value


def generate_salt(length: int = DEFAULT_SALT_BYTES) -> bytes:
    """Return `length` cryptographically secure random bytes.

    secrets uses the operating system's secure random generator.
    (Never use the `random` module for security, it is predictable.)
    """
    _require_int(length, "Salt length")
    if not MIN_SALT_BYTES_GENERATED <= length <= MAX_SALT_BYTES:
        raise UtilityError(
            f"Salt length must be between {MIN_SALT_BYTES_GENERATED} and {MAX_SALT_BYTES} bytes."
        )
    return secrets.token_bytes(length)


def salt_from_hex(hex_string: str) -> bytes:
    """Convert a hex string such as 'a1b2c3...' back into bytes."""
    if not isinstance(hex_string, str) or not hex_string.strip():
        raise UtilityError("Salt must be a non-empty hex string.")
    try:
        return bytes.fromhex(hex_string.strip())
    except ValueError:
        raise UtilityError("Salt is not valid hex (use only 0-9 and a-f, even length).") from None


def derive_key(
    password,
    salt: bytes,
    iterations: int = DEFAULT_ITERATIONS,
    key_length: int = DEFAULT_KEY_LENGTH,
    algorithm: str = "sha256",
) -> bytes:
    """Derive a key from a password using PBKDF2-HMAC.

    password   : str or bytes (str is encoded as UTF-8)
    salt       : bytes, ideally random and at least 16 bytes
    iterations : how many times the hashing is repeated
    key_length : number of bytes to produce
    algorithm  : "sha256" or "sha512"
    """
    name = validate_algorithm(algorithm)

    if isinstance(password, str):
        password = password.encode("utf-8")
    if not isinstance(password, (bytes, bytearray)) or len(password) == 0:
        raise UtilityError("Password must not be empty.")

    if not isinstance(salt, (bytes, bytearray)) or len(salt) == 0:
        raise UtilityError("Salt must be non-empty bytes.")
    if len(salt) > MAX_SALT_BYTES:
        raise UtilityError(f"Salt is too long (maximum {MAX_SALT_BYTES} bytes).")

    _require_int(iterations, "Iterations")
    if not 1 <= iterations <= MAX_ITERATIONS:
        raise UtilityError(f"Iterations must be between 1 and {MAX_ITERATIONS:,}.")

    _require_int(key_length, "Key length")
    if not 1 <= key_length <= MAX_KEY_LENGTH:
        raise UtilityError(f"Key length must be between 1 and {MAX_KEY_LENGTH} bytes.")

    return hashlib.pbkdf2_hmac(name, bytes(password), bytes(salt), iterations, key_length)

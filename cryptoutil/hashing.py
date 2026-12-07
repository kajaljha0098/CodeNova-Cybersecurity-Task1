"""Requirement 1: SHA-256 and SHA-512 hashing for text and files.

A hash function turns any amount of data into a fixed-size "fingerprint".
- Same input  -> always the same hash.
- Tiny change -> a completely different hash.
- You cannot (practically) go backwards from the hash to the input.
"""

import hashlib
from pathlib import Path
from typing import Iterator

from .errors import UtilityError

# Only these two algorithms are allowed by the assignment.
SUPPORTED_ALGORITHMS = ("sha256", "sha512")

# Files are read in 64 KB pieces so even a huge file never fills up memory.
CHUNK_SIZE = 64 * 1024


def validate_algorithm(algorithm: str) -> str:
    """Check the algorithm name and return it in a clean form ("sha256").

    Accepts "SHA-256", "sha256", "Sha256" and so on.
    """
    if not isinstance(algorithm, str):
        raise UtilityError("Algorithm name must be a string.")
    cleaned = algorithm.strip().lower().replace("-", "")
    if cleaned not in SUPPORTED_ALGORITHMS:
        allowed = ", ".join(SUPPORTED_ALGORITHMS)
        raise UtilityError(f"Unsupported algorithm '{algorithm}'. Choose one of: {allowed}.")
    return cleaned


def ensure_readable_file(path) -> Path:
    """Turn `path` into a Path object and make sure it is a real file."""
    try:
        file_path = Path(path).expanduser()
    except TypeError:
        raise UtilityError("File path must be a string or Path.") from None
    if not file_path.exists():
        raise UtilityError(f"File not found: {file_path}")
    if not file_path.is_file():
        raise UtilityError(f"Not a regular file (is it a folder?): {file_path}")
    return file_path


def read_file_in_chunks(path) -> Iterator[bytes]:
    """Yield the file's content piece by piece (binary mode, 64 KB each)."""
    file_path = ensure_readable_file(path)
    try:
        with file_path.open("rb") as handle:
            while True:
                chunk = handle.read(CHUNK_SIZE)
                if not chunk:  # an empty result means we reached the end
                    break
                yield chunk
    except OSError as exc:  # e.g. permission denied
        raise UtilityError(f"Cannot read file '{file_path}': {exc.strerror}") from exc


def hash_bytes(data: bytes, algorithm: str = "sha256") -> str:
    """Hash raw bytes and return the digest as a lowercase hex string."""
    name = validate_algorithm(algorithm)
    if not isinstance(data, (bytes, bytearray)):
        raise UtilityError("hash_bytes() needs bytes. Use hash_text() for strings.")
    return hashlib.new(name, data).hexdigest()


def hash_text(text: str, algorithm: str = "sha256") -> str:
    """Hash a text string (encoded as UTF-8) and return the hex digest."""
    if not isinstance(text, str):
        raise UtilityError("hash_text() needs a string.")
    return hash_bytes(text.encode("utf-8"), algorithm)


def hash_file(path, algorithm: str = "sha256") -> str:
    """Hash the contents of a file and return the hex digest."""
    name = validate_algorithm(algorithm)
    hasher = hashlib.new(name)
    for chunk in read_file_in_chunks(path):
        hasher.update(chunk)  # feed the file to the hasher piece by piece
    return hasher.hexdigest()

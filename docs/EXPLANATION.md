# Code Explanation in Simple English (for your evaluation)

## The big picture

The project has **one job per file**. The CLI (`cli.py`) is only the "front
door"; the real work happens in small modules that you can test separately.

```
you type a command -> cli.py -> hashing.py / kdf.py / hmac_tools.py / integrity.py -> result printed
```

## Key ideas in plain words

| Term | Simple meaning |
|------|----------------|
| **Hash** | A fixed-length fingerprint of data. Same input, same hash. One tiny change, totally different hash. Cannot be reversed. |
| **SHA-256 / SHA-512** | Two hash algorithms (256-bit and 512-bit output = 64 and 128 hex characters). |
| **Salt** | Random extra data mixed into a password before hashing so equal passwords give different results. Not secret, but must be unique and random. |
| **PBKDF2** | Turns a password + salt into a key by repeating HMAC many times (iterations) to make password guessing slow. |
| **Iterations** | How many repeats. More = slower for attackers (and for you). |
| **HMAC** | A hash that also uses a secret key. Proves the message was not changed **and** was made by someone holding the key. |
| **Constant-time comparison** | Comparing two values in the same time no matter where they differ, so attackers cannot learn anything from timing. |
| **Checksum / file verification** | Hash a file and compare to a known good hash to detect corruption. |

## File by file

### `errors.py`
Defines `UtilityError`. Whenever something is wrong because of user input
(missing file, bad hex, empty key) we raise it. `main()` in `cli.py` catches it
and prints `Error: ...` instead of a scary traceback.

### `hashing.py` (Requirement 1)
- `validate_algorithm()` accepts only `sha256`/`sha512` (`SHA-256` also works).
- `hash_text()` converts the text to bytes (UTF-8) because hash functions work on bytes, then calls `hashlib`.
- `hash_file()` opens the file in **binary** mode and reads **64 KB at a time**, feeding each piece to `hasher.update()`. The final hash equals hashing the whole file at once, but memory use stays small.
- `ensure_readable_file()` uses `pathlib.Path` to check the file exists and is not a folder.

### `kdf.py` (Requirements 2 and 3)
- `generate_salt()` uses `secrets.token_bytes()`: cryptographically secure randomness from the operating system.
- `derive_key()` calls `hashlib.pbkdf2_hmac(...)` after validating every input (non-empty password and salt, iterations 1 to 10,000,000, key length 1 to 1024).
- Default iterations = 600,000 (current OWASP recommendation for PBKDF2-HMAC-SHA256).

### `hmac_tools.py` (Requirement 4)
- `generate_hmac_*()` uses `hmac.new(key, message, digest)`.
- `tags_match()` uses `hmac.compare_digest()`, which is **constant-time**.
- Verification normalises the tag (strip spaces, lowercase) so copy-paste mistakes do not cause false failures.

### `integrity.py` (Requirement 5)
- `normalize_hash()` ensures the expected hash is real hex.
- `detect_algorithm()` decides SHA-256 vs SHA-512 by length (64 vs 128).
- `verify_file_hash()` hashes the file, compares, and returns a small
  `VerificationResult` object (match yes/no, expected, actual).

### `cli.py` (Requirements 6 and 7)
- `argparse` builds commands (`hash`, `salt`, `pbkdf2`, `hmac`, `verify`) and sub-commands, and automatically creates the `--help` menus.
- Each command has a `handle_...` function. `set_defaults(func=...)` links a command to its handler.
- `get_secret()` uses `getpass` so passwords are not echoed on screen or stored in shell history.
- `main()` returns exit codes: 0 OK, 1 verification failed, 2 error.

## Tests (`tests/`)
We use Python's built-in `unittest`. Tests compare our output to **standard test vectors** published in NIST and RFC documents. If our code produced the same answers as the official ones, it is implemented correctly.

## Likely evaluation questions and answers

1. **Why use a salt?**
   So two users with the same password get different hashes, and pre-computed rainbow tables become useless.

2. **Why `secrets` and not `random`?**
   `random` is predictable (it is meant for games and simulations). `secrets` uses the OS secure random generator, designed for cryptography.

3. **Is a salt secret?**
   No. It is stored next to the hash. Its job is to be unique and random, not hidden.

4. **Why not just SHA-256 for passwords?**
   It is extremely fast, so attackers can test billions of guesses per second. PBKDF2 repeats the work many times to slow them down.

5. **What do iterations do? What number should I use?**
   They multiply the cost of each guess. We default to 600,000 for SHA-256 (OWASP guidance); use as many as your system can tolerate.

6. **Hash vs HMAC?**
   A hash needs no key, so anyone can recompute it. An HMAC needs a shared secret, so it proves authenticity as well as integrity.

7. **Why `hmac.compare_digest` instead of `==`?**
   `==` returns as soon as it finds a difference, which leaks timing information. `compare_digest` always takes the same time.

8. **Why read files in chunks?**
   A 10 GB file would not fit in RAM. Reading 64 KB at a time keeps memory low and gives the same hash.

9. **Why are MD5 and SHA-1 not included?**
   Both are broken for security: attackers can create collisions.

10. **How does file verification detect corruption?**
    Any changed bit produces a completely different hash (the "avalanche effect"), so a mismatch means the file is not identical to the original.

11. **Can a hash be decrypted?**
    No. Hashing is one-way; attackers can only guess inputs and compare.

12. **Why prompt for the password instead of `--password`?**
    Command-line arguments are saved in shell history and visible to other users in the process list.

13. **What are exit codes for?**
    Scripts can check success (0), verification failure (1) or error (2) without parsing text.

14. **How do you know your code is correct?**
    78 automated tests, including NIST (SHA), RFC 4231 (HMAC) and known PBKDF2 test vectors.

15. **Limitations?**
    PBKDF2 is not memory-hard; Argon2id or scrypt resist GPU cracking better. This is an educational tool, not production password storage.

# Cryptographic Hash & Key Derivation Utility

**CodeNova Cybersecurity Internship – Batch 02**

A beginner-friendly command-line toolkit that demonstrates the core building
blocks of applied cryptography: hashing, salting, key derivation (PBKDF2),
message authentication (HMAC) and file-integrity checking.

It uses **only the Python standard library**: `hashlib`, `hmac`, `secrets`,
`argparse`, `pathlib` (plus `getpass`, `time`, `unittest`). No paid APIs, no
external packages.

---

## Features

| # | Feature | Command |
|---|---------|---------|
| 1 | SHA-256 / SHA-512 hashes of text and files | `hash text`, `hash file` |
| 2 | Secure random salts (`secrets` module) | `salt` |
| 3 | PBKDF2-HMAC key derivation, configurable salt / iterations / length | `pbkdf2` |
| 4 | HMAC generation and verification with a shared secret (text or file) | `hmac generate`, `hmac verify` |
| 5 | File hash verification to detect corruption or tampering | `verify` |
| 6 | CLI with help menus on every command | `--help` |
| 7 | Input validation and friendly error messages | everywhere |

### Security practices used

- `secrets` (OS secure random) for salts, never the predictable `random` module.
- `hmac.compare_digest` for constant-time comparison (prevents timing attacks).
- Files are read in 64 KB chunks, so large files do not exhaust memory.
- Password and secret keys can be typed at a hidden `getpass` prompt instead
  of the command line (which is saved in shell history). The tool warns you
  if you pass them as arguments.
- Strong default of **600,000** PBKDF2 iterations; warns below 100,000.
- Upper limits on iterations, key length and salt size stop accidental or
  malicious "run forever" input.
- Empty passwords, empty keys and malformed hex are rejected.
- Only SHA-256 and SHA-512 are allowed (MD5 and SHA-1 are deliberately excluded).
- Secrets are never printed back to the screen.

---

## Project structure

```
crypto_hash_utility/
├── README.md
├── requirements.txt
├── .gitignore
├── cryptoutil/              # the application package
│   ├── __init__.py          # version information
│   ├── __main__.py          # lets you run:  python -m cryptoutil
│   ├── errors.py            # UtilityError (friendly, expected errors)
│   ├── hashing.py           # Requirement 1: SHA-256 / SHA-512 for text & files
│   ├── kdf.py               # Requirements 2 & 3: salts + PBKDF2
│   ├── hmac_tools.py        # Requirement 4: HMAC generate / verify
│   ├── integrity.py         # Requirement 5: file hash verification
│   └── cli.py               # Requirements 6 & 7: argparse CLI + error handling
├── tests/
│   ├── test_hashing.py      # NIST SHA test vectors
│   ├── test_kdf.py          # PBKDF2 known-answer vectors, salt tests
│   ├── test_hmac.py         # RFC 4231 HMAC vectors
│   ├── test_integrity.py    # corruption detection
│   └── test_cli.py          # end-to-end CLI tests
├── docs/
│   └── EXPLANATION.md       # simple-English walkthrough + viva Q&A
└── samples/
    ├── sample.txt           # file used in the examples
    └── sample_output.txt    # real captured terminal output
```

---

## Installation

1. Install **Python 3.13** (3.9+ also works) from <https://www.python.org>.
2. Download or clone this folder.
3. Open a terminal **inside** the `crypto_hash_utility` folder.
4. Check your Python version:

   ```bash
   python --version      # on some systems: python3 --version
   ```

There is nothing else to install (`requirements.txt` lists no packages).
Optionally use a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
```

---

## Usage

Run everything from the project folder with `python -m cryptoutil`.

```bash
python -m cryptoutil --help          # all commands
python -m cryptoutil hash --help     # help for one command
```

### 1. Hash text or a file

```bash
python -m cryptoutil hash text "hello world"
python -m cryptoutil hash text "hello world" -a sha512
python -m cryptoutil hash file samples/sample.txt
```

### 2. Generate a random salt

```bash
python -m cryptoutil salt            # 16 bytes (default)
python -m cryptoutil salt -n 32      # 32 bytes
```

### 3. PBKDF2 key derivation

```bash
python -m cryptoutil pbkdf2                              # hidden password prompt, random salt
python -m cryptoutil pbkdf2 --salt 73616c74 -i 200000 -l 32 -a sha512
```

Options: `--password`, `--salt` (hex), `-i/--iterations`, `-l/--length` (bytes),
`-a/--algorithm`. Re-use the same salt and iterations to reproduce the key.

### 4. HMAC generate and verify

```bash
python -m cryptoutil hmac generate --text "pay 100 to alice"           # prompts for the secret
python -m cryptoutil hmac generate --file samples/sample.txt --key s3cret
python -m cryptoutil hmac verify --text "pay 100 to alice" --key s3cret --mac <tag>
```

### 5. Verify a file (detect corruption)

```bash
python -m cryptoutil verify samples/sample.txt --hash <expected-hash>
```

The algorithm is detected automatically (64 hex characters = SHA-256,
128 = SHA-512).

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success / verification passed |
| 1 | Verification **failed** (hash or HMAC mismatch) |
| 2 | Error (bad input, missing file, invalid option) |

---

## Sample terminal output

```text
$ python -m cryptoutil hash text "hello world"
Algorithm : SHA-256
Input     : text (11 bytes)
Digest    : b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9

$ python -m cryptoutil verify samples/corrupted_copy.txt --hash bd9de44b...a7ea
Algorithm : SHA-256
[FAIL] Hashes differ: the file is corrupted or has been modified.

$ python -m cryptoutil hash file missing.txt
Error: File not found: missing.txt
```

More examples (all real output) are in [`samples/sample_output.txt`](samples/sample_output.txt).
Salt and timing values change on every run; hashes of fixed input never do.

---

## Testing

From the project folder:

```bash
python -m unittest discover -v
```

Expected ending:

```text
Ran 78 tests in 0.07s

OK
```

The tests use **published standard test vectors**:

| Area | Source of vectors |
|------|-------------------|
| SHA-256 / SHA-512 | NIST FIPS 180 (`""` and `"abc"`) |
| PBKDF2-HMAC-SHA256 / SHA512 | Known-answer values for password `"password"`, salt `"salt"` (1, 2, 4096 iterations) |
| HMAC-SHA256 / SHA512 | RFC 4231 test cases 1 and 2 |

They also cover corruption detection, multi-chunk files, invalid inputs
and every CLI command (including exit codes).

### Manual corruption demo

```bash
python -m cryptoutil hash file samples/sample.txt          # copy the digest
cp samples/sample.txt samples/corrupted_copy.txt
echo "X" >> samples/corrupted_copy.txt                      # damage the copy
python -m cryptoutil verify samples/corrupted_copy.txt --hash <digest>   # -> [FAIL]
```

---

## Limitations (honest notes for your evaluation)

- PBKDF2 is acceptable and standardised, but newer password hashes such as
  **Argon2id** or **scrypt** are more resistant to GPU attacks.
- This is an **educational tool**; for real applications use a vetted
  library and store `salt + iterations + hash` together.
- Secrets typed at a prompt are safer than command-line arguments, but this
  tool does not protect against malware on your own machine.

## License

Educational use. Free to study and modify for learning.

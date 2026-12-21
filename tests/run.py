#!/usr/bin/env python3
"""Exercise the real ZX entry and established libsodium PHC interoperability."""
import ctypes
import ctypes.util
from pathlib import Path
import subprocess

SDK = Path(__file__).resolve().parents[3]
MODULE = Path(__file__).resolve().parents[1]

result = subprocess.run(
    [SDK / "ziran", "run", MODULE / "tests/password.ts"],
    cwd=SDK, capture_output=True, text=True, timeout=90,
)
print(result.stdout, end="")
print(result.stderr[-5000:], end="")
result.check_returncode()
assert "PASS:argon2id/password" in result.stdout
library = ctypes.CDLL(ctypes.util.find_library("sodium"))
assert library.sodium_init() >= 0
library.crypto_pwhash_str_verify.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulonglong]
password = "public fixture 😀".encode()
for prefix in ("HASH:", "PROFILE:"):
    encoded = next(line[len(prefix):] for line in result.stdout.splitlines() if line.startswith(prefix))
    assert library.crypto_pwhash_str_verify(encoded.encode(), password, len(password)) == 0
print("PASS:libsodium verifies Ziran PHC")

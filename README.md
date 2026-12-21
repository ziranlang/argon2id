# Argon2id

Argon2id v1.3 key derivation. Import `start`, `poll`, and `cancel` from
`derive.ts`. Inputs are byte arrays; `Options` specifies `memoryKiB`, `passes`,
`lanes`, and output `length`. No password normalization or text encoding is
implicit. The module does not store passwords or account keys.

`start` returns a positive request ID. Poll it until `done` or `error`; a terminal
result is consumed once. Cancellation immediately discards interest in the
result, and later polls reject that ID. One request owns the provider until it
finishes cleaning up, including after cancellation; another start returns `busy`.
IDs are not reused during the provider's lifetime. Dispose releases its work.

Inputs are bounded to a 1024-byte password, an 8–64-byte salt, 16–64 output bytes,
1–4 lanes, at most 64 MiB and at most the work of three full 64 MiB passes.
The caller selects costs; the current Mesh backup requires exactly 65536 KiB,
3 passes, 1 lane and 64 output bytes.

Linux and Android run the OpenSSL 3.2+ KDF on a private pthread. Browser builds
compile the same C provider to WebAssembly and run it in a dedicated worker.
A cancelled request discards its result while the worker completes its cleanup.
Each target clears temporary password and output buffers. The host ABI and guest
runtime can retain copies of those values. Build targets link the provider when
the compiled image uses its natives.

The module uses the [OpenSSL Argon2 KDF](https://docs.openssl.org/3.5/man7/EVP_KDF-ARGON2/).
Android requires
cross-compiled `libcrypto` metadata in `build/android-deps/<abi>/`; the existing
`../mldsa44/prepare-android.sh` prepares the shared OpenSSL dependency for both
providers, without adding either provider to an application's imports.

## Password strings

The portable C99 `password` entry composes the same asynchronous provider:

```ts
import { hash, verify } from "ziran/argon2id/password";
const encoded = await hash(passwordBytes, {
  memoryKiB: 65536, passes: 2, lanes: 1, length: 32
});
const matches = await verify(passwordBytes, encoded);
```

`hash` requires explicit costs and emits the standard Argon2id v19 PHC string
with a fresh 16-byte salt. `verify` accepts that encoding with an 8–64-byte salt
and 16–64-byte result, using the same provider cost bounds. It resolves false
for a password mismatch and rejects malformed encodings, unsupported costs,
provider failure or a busy provider. It does not select application policy,
normalize passwords, accept another algorithm or alter caller-owned bytes.
Its provider slot is shared between calls to this entry; await a call before
starting the next. Existing `derive` callers retain their separate job lifetime.

Reuse: OpenSSL 3.2+ provides the existing Argon2id KDF (Apache-2.0); the SDK's
BSD-3-Clause crypto worker owns execution and cleanup. Existing `ziran/bytes`
provides base64 conversion. This change adds PHC framing and promise composition,
without introducing a cryptographic implementation or another dependency
provider. The bounded PHC format interoperates with libsodium's password API.
See the [OpenSSL KDF documentation](https://docs.openssl.org/3.5/man7/EVP_KDF-ARGON2/)
and [libsodium password API](https://doc.libsodium.org/password_hashing/default_phf).

Run `python3 modules/argon2id/tests/run.py` from the SDK checkout for actual ZX
hash/verify tests and interoperability in both directions with installed
libsodium. Test inputs are public synthetic bytes with small explicit costs and
the 64 MiB, two-pass interactive profile used by existing consumers.

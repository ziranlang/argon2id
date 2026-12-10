# Argon2id

Optional Argon2id v1.3 key derivation. Import `start`, `poll`, and `cancel` from
`derive.ts`. Inputs are byte arrays; `Options` specifies `memoryKiB`, `passes`,
`lanes`, and output `length`. No password normalization or text encoding is
implicit. The module does not store passwords or account keys.

`start` returns a positive request ID. Poll it until `done` or `error`; a terminal
result is consumed once. Cancellation immediately discards interest in the
result, and later polls reject that ID. One request owns the provider until it
finishes cleaning up, including after cancellation; another start returns `busy`.
IDs are not reused during the provider's lifetime. Dispose releases its work.

Inputs are bounded to a 511-byte password, an 8–64-byte salt, 16–64 output bytes,
1–4 lanes, at most 64 MiB and at most the work of three full 64 MiB passes.
The caller selects costs; the current Mesh backup requires exactly 65536 KiB,
3 passes, 1 lane and 64 output bytes.

Linux and Android run the OpenSSL 3.2+ KDF on a private pthread. Browser builds
compile the same C provider to WebAssembly and run it in a dedicated worker.
A cancelled request discards its result while the worker completes its cleanup.
Each target clears temporary password and output buffers. The host ABI and guest
runtime can retain copies of those values. Build targets link the provider when
the ZX image uses its natives.

The module uses the [OpenSSL Argon2 KDF](https://docs.openssl.org/3.5/man7/EVP_KDF-ARGON2/).
Android requires
cross-compiled `libcrypto` metadata in `build/android-deps/<abi>/`; the existing
`../mldsa44/prepare-android.sh` prepares the shared OpenSSL dependency for both
optional providers, without adding either provider to an application's imports.

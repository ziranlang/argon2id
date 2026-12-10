# Argon2id source security audit

Source follow-up at `4287887`. Reviewed the shared C typed request, version
0x13 OpenSSL Argon2id parameters, early cleansing request, and limits.
Reviewed the shared crypto derivation state machine and browser worker at
Tao 3cf0a05. Cancel marks a result discarded on each target. The job may
keep running and keep its slot until worker completion. Mutable C and worker
scratch copies are cleared along the normal completion paths.

The December 10 dependency review advances Crypto to `74200ed`. The Crypto
descriptor still selects the same derivation job source on native, Android
and web. The Crypto update adds a separate OpenSSL decryption entry. The
Argon2id runtime and its parameter and cancellation policies are unchanged.

## Earlier provider review

An internal authored source review of this module, kept separate from tests,
benchmarks and self-reporting. It records what was reviewed, the findings with
line and run evidence, and the limits of the review. This is not an external
independent audit and makes no such claim.

## Scope and method

Reviewed files (SHA-256 in report.json): derive.ts, openssl.c, web.ts,
service.json, zx-package.json at commit f653c1d4e4f4edb18b0c09a02b15b8ca43cbd5d6.
The review covered the native and browser provider boundaries, the
start/poll/cancel state machines, request parsing and parameter bounds, buffer
handling and cleansing, dependency pinning and the algorithm level.

Method: full line review of each file, then focused verification. Native
boundary probes through the public API checked accepted/rejected behavior for
empty, oversized, malformed and out-of-bounds inputs (7 checks, desktop_run
c9bac0398b3f4b3842ff3f53bca8db6be4ee); the cross-implementation matrix confirmed @noble/hashes argon2id
and the native OpenSSL ARGON2ID KDF derive byte-identical keys at
m=1024 KiB, t=1, p=1, dkLen=32, v=0x13 (desktop_run 67fe2b2d8745c70c4e3b3573feb29c301ca2); all four
module C providers compile clean with -Wall -Wextra (desktop_run 930870bc8f4b9bbecc94686eb9922e2324e2).
No exploit or reproduction work was performed and none is needed here.

## Findings

See report.json for the machine-readable list with evidence. Summary:

- ARGON2ID-1 (low, open): the salt minimum is 8 bytes while RFC 9106
  recommends at least 16; callers can already pass 16-byte salts, so this is
  an API-surface decision left to the owner.
- ARGON2ID-2 (low, accepted): cancel diverges between providers; the native
  KDF runs to completion and discards its output while the browser provider
  aborts at the next asyncTick. Both are safe and never block the runtime.
- ARGON2ID-3 (low, accepted): derived key material persists as a hex string
  until poll and garbage collection; password and salt buffers are wiped on
  both providers.
- ARGON2ID-4 (info, accepted): conservative bounds (64 MiB, 10 passes,
  memory*passes <= 196608, lanes <= 4 with a single thread, 16..64-byte
  output, 511-byte password) differ from RFC 9106 recommended profiles by
  design.

## Exclusions

- Third-party internals (OpenSSL libcrypto, @noble/hashes 2.4.0) were not
  line-audited; they are pinned dependencies verified behaviorally at this
  integration boundary.
- No side-channel, timing, fuzzing or penetration testing was performed; the
  owner scoped this audit to source review with safe accepted/rejected
  coverage.
- Key persistence, password storage and transport layers are owned elsewhere
  and were not reviewed here.

## Verification log

- desktop_run c9bac0398b3f4b3842ff3f53bca8db6be4ee: native boundary probes through the public API
  (argon2id: 7 checks).
- desktop_run 67fe2b2d8745c70c4e3b3573feb29c301ca2: cross-implementation matrix; noble and native
  Argon2id derive byte-identical keys at the recorded parameters.
- desktop_run 930870bc8f4b9bbecc94686eb9922e2324e2: all four module C providers compile clean with
  -Wall -Wextra.

The Android host dependency follow-up reviewed `c43810a`.
The shared host resolves app Java classes through the application class
loader on native-created threads. The provider source files matched
their review hashes and the manifest pins match the current cohort.

The package dependency follow-up reviewed `a931e8e`. The
manifest aligns the exact dependency commits with the shared C bytes
revision. The previously reviewed provider source hashes matched.

The SDK follow-up reviewed `de9be02`. The package manifest pins match the
SDK cohort. The existing provider source hashes match the preceding review.

The declaration refresh advances the peer manifest pins for
ziran/bytes@346b36e1d0ea, ziran/host@3e9b517b8be8.

The manifest follow-up at `a03f54016e67` verified the description edit.
All other manifest fields and reviewed source fingerprints matched.

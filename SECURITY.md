# Security

**No one has independently reviewed this code.** Tests show that it computes
the right answers. They cannot show that it is safe. Keep OpenSSL or another
reviewed library wherever real secrets are involved.

## What the tests cover

- **Results.** `tests/test.py` runs Project Wycheproof's vectors, at a pinned
  revision, for all primitives they cover, including forged tags and
  signatures, noncanonical values and small-order points. It compares random
  inputs of many lengths with OpenSSL, and XChaCha20-Poly1305 with libsodium.
- **Timing.** `tests/timing.py` lists every instruction address and memory
  address the compiled program touches, using Valgrind. The lists must be
  identical for different secrets. It checks HMAC, PBKDF2, HKDF, sealing with
  all three AEADs, X25519, Ed25519 signing and `equal`.

## What they do not cover

- Instructions whose own duration depends on operands. The code relies on
  64-bit multiplication taking constant time, as it does on current x86-64.
- CPUs other than x86-64, other build options, and engines other than
  `wtime-aot`. A JIT may introduce branches of its own.
- Power use, faults and speculative execution.
- Opening AEAD messages, whose timing reveals whether the tag was valid, as
  the result does.

## What a caller must know

- Secrets are **not erased** from memory after use.
- The library creates no keys. Pass keys and seeds from the operating system,
  such as `os`'s `random_bytes`. Only `seal_secret` draws random bytes
  itself, and only for its nonce.
- Reusing a nonce with the same key breaks every AEAD here. Only
  `seal_secret` picks the nonce itself. The others leave it to the caller.
- `open_secret` cannot tell that a sealed secret was replaced by an older one
  made with the same key and context.
- `ed25519_verify` refuses public keys and R values of small order, which
  RFC 8032 allows and OpenSSL accepts.

## What a review should start with

1. The limb bounds in `src/crypto/field25519.goose` and their use in
   `ed25519.goose`.
2. `scalar_reduce` and `scalar_mul_add` in `ed25519.goose`.
3. The carries and the last subtraction in `poly1305.goose`.
4. The masked products in `aes_gcm.goose`.

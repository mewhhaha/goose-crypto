# Security

**No one has independently reviewed this code.** Tests show that it computes
the right answers. They cannot show that it is safe. Keep OpenSSL or another
reviewed library wherever real secrets are involved.

## What the tests cover

- **Results.** `tests/test.py` runs Project Wycheproof's vectors, at a pinned
  revision, for all primitives they cover, including forged tags and
  signatures, noncanonical values, small-order points and points off the
  curve. It compares random inputs of many lengths with OpenSSL, and
  XChaCha20-Poly1305 with libsodium.
  Argon2id also has to match RFC 9106's test vector.
- **Timing.** `tests/timing.py` lists every instruction address and memory
  address the compiled program touches, using Valgrind. The lists must be
  identical for different secrets. It checks BLAKE2b, MD5, HMAC, PBKDF2, HKDF,
  sealing with all three AEADs, AES counter mode, the TLS 1.2 key derivation, X25519,
  Ed25519 signing, P-256 key exchange, ECDSA signing and `equal`.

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
- Argon2id is not constant time, by design. After the first half of its first
  pass, the password decides which memory it reads. Someone who shares the
  CPU's cache may use that to test guesses for less memory. The password also
  stays in memory, like every secret here.
- Reusing a nonce with the same key breaks every AEAD here. Only
  `seal_secret` picks the nonce itself. The others leave it to the caller.
- `open_secret` cannot tell that a sealed secret was replaced by an older one
  made with the same key and context.
- `ed25519_verify` refuses public keys and R values of small order, which
  RFC 8032 allows and OpenSSL accepts.

- `p256_public`, `p256_shared` and `ecdsa_p256_sign` return early if a private
  key is 0 or not below the group order. That reveals only that the key was
  unusable.
- ECDSA nonces are deterministic (RFC 6979), so a weak random generator cannot
  leak the key through them. An attacker who can disturb the hardware while
  the same digest is signed twice may still learn it.
- `ecdsa_p256_verify` accepts both `s` and its negation, as the standard
  allows. Do not use a signature as a unique identifier.
- `aes_ctr32_xor` protects nothing against changes. Pair it with a MAC, as
  SRTP does, and never reuse a counter block with the same key.
- MD5 is broken for every purpose. It is here because TURN derives its
  long-term credentials with it.
- SHA-1 is broken for signatures and fingerprints. It is here for HMAC-SHA1
  in SRTP and STUN.

## What a review should start with

1. The limb bounds in `src/crypto/field25519.goose` and their use in
   `ed25519.goose`.
2. `scalar_reduce` and `scalar_mul_add` in `ed25519.goose`.
3. The carries and the last subtraction in `poly1305.goose`.
4. The masked products in `aes_gcm.goose`.
5. The limb bounds in `mont_mul` in `montgomery.goose` and `p256_field_mul` in
   `p256.goose`, and the nonce generation in `ecdsa_p256_sign`.
6. The choice of blocks in `argon2_segment` in `argon2.goose`.

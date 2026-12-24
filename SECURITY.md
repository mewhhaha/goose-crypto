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
- **Erasing.** `tests/erase.py` runs each operation with different secrets and
  compares all memory the program can write, and all registers. Nothing that
  depends on the secret may be left. It covers every operation that takes a
  key, in programs built by `wtime-aot` and through C by Clang, each at `-O0`
  and `-O2`.

## What they do not cover

- Instructions whose own duration depends on operands. The code relies on
  64-bit multiplication taking constant time, as it does on current x86-64.
- CPUs other than x86-64, other build options, and engines other than
  `wtime-aot`. A JIT may introduce branches of its own.
- Power use, faults and speculative execution.
- Opening AEAD messages, whose timing reveals whether the tag was valid, as
  the result does.

## What a caller must know

- Operations with a key erase their working memory before they return. What
  that leaves to you is under [Erasing secrets](#erasing-secrets).
- The library creates no keys. Pass keys and seeds from the operating system,
  such as `os`'s `random_bytes`. Only `seal_secret` draws random bytes
  itself, and only for its nonce.
- Argon2id is not constant time, by design. After the first half of its first
  pass, the password decides which memory it reads. Someone who shares the
  CPU's cache may use that to test guesses for less memory.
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

## Erasing secrets

The functions meant for callers that take a key, password or private key erase
their working memory before they return: arrays, structs, Argon2id's memory, and
what the compiler saved on the stack or left in registers. The building blocks
do not, because the functions that use them do. If you call one yourself, such as
`chacha20_xor`, `poly1305`, `aes_block` or anything named `..._core`, call
`wipe_stack` afterwards. You erase what is yours:

- **Your own keys and results**, with `wipe` from `crypto.wipe`.
- **Key states** (`Aes`, `AesGcm`, `Hmac`), with `wipe_state`. `finish` erases an
  `Hmac` itself. `aes_keyed`, `aes_gcm_keyed` and `hmac_keyed` return the state
  by value, which can leave a second copy in your function's frame. Use
  `aes_set_key`, `aes_gcm_set_key` and `hmac_set_key` instead, which fill a
  state of yours in place.
- **Results returned by value**, such as those of `hmac_sha256` and
  `x25519_public`, can leave a copy in the same way. Functions that write to an
  `out` slice do not.
- **Plain hashes** erase nothing, because most of what they hash is public. After
  hashing a secret, call `wipe_state` on the state if you kept one, and
  `wipe_stack`. The same goes for `update` on an `Hmac`, until `finish`.

Erasing cannot guarantee that no copy exists. It does not reach:

- Memory during an operation, or after a crash or abort in the middle of one.
- Copies the operating system made: swap, hibernation, core dumps, and registers
  it saved when it switched threads.
- Copies outside this library, such as input buffers, a growable array that
  moved when it grew, and the terminal or file the secret came from.
- Values your own code leaves on the stack.

Goose has no write that a compiler must keep, so `wipe.goose` writes in a way
that today's compilers cannot see through. That is tested, not guaranteed. The
same C code, compiled by hand, also passed with Clang at `-O1` and `-O3` and with
GCC at `-O2` and `-O3`. It **fails** if you let goosew optimize the C code and then
compile that without optimization, since the stack then grows past what is erased.
Run `tests/erase.py` on your own build if you use another compiler or other
options.

## Starting a review

[docs/review.md](docs/review.md) tells an outside reviewer what the code is for,
whom it should withstand, where to look first and how to repeat every check.

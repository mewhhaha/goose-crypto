# Guide for a security reviewer

This library has had no independent review. This page gives an outside
reviewer what they need to start one. [SECURITY.md](../SECURITY.md) lists what
callers must know, and a review should challenge every claim there.

## What the review is for

The first uses it is meant for are storing secrets on disk with
`crypto.secret`, and WebRTC, whose DTLS and SRTP need P-256, AES-GCM, HMAC and
the TLS 1.2 key derivation. Nothing should rely on it before a review.

The question to answer is: **may this code protect real secrets, and if not
yet, what has to change?** If the time is short, review in this order, and say
which parts were covered:

1. Storing secrets: `secret`, `xchacha20_poly1305`, `chacha20_poly1305`,
   `chacha20`, `poly1305`, `argon2`, `blake2b`, `support` and `wipe`.
2. WebRTC: `p256`, `montgomery`, `aes`, `aes_gcm`, `hmac`, `sha1`, `sha256`,
   `tls12` and `md5`.
3. The rest: `x25519`, `ed25519`, `field25519`, `sha512` and `kdf`.

Out of scope: `crc32`, which has no security purpose, and programs that use the
library.

## Whom it should withstand

- Someone who sees and changes everything sent or stored, picks messages and
  public keys, and gets unlimited tries.
- Someone who measures how long operations take, also over a network, or who
  shares the CPU's caches. Argon2id is an exception, as its design requires.
- Someone who reads the program's memory **after** an operation, for example
  from a crash dump or through a bug elsewhere in the program.

It does not try to withstand someone who reads the program's memory during an
operation, controls the operating system, measures power use, or causes
faults. It has no defence of its own against speculative execution attacks.

## The code

All of it is in [src/crypto](../src/crypto): about 4,200 lines of
[Goose](https://github.com/mewhhaha/goose-to-wasm), with no C and no
assembly. Nothing outside the Goose standard library is used. Random bytes come
from the operating system through `os`'s `random_bytes`, and only
`seal_secret` asks for them.

| Files | Lines | Specification |
|---|---:|---|
| `sha1`, `sha256`, `sha512` | 510 | FIPS 180-4 |
| `md5` | 90 | RFC 1321 |
| `blake2b`, `argon2` | 550 | RFC 7693, RFC 9106 |
| `hmac`, `kdf`, `tls12` | 270 | RFC 2104, RFC 5869, RFC 8018, RFC 5246 section 5 |
| `chacha20`, `poly1305`, `chacha20_poly1305` | 290 | RFC 8439 |
| `xchacha20_poly1305` | 70 | draft-irtf-cfrg-xchacha-03 |
| `secret` | 80 | the format is described in the file |
| `aes`, `aes_gcm` | 540 | FIPS 197, SP 800-38A, SP 800-38D |
| `field25519`, `x25519`, `ed25519` | 810 | RFC 7748, RFC 8032 |
| `montgomery`, `p256` | 770 | SP 800-186, FIPS 186-5, SEC 1, RFC 6979 |
| `wipe`, `support` | 260 | the design is described in the files |

Goose reads much like C or Rust. A few things differ from both:

- Integers wrap on overflow. Array accesses are bounds-checked, and the
  program aborts if one fails.
- `x as T` and `x as! T` convert, and drop the bits that do not fit.
- `T[:]` is a slice, `T[>..]` a growable array, and `T&` a reference.
- The last expression of a function without `return` is its result.

What runs is not this source but the result of two compilers: `goosew` to Wasm
and `wtime-aot` to x86-64, at the versions that [build.sh](../build.sh) pins
by hash. Neither has been reviewed either. That is why the timing and erasing
tests look at the compiled program.

## Where to look first

1. The limb bounds in `field25519.goose` and their use in `ed25519.goose`.
2. `scalar_reduce` and `scalar_mul_add` in `ed25519.goose`.
3. The carries and the last subtraction in `poly1305.goose`.
4. The masked products in `aes_gcm.goose`, and the bit-sliced S-box in
   `aes.goose`.
5. The limb bounds in `mont_mul` in `montgomery.goose` and `p256_field_mul` in
   `p256.goose`, the special cases of `p256_add` and `p256_double`, and the
   nonce generation in `ecdsa_p256_sign`.
6. The choice of blocks in `argon2_segment` in `argon2.goose`.
7. The format, and what is authenticated, in `secret.goose`.
8. Whether `wipe.goose` really erases, and whether a compiler could undo it.

Some questions the tests cannot answer:

- Are the bounds stated next to the field arithmetic right for every input?
  Random tests rarely reach the largest limbs.
- Are there inputs for which the interface is easy to misuse?
- Do multiplications and shifts take constant time on the CPUs that matter?
- Is a result that a function returns by value, which can leave a copy in the
  caller's frame, acceptable?

## Repeating the checks

This needs Linux on x86-64, Clang, Valgrind and Python 3. The first build
downloads the two pinned compilers, and the first test downloads the pinned
test vectors.

```sh
python3 -m pip install -r tests/requirements.txt
./build.sh tests/driver.goose tests/secrets.goose tests/erase.goose
./build.sh --clang tests/erase.goose
python3 tests/test.py       # a few seconds
python3 tests/erase.py      # about ten seconds
python3 tests/timing.py     # a few minutes
```

Run it again with `GOOSE_OPT=-O0` in the environment. GitHub runs both for
every change. The compiled programs are in `build`: `.elf` is the one that
matters, and `objdump -d` can read it. `goosew --target c` gives C for tools
that analyse C.

| Check | What it shows | What it leaves open |
|---|---|---|
| `test.py` | Right answers for the Wycheproof vectors, and the same as OpenSSL and libsodium for random inputs | Rare carries, and inputs nobody thought of |
| `timing.py` | The same instructions and addresses for six secrets | Other secrets, slow instructions, other CPUs |
| `erase.py` | No byte in memory or registers that depends on the secret | Other compilers and options, see SECURITY.md |

Every check so far, and the code itself, comes from the same source: Claude, an
AI model, in separate sessions. One of those sessions repeated the P-256,
Argon2id and BLAKE2b comparisons with test programs of its own. **None of
that replaces a reviewer.** No fuzzing with coverage and no formal proof has
been done.

## What to hand over

- The commit that was reviewed, and which files were covered.
- Each finding with its severity, the place, and an input or argument that
  shows it.
- Whether the first uses above are safe, and under which conditions.

Report anything that could be exploited privately to the owner of the
repository, not in a public issue. The same reviewer should check the fixes.
Then the commit that was reviewed and its open points belong in SECURITY.md,
since later changes are not covered.

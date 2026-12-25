# goose-crypto

Cryptography for Goose programs, written in Goose without any C: hashing,
message authentication, key derivation, encryption, key exchange and
signatures. It is meant to replace the separate copies in DD, goose-https,
Pen and Squid, and in time their use of OpenSSL.

**This is a first version that nobody has independently reviewed. Do not
protect real secrets with it yet.** See [SECURITY.md](SECURITY.md) for what
the tests cover, and [docs/review.md](docs/review.md) if you can review it.

| Import | Provides |
|---|---|
| `crypto.secret` | `seal_secret` and `open_secret`, for storing secrets |
| `crypto.sha256` | SHA-256 |
| `crypto.sha512` | SHA-384 and SHA-512 |
| `crypto.hmac` | HMAC over any of the hashes here |
| `crypto.kdf` | HKDF and PBKDF2 over any of the SHA-2 hashes |
| `crypto.argon2` | Argon2id, for making a key from a password |
| `crypto.blake2b` | BLAKE2b |
| `crypto.chacha20_poly1305` | ChaCha20-Poly1305 |
| `crypto.xchacha20_poly1305` | The same with a 24-byte nonce, safe to pick at random |
| `crypto.aes_gcm` | AES-GCM with 128, 192 or 256-bit keys |
| `crypto.x25519` | X25519 key exchange |
| `crypto.ed25519` | Ed25519 signatures |
| `crypto.p256` | P-256 ECDH key exchange and ECDSA signatures |
| `crypto.aes` | `aes_ctr32_xor`, AES counter mode without a tag |
| `crypto.sha1` | SHA-1 and HMAC-SHA1, for SRTP and STUN only |
| `crypto.md5` | MD5, for TURN's passwords only |
| `crypto.tls12` | The TLS and DTLS 1.2 key derivation |
| `crypto.crc32` | CRC-32, a checksum without security |
| `crypto.wipe` | `wipe`, `wipe_state` and `wipe_stack`, for erasing secrets |
| `crypto.support` | `equal`, a comparison that does not reveal where bytes differ |

P-384, RSA, X.509 and the TLS protocol are not included. For those in Goose,
see [SorinS/goose-crypto](https://github.com/SorinS/goose-crypto), an unrelated
and much larger project of the same name. Its recent versions rely on C
helpers, which the direct Wasm path cannot link.

## Use

Place [src/crypto](src/crypto) next to your program's main file.

```goose
import std;
import os;
import crypto.sha256;
import crypto.hmac;
import crypto.chacha20_poly1305;

fn main() {
    // One call, or pieces as they arrive.
    let digest = crypto::sha256("hello world");
    var state = crypto::Sha256 {};
    crypto::update(state, "hello ");
    crypto::update(state, "world");
    var again: u8[32] = [0; 32];
    crypto::finish(state, again);
    assert(again == digest);

    var key: u8[32] = [0; 32];
    var nonce: u8[12] = [0; 12];
    assert(random_bytes(key) && random_bytes(nonce));
    let mac = crypto::hmac_sha256(key, "message");
    assert(crypto::equal(mac, crypto::hmac_sha256(key, "message")));

    // Encryption happens in place. Never use a nonce twice with one key.
    var text: u8[>..] = [];
    text.append("secret");
    var tag: u8[16] = [0; 16];
    crypto::chacha20_poly1305_seal(key, nonce, "header", text, tag);
    assert(crypto::chacha20_poly1305_open(key, nonce, "header", text, tag));
    assert(text == "secret");
}
```

To store a secret, use `crypto.secret`. It picks the nonce for you:

```goose
import std;
import os;
import crypto.secret;

fn main() {
    var key: u8[32] = [0; 32];      // keep it somewhere safer than the secret
    assert(random_bytes(key));
    var sealed: u8[>..] = [];
    assert(crypto::seal_secret(key, "mail password", "hunter2", sealed));

    var secret: u8[>..] = [];
    assert(crypto::open_secret(key, "mail password", sealed, secret));
    assert(secret == "hunter2");
    assert(!crypto::open_secret(key, "bank password", sealed, secret));
}
```

The second argument says what the secret is for, so that nobody can swap one
sealed secret for another. The library leaves it to you where the key lives.
It must be random, or come from a password through Argon2id:

```goose
import std;
import os;
import crypto.argon2;

fn main() {
    var salt: u8[16] = [0; 16];     // store it next to the sealed secret
    assert(random_bytes(salt));
    var key: u8[32] = [0; 32];
    assert(crypto::argon2id(crypto::Argon2 {}, "a long password", salt, key));
}
```

`Argon2 {}` costs 64 MiB of memory, three passes and four lanes, which
[RFC 9106](https://www.rfc-editor.org/rfc/rfc9106#section-4) recommends when
its first choice of 2 GiB is too much. Set `memory` (in KiB), `passes` and
`lanes` to change that, and store them too, because the same password gives
another key at another cost. The memory comes from one of the program's stacks,
where goosew reserves 64 MiB by default. That is slightly too little, so build
with `--wasm-stack-reserve 256M`, as `build.sh` does, or the program aborts.

P-256 is there for protocols that require it, such as WebRTC's DTLS. A
private key is 32 random bytes and a public key is a 65-byte uncompressed
point:

```goose
import std;
import os;
import crypto.p256;
import crypto.sha256;

fn main() {
    var secret: u8[32] = [0; 32];
    var public: u8[65] = [0; 65];
    loop {
        assert(random_bytes(secret));
        // False for about one draw in 2^32. Then draw again.
        if crypto::p256_public(secret, public) { break; }
    }

    // False if the peer's key is not a point on the curve.
    var shared: u8[32] = [0; 32];
    assert(crypto::p256_shared(secret, public, shared));

    let digest = crypto::sha256("message");
    var signature: u8[64] = [0; 64];        // r, then s
    assert(crypto::ecdsa_p256_sign(secret, digest, signature));
    assert(crypto::ecdsa_p256_verify(public, digest, signature));

    var der: u8[>..] = [];                  // as certificates and TLS want it
    crypto::ecdsa_der_write(signature, der);
}
```

The library erases its own copies of a key before a function returns. Erase
yours with `crypto.wipe`:

```goose
import std;
import os;
import crypto.wipe;
import crypto.aes_gcm;

fn main() {
    var key: u8[32] = [0; 32];
    assert(random_bytes(key));
    var k = crypto::AesGcm {};
    crypto::aes_gcm_set_key(k, key);    // leaves no copy on your stack
    crypto::wipe(key);

    let nonce: u8[12] = [0; 12];
    var text: u8[>..] = [];
    text.append("secret");
    var tag: u8[16] = [0; 16];
    crypto::aes_gcm_seal(k, nonce, "", text, tag);
    crypto::wipe_state(k);
}
```

[SECURITY.md](SECURITY.md#erasing-secrets) says what erasing cannot reach.

[src/hash.goose](src/hash.goose) is a complete program that hashes stdin:

```sh
./build.sh src/hash.goose
./build/hash.elf sha256 < README.md
```

[build.sh](build.sh) downloads and verifies goosew v2026.6-26 and wtime-aot
v0.18.53 on Linux x86-64, then produces a Wasm file and a standalone ELF. If
you build another way, pass `--wasm-sparse-stacks` to goosew. Without it
AES-GCM ran 2.5 times slower and X25519 almost 5 times.

## Speed

**OpenSSL is faster at everything here except BLAKE2b, where the two are about
level.** Against its portable code, bulk SHA-2 and AES-GCM run at 80 to 100%
of the speed, ChaCha20-Poly1305 at two thirds and SHA-1 at a third. Against
its default code, which uses the CPU's SHA and AES instructions, SHA-256 is 6
times slower and AES-GCM about 160 times. Goose cannot reach those instructions
through Wasm. A constant-time AES in software also costs far more than one with
lookup tables, which can leak the key through the cache. P-256 key exchange
and verifying are 7 to 8 times slower than OpenSSL, and signing 20 times.

Erasing secrets adds about 1 µs to each operation with a key. P-256, Ed25519
and Argon2id erase more, but that is too little to measure beside their own
time. It matters only for short messages, where it can more than double the
time.

| Primitive | Input | goose-crypto | OpenSSL | OpenSSL, portable code |
|---|---|---:|---:|---:|
| sha256 | 64 B | 0.48 µs | 0.14 µs | 0.45 µs |
| sha512 | 64 B | 0.32 µs | 0.30 µs | 0.33 µs |
| blake2b | 64 B | 0.20 µs | 0.26 µs | 0.25 µs |
| hmac-sha256 | 64 B | 2.72 µs | 0.23 µs | 0.85 µs |
| hmac-sha1 | 64 B | 3.76 µs | 0.25 µs | 0.43 µs |
| chacha20-poly1305 | 64 B | 1.66 µs | 0.10 µs | 0.13 µs |
| aes-128-gcm | 64 B | 2.39 µs | 0.02 µs | 0.53 µs |
| aes-256-gcm | 64 B | 2.55 µs | 0.02 µs | 0.70 µs |
| sha256 | 16 KiB | 324 MB/s | 1,830 MB/s | 373 MB/s |
| sha512 | 16 KiB | 540 MB/s | 749 MB/s | 603 MB/s |
| blake2b | 16 KiB | 952 MB/s | 916 MB/s | 834 MB/s |
| hmac-sha256 | 16 KiB | 332 MB/s | 1,799 MB/s | 388 MB/s |
| hmac-sha1 | 16 KiB | 234 MB/s | 1,949 MB/s | 722 MB/s |
| chacha20-poly1305 | 16 KiB | 385 MB/s | 3,811 MB/s | 584 MB/s |
| aes-128-gcm | 16 KiB | 104 MB/s | 17,440 MB/s | 125 MB/s |
| aes-256-gcm | 16 KiB | 88 MB/s | 13,820 MB/s | 88 MB/s |
| x25519 | one operation | 84.55 µs | 29.30 µs | 39.08 µs |
| ed25519-sign | one operation | 163.28 µs | 37.78 µs | 38.28 µs |
| ed25519-verify | one operation | 136.27 µs | 110.38 µs | 92.20 µs |
| p256-shared | one operation | 407.75 µs | 50.86 µs | 54.97 µs |
| ecdsa-p256-sign | one operation | 435.04 µs | 21.54 µs | 24.42 µs |
| ecdsa-p256-verify | one operation | 491.65 µs | 64.30 µs | 63.19 µs |
| argon2id | one operation | 277 ms | 165 ms | not measured |

Each number is the fastest of five rounds on one thread of a shared cloud
machine, where other work slows some rounds. goosew was v2026.6-24. With
v2026.6-26 and wtime v0.18.53 the 64 B rows that use a key take 25 to 36% less
time than with the releases before, measured on another machine. Most other rows
change by less than 6%. OpenSSL is 3.0.13 as Ubuntu builds it, except for
Argon2id, where it is the newer one in Python's `cryptography`. The portable
column hides the CPU's crypto and vector instructions from OpenSSL, which
leaves its plain x86-64 code. More lanes do not make Argon2id faster here,
because the library uses one thread. The [samples](docs/benchmarks/speed.tsv)
include every round. To repeat it, run `./build.sh tests/bench.goose` and then
`python3 tests/bench.py`.

Building the test program, which contains every primitive, takes about
0.1 seconds and gives a 300 KB executable.

## Tests

```sh
python3 -m pip install -r tests/requirements.txt
./build.sh tests/driver.goose tests/secrets.goose tests/erase.goose
./build.sh --clang tests/erase.goose
python3 tests/test.py       # Wycheproof vectors and comparison with OpenSSL
python3 tests/erase.py      # needs Clang for the second build
python3 tests/timing.py     # needs Valgrind
```

`timing.py` compares every instruction and memory address the program touches
under different secrets. They must be identical. `erase.py` compares the whole
memory and all registers after an operation. Nothing may depend on the secret.

## License

[MIT](LICENSE)

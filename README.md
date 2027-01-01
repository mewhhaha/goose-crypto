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

[build.sh](build.sh) downloads and verifies goosew v2026.6-38 and wtime-aot
v0.18.64 on Linux x86-64, then produces a Wasm file and a standalone ELF. If
you build another way, pass `--wasm-sparse-stacks` to goosew. Without it
AES-GCM ran 2.5 times slower and X25519 almost 5 times.

## Speed

**OpenSSL is faster at nearly everything here. BLAKE2b is a little faster in
Goose, and SHA-512 of short data about level.** Against its portable code,
bulk SHA-2 runs at 96 to 100% of the speed, AES-GCM at about 80%,
ChaCha20-Poly1305 at two thirds and SHA-1 at 40%. Against its default code,
which uses the CPU's SHA and AES instructions, SHA-256 is 4 times slower and
AES-GCM about 140 times. Goose cannot reach those instructions through Wasm. A
constant-time AES in software also costs far more than one with lookup tables,
which can leak the key through the cache. P-256 key exchange and verifying are
6 to 7 times slower than OpenSSL, and signing 16 times.

Erasing secrets adds about 1 µs to each operation with a key. P-256, Ed25519
and Argon2id erase more, but that is too little to measure beside their own
time. It matters only for short messages, where it can more than double the
time.

| Primitive | Input | goose-crypto | OpenSSL | OpenSSL, portable code |
|---|---|---:|---:|---:|
| sha256 | 64 B | 0.51 µs | 0.21 µs | 0.55 µs |
| sha512 | 64 B | 0.36 µs | 0.38 µs | 0.42 µs |
| blake2b | 64 B | 0.20 µs | 0.31 µs | 0.31 µs |
| hmac-sha256 | 64 B | 2.05 µs | 0.33 µs | 0.84 µs |
| hmac-sha1 | 64 B | 1.92 µs | 0.29 µs | 0.50 µs |
| chacha20-poly1305 | 64 B | 1.16 µs | 0.12 µs | 0.16 µs |
| aes-128-gcm | 64 B | 1.98 µs | 0.03 µs | 0.57 µs |
| aes-256-gcm | 64 B | 2.30 µs | 0.03 µs | 0.74 µs |
| sha256 | 16 KiB | 308 MB/s | 1,265 MB/s | 314 MB/s |
| sha512 | 16 KiB | 485 MB/s | 612 MB/s | 485 MB/s |
| blake2b | 16 KiB | 828 MB/s | 779 MB/s | 769 MB/s |
| hmac-sha256 | 16 KiB | 297 MB/s | 1,250 MB/s | 309 MB/s |
| hmac-sha1 | 16 KiB | 288 MB/s | 1,580 MB/s | 691 MB/s |
| chacha20-poly1305 | 16 KiB | 326 MB/s | 3,625 MB/s | 481 MB/s |
| aes-128-gcm | 16 KiB | 89 MB/s | 12,415 MB/s | 117 MB/s |
| aes-256-gcm | 16 KiB | 73 MB/s | 10,886 MB/s | 90 MB/s |
| x25519 | one operation | 101.78 µs | 36.64 µs | 41.21 µs |
| ed25519-sign | one operation | 177.10 µs | 42.27 µs | 42.45 µs |
| ed25519-verify | one operation | 164.67 µs | 113.99 µs | 113.06 µs |
| p256-shared | one operation | 351.92 µs | 53.47 µs | 57.92 µs |
| ecdsa-p256-sign | one operation | 388.08 µs | 23.74 µs | 27.27 µs |
| ecdsa-p256-verify | one operation | 439.76 µs | 70.21 µs | 76.15 µs |
| argon2id | one operation | 179 ms | 177 ms | not measured |

Each number is the fastest of five rounds on one thread of a shared cloud
machine, where other work slows some rounds. goosew was v2026.6-33 and
wtime-aot v0.18.58. OpenSSL is 3.0.13 as Ubuntu builds it, except for Argon2id,
where it is the newer one in Python's `cryptography`. The portable column hides
the CPU's crypto and vector instructions from OpenSSL, which leaves its plain
x86-64 code. More lanes do not make Argon2id faster here, because the library
uses one thread. The [samples](docs/benchmarks/speed.tsv) include every round.
To repeat it, run `./build.sh tests/bench.goose` and then `python3
tests/bench.py`.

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

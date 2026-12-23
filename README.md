# goose-crypto

Cryptography for Goose programs, written in Goose without any C: hashing,
message authentication, key derivation, encryption, key exchange and
signatures. It is meant to replace the separate copies in DD, goose-https,
Pen and Squid, and in time their use of OpenSSL.

**This is a first version that nobody has independently reviewed. Do not
protect real secrets with it yet.** See [SECURITY.md](SECURITY.md) for what
the tests cover and what a review should look at.

| Import | Provides |
|---|---|
| `crypto.secret` | `seal_secret` and `open_secret`, for storing secrets |
| `crypto.sha256` | SHA-256 |
| `crypto.sha512` | SHA-384 and SHA-512 |
| `crypto.hmac` | HMAC over any of the three hashes |
| `crypto.kdf` | HKDF and PBKDF2 over any of the three hashes |
| `crypto.chacha20_poly1305` | ChaCha20-Poly1305 |
| `crypto.xchacha20_poly1305` | The same with a 24-byte nonce, safe to pick at random |
| `crypto.aes_gcm` | AES-GCM with 128, 192 or 256-bit keys |
| `crypto.x25519` | X25519 key exchange |
| `crypto.ed25519` | Ed25519 signatures |
| `crypto.support` | `equal`, a comparison that does not reveal where bytes differ |

P-256, P-384, RSA, X.509 and TLS are not included. For those in Goose, see
[SorinS/goose-crypto](https://github.com/SorinS/goose-crypto), an unrelated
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
sealed secret for another. The key must be random. To use a password, derive
the key with `pbkdf2` and a stored random salt.

[src/hash.goose](src/hash.goose) is a complete program that hashes stdin:

```sh
./build.sh src/hash.goose
./build/hash.elf sha256 < README.md
```

[build.sh](build.sh) downloads and verifies goosew v2026.6-18 and wtime-aot
v0.18.39 on Linux x86-64, then produces a Wasm file and a standalone ELF. If
you build another way, pass `--wasm-sparse-stacks` to goosew. Without it
AES-GCM ran 2.5 times slower and X25519 almost 5 times.

## Speed

**OpenSSL is faster at everything here.**
Against its portable code, bulk hashing and AES-GCM run at half to two thirds
of the speed, and ChaCha20-Poly1305 at under a third. Against its default
code, which uses the CPU's SHA and AES instructions, SHA-256 is 8 times
slower and AES-GCM about 200 times. Goose cannot reach those instructions through
Wasm. A constant-time AES in software also costs far more than one with
lookup tables, which can leak the key through the cache.

| Primitive | Input | goose-crypto | OpenSSL | OpenSSL, portable code |
|---|---|---:|---:|---:|
| sha256 | 64 B | 0.91 µs | 0.20 µs | 0.50 µs |
| sha512 | 64 B | 0.78 µs | 0.36 µs | 0.39 µs |
| hmac-sha256 | 64 B | 2.41 µs | 0.29 µs | 0.77 µs |
| chacha20-poly1305 | 64 B | 1.19 µs | 0.12 µs | 0.16 µs |
| aes-128-gcm | 64 B | 1.83 µs | 0.02 µs | 0.61 µs |
| aes-256-gcm | 64 B | 2.20 µs | 0.02 µs | 0.76 µs |
| sha256 | 16 KiB | 168 MB/s | 1,403 MB/s | 319 MB/s |
| sha512 | 16 KiB | 267 MB/s | 612 MB/s | 519 MB/s |
| hmac-sha256 | 16 KiB | 162 MB/s | 1,395 MB/s | 320 MB/s |
| chacha20-poly1305 | 16 KiB | 140 MB/s | 3,373 MB/s | 473 MB/s |
| aes-128-gcm | 16 KiB | 66 MB/s | 14,536 MB/s | 99 MB/s |
| aes-256-gcm | 16 KiB | 55 MB/s | 12,072 MB/s | 82 MB/s |
| x25519 | one operation | 109.98 µs | 37.09 µs | 40.45 µs |
| ed25519-sign | one operation | 263.12 µs | 42.77 µs | 42.58 µs |
| ed25519-verify | one operation | 208.02 µs | 114.96 µs | 112.22 µs |

Each number is the fastest of five rounds on one thread of a shared
2.1 GHz Intel Xeon, which slowed some rounds by half. OpenSSL is 3.0.13 as
Ubuntu builds it. The portable column hides the CPU's crypto and vector
instructions from OpenSSL, which leaves its plain x86-64 code. The
[samples](docs/benchmarks/first.tsv) include every round. To repeat it, run
`./build.sh tests/bench.goose` and then `python3 tests/bench.py`.

Building the test program, which contains every primitive, takes about
0.1 seconds and gives a 440 KB executable.

## Tests

```sh
python3 -m pip install -r tests/requirements.txt
./build.sh tests/driver.goose tests/secrets.goose
python3 tests/test.py       # Wycheproof vectors and comparison with OpenSSL
python3 tests/timing.py     # needs Valgrind
```

`timing.py` compares every instruction and memory address the program touches
under different secrets. They must be identical.

## License

[MIT](LICENSE)

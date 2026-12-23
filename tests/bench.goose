// Prints nanoseconds per call for each primitive. See tests/bench.py.
import std;
import os;
import crypto.sha256;
import crypto.sha512;
import crypto.hmac;
import crypto.chacha20_poly1305;
import crypto.aes_gcm;
import crypto.x25519;
import crypto.ed25519;
import crypto.sha1;
import crypto.p256;
import crypto.blake2b;
import crypto.argon2;

const TIME: i64 = 250000000;    // nanoseconds a measurement must last

// Doubles the number of calls until they last long enough. The clock is read
// only around the whole batch, because one reading costs about as much as
// hashing a short message.
fn measure<F>(name: const u8[:], size: i64) {
    var calls: i64 = 1;
    loop {
        let start = clock_ns();
        for _ in calls { F(); }
        let time = clock_ns() - start;
        if time >= TIME {
            print(name, " ", size, " ", time / (calls as! f64));
            return;
        }
        calls *= 2;
    }
}

fn main() {
    var data: u8[16384] = [0; 16384];
    for i in data.len { data[i] = (i * 31) as! u8; }
    let key: u8[32] = [9; 32];
    let nonce: u8[12] = [3; 12];
    var tag: u8[16] = [0; 16];
    let gcm128 = crypto::aes_gcm_keyed(key[..16]);
    let gcm256 = crypto::aes_gcm_keyed(key);
    // Each result feeds the next call so that no work can be dropped.
    for size in [64, 16384] {
        measure("sha256", size) { data[0] = crypto::sha256(data[..size])[0]; };
        measure("sha512", size) { data[0] = crypto::sha512(data[..size])[0]; };
        measure("blake2b", size) { data[0] = crypto::blake2b(data[..size])[0]; };
        measure("hmac-sha256", size) { data[0] = crypto::hmac_sha256(key, data[..size])[0]; };
        measure("hmac-sha1", size) { data[0] = crypto::hmac_sha1(key, data[..size])[0]; };
        measure("chacha20-poly1305", size) {
            crypto::chacha20_poly1305_seal(key, nonce, "", data[..size], tag);
        };
        measure("aes-128-gcm", size) { crypto::aes_gcm_seal(gcm128, nonce, "", data[..size], tag); };
        measure("aes-256-gcm", size) { crypto::aes_gcm_seal(gcm256, nonce, "", data[..size], tag); };
    }
    var secret = key;
    measure("x25519", 0) { secret = crypto::x25519_public(secret); };
    var signature: u8[64] = [0; 64];
    measure("ed25519-sign", 0) { signature = crypto::ed25519_sign(key, signature); };
    let public = crypto::ed25519_public(key);
    signature = crypto::ed25519_sign(key, "message");
    measure("ed25519-verify", 0) { assert(crypto::ed25519_verify(public, "message", signature)); };
    var shared = key;
    var point: u8[65] = [0; 65];
    assert(crypto::p256_public(key, point));
    measure("p256-shared", 0) { assert(crypto::p256_shared(key, point, shared)); };
    measure("ecdsa-p256-sign", 0) { assert(crypto::ecdsa_p256_sign(key, shared, signature)); };
    measure("ecdsa-p256-verify", 0) { assert(crypto::ecdsa_p256_verify(point, shared, signature)); };
    let cost = crypto::Argon2 { lanes: 1 };
    measure("argon2id", 0) { assert(crypto::argon2id(cost, shared, nonce, shared)); };
}

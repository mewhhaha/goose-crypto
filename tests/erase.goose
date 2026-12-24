// Runs one operation with a secret, erases its own copies of the secret, and
// then waits while tests/erase.py searches its memory for what is left.
import std;
import crypto.wipe;
import crypto.support;
import crypto.sha256;
import crypto.sha512;
import crypto.hmac;
import crypto.sha1;
import crypto.md5;
import crypto.blake2b;
import crypto.kdf;
import crypto.tls12;
import crypto.chacha20_poly1305;
import crypto.xchacha20_poly1305;
import crypto.aes;
import crypto.aes_gcm;
import crypto.x25519;
import crypto.ed25519;
import crypto.p256;
import crypto.argon2;
import crypto.secret;

// Keeps a copy of a result, and erases the variable it was returned in.
fn take(out: u8[:], result: u8[:]) {
    crypto::copy_bytes(out[..result.len], result);
    crypto::wipe(result);
}

fn say(word: const u8[:]) {
    print(word);
    flush_stdout();
}

fn main() {
    var input: u8[>..] = [];
    assert(read_stdin(input, 194) && input.len == 194);
    let op = input[0];
    let key = input[1..33];
    let message = input[33..129];
    let peer = input[129..194];     // public: the same in every run
    let nonce: u8[24] = [7; 24];
    var data: u8[96] = [7; 96];
    var tag: u8[16] = [0; 16];
    var out: u8[65] = [0; 65];
    if op == 'h' {
        var r = crypto::hmac_sha256(key, message);
        take(out, r);
    } else if op == '1' {
        var r = crypto::hmac_sha1(key, message);
        take(out, r);
    } else if op == 'H' {
        var r = crypto::hmac_sha512(key, message);
        take(out, r);
    } else if op == 'm' {
        let fresh = crypto::Sha256 {};
        var m = crypto::Hmac<crypto::Sha256> { inner: fresh, outer: fresh };
        crypto::hmac_set_key(m, fresh, key);
        crypto::update(m, "message");
        crypto::finish(m, out[..32]);
    } else if op == '5' {
        var r = crypto::md5(key);
        take(out, r);
    } else if op == '2' {
        var r = crypto::sha256(message);
        take(out, r);
        crypto::wipe_stack();
    } else if op == '3' {
        var r = crypto::sha512(message);
        take(out, r);
        crypto::wipe_stack();
    } else if op == 'b' {
        var r = crypto::blake2b(message);
        take(out, r);
        crypto::wipe_stack();
    } else if op == 'k' {
        crypto::pbkdf2(crypto::Sha256 {}, key, "salt", 3, out[..40]);
    } else if op == 'f' {
        crypto::hkdf(crypto::Sha512 {}, "salt", key, "info", out);
    } else if op == 't' {
        crypto::tls12_prf(crypto::Sha256 {}, key, "label", nonce, out[..40]);
    } else if op == 'c' {
        crypto::chacha20_poly1305_seal(key, nonce[..12], "aad", data, tag);
    } else if op == 'C' {
        crypto::chacha20_poly1305_open(key, nonce[..12], "aad", data, tag);
    } else if op == 'n' {
        crypto::xchacha20_poly1305_seal(key, nonce, "aad", data, tag);
    } else if op == 'N' {
        crypto::xchacha20_poly1305_open(key, nonce, "aad", data, tag);
    } else if op == 'g' || op == 'G' {
        var k = crypto::AesGcm {};
        crypto::aes_gcm_set_key(k, key);
        if op == 'g' { crypto::aes_gcm_seal(k, nonce[..12], "aad", data, tag); }
        else { crypto::aes_gcm_open(k, nonce[..12], "aad", data, tag); }
        crypto::wipe_state(k);
    } else if op == 'r' {
        var a = crypto::Aes {};
        crypto::aes_set_key(a, key[..16]);
        crypto::aes_ctr32_xor(a, nonce[..16], data);
        crypto::wipe_state(a);
    } else if op == 'w' {
        var sealed: u8[>..] = [];
        assert(crypto::seal_secret(key, "context", message, sealed));
        crypto::wipe(sealed[..]);
    } else if op == 'o' {
        var opened: u8[>..] = [];
        data[0] = 1;                // the format's version
        crypto::open_secret(key, "context", data, opened);
    } else if op == 'x' {
        var r = crypto::x25519_public(key);
        take(out, r);
    } else if op == 'X' {
        crypto::x25519(key, peer[1..33], out[..32]);
    } else if op == 'e' {
        var r = crypto::ed25519_public(key);
        take(out, r);
    } else if op == 's' {
        var r = crypto::ed25519_sign(key, "message");
        take(out, r);
    } else if op == 'p' {
        assert(crypto::p256_public(key, out));
    } else if op == 'P' {
        assert(crypto::p256_shared(key, peer, out[..32]));
    } else if op == 'd' {
        assert(crypto::ecdsa_p256_sign(key, data[..32], out[..64]));
    } else if op == 'a' {
        let cost = crypto::Argon2 { memory: 256, passes: 2, lanes: 2 };
        assert(crypto::argon2id(cost, key, nonce[..16], out[..32]));
    } else if op == 'v' {
        // The control: a hash of a secret, and nothing erases the stack.
        var r = crypto::sha256(message);
        take(out, r);
    } else {
        assert(false);
    }
    crypto::wipe(data);
    crypto::wipe(tag);
    crypto::wipe(out);
    crypto::wipe(input[..]);
    // The next input replaces the secret in the runtime's input buffers.
    say("done");
    assert(read_stdin(input, 194));
    say("ready");
    read_stdin(input, 1);
}

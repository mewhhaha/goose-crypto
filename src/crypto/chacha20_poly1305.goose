// The ChaCha20-Poly1305 AEAD (RFC 8439). The key is 32 bytes, the nonce 12
// and the tag 16. Never seal two messages under the same key and nonce.
namespace crypto;

import std;
import crypto.wipe;
import crypto.support;
import crypto.chacha20;
import crypto.poly1305;

fn chacha20_poly1305_tag(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: const u8[:], out: u8[:]) {
    var once: u8[32] = [0; 32];
    chacha20_xor(key, nonce, 0, once);
    var m = poly1305_keyed(once);
    let zeros: u8[16] = [0; 16];
    update(m, aad);
    update(m, zeros[..-aad.len % 16]);
    update(m, data);
    update(m, zeros[..-data.len % 16]);
    var sizes: u8[16] = [0; 16];
    put_u64le(sizes, 0, aad.len as! u64);
    put_u64le(sizes, 8, data.len as! u64);
    update(m, sizes);
    finish(m, out);
}

// Encrypts data in place and writes the tag.
fn chacha20_poly1305_seal(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: u8[:], tag: u8[:]) {
    chacha20_poly1305_seal_core(key, nonce, aad, data, tag);
    wipe_small_stack();
}
recursive fn chacha20_poly1305_seal_core(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: u8[:], tag: u8[:]) {
    if wipe_count == 0 {
        chacha20_poly1305_seal_core(key, nonce, aad, data, tag);
        wipe_count += 1;
    }
    chacha20_xor(key, nonce, 1, data);
    chacha20_poly1305_tag(key, nonce, aad, data, tag);
}

// Checks the tag, then decrypts data in place. On false data is untouched
// and must not be used.
fn chacha20_poly1305_open(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: u8[:], tag: const u8[:]) -> bool {
    let result = chacha20_poly1305_open_core(key, nonce, aad, data, tag);
    wipe_small_stack();
    return result;
}
recursive fn chacha20_poly1305_open_core(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: u8[:], tag: const u8[:]) -> bool {
    if wipe_count == 0 {
        let again = chacha20_poly1305_open_core(key, nonce, aad, data, tag);
        wipe_count += 1;
        return again;
    }
    var want: u8[16] = [0; 16];
    chacha20_poly1305_tag(key, nonce, aad, data, want);
    if !equal(want, tag) { return false; }
    chacha20_xor(key, nonce, 1, data);
    return true;
}

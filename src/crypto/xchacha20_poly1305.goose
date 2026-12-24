// The XChaCha20-Poly1305 AEAD (draft-irtf-cfrg-xchacha-03). The key is 32
// bytes, the nonce 24 and the tag 16. The nonce is long enough to pick at
// random for every message.
namespace crypto;

import std;
import crypto.wipe;
import binary;
import crypto.support;
import crypto.chacha20;
import crypto.chacha20_poly1305;

// HChaCha20: a key for the first 16 bytes of the nonce. It is the ChaCha20
// block without the final addition of the input, which is subtracted here.
fn hchacha20(key: const u8[:], nonce: const u8[:]) -> u8[32] {
    assert(nonce.len == 16);
    var words: u32[16] = [0; 16];
    let first = binary::u32le(nonce, 0);
    chacha20_block(key, nonce[4..], first, words);
    var out: u8[32] = [0; 32];
    put_u32le(out, 0, words[0] - 0x61707865);
    put_u32le(out, 4, words[1] - 0x3320646e);
    put_u32le(out, 8, words[2] - 0x79622d32);
    put_u32le(out, 12, words[3] - 0x6b206574);
    for i in 4 { put_u32le(out, 16 + i * 4, words[12 + i] - binary::u32le(nonce, i * 4)); }
    return out;
}

fn xchacha20_nonce(nonce: const u8[:]) -> u8[12] {
    assert(nonce.len == 24);
    var out: u8[12] = [0; 12];
    copy_bytes(out[4..], nonce[16..]);
    return out;
}

// Encrypts data in place and writes the tag.
fn xchacha20_poly1305_seal(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: u8[:], tag: u8[:]) {
    xchacha20_poly1305_seal_core(key, nonce, aad, data, tag);
    wipe_small_stack();
}
recursive fn xchacha20_poly1305_seal_core(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: u8[:], tag: u8[:]) {
    if wipe_count == 0 {
        xchacha20_poly1305_seal_core(key, nonce, aad, data, tag);
        wipe_count += 1;
    }
    let short = xchacha20_nonce(nonce);
    let subkey = hchacha20(key, nonce[..16]);
    chacha20_poly1305_seal_core(subkey, short, aad, data, tag);
}

// Checks the tag, then decrypts data in place. On false data is untouched
// and must not be used.
fn xchacha20_poly1305_open(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: u8[:], tag: const u8[:]) -> bool {
    let result = xchacha20_poly1305_open_core(key, nonce, aad, data, tag);
    wipe_small_stack();
    return result;
}
recursive fn xchacha20_poly1305_open_core(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: u8[:], tag: const u8[:]) -> bool {
    if wipe_count == 0 {
        let again = xchacha20_poly1305_open_core(key, nonce, aad, data, tag);
        wipe_count += 1;
        return again;
    }
    let short = xchacha20_nonce(nonce);
    let subkey = hchacha20(key, nonce[..16]);
    return chacha20_poly1305_open_core(subkey, short, aad, data, tag);
}

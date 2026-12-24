// Protects a stored secret with one call each way. seal_secret picks a new
// random nonce every time, so the caller cannot reuse one by mistake.
//
// A sealed secret is a version byte, 1, then the 24-byte nonce, the
// ciphertext and the 16-byte tag of XChaCha20-Poly1305.
namespace crypto;

import std;
import crypto.wipe;
import os;
import crypto.support;
import crypto.chacha20;
import crypto.chacha20_poly1305;
import crypto.xchacha20_poly1305;

const SEALED_VERSION: u8 = 1;
// How many bytes longer a sealed secret is than the secret.
const SEALED_EXTRA: i64 = 41;

// Appends the sealed secret to out. key is 32 secret random bytes, not a
// password. context says what the secret is for, such as its name. It is not
// stored or hidden, and open_secret needs the same one, so a sealed secret
// moved to another place does not open there. False, with out unchanged, if
// the operating system has no random bytes to give.
fn seal_secret(key: const u8[:], context: const u8[:], secret: const u8[:], out: u8[>..]&) -> bool {
    let result = seal_secret_core(key, context, secret, out);
    wipe_small_stack();
    return result;
}
recursive fn seal_secret_core(key: const u8[:], context: const u8[:], secret: const u8[:], out: u8[>..]&) -> bool {
    if wipe_count == 0 {
        let again = seal_secret_core(key, context, secret, out);
        wipe_count += 1;
        return again;
    }
    assert(key.len == 32);
    var nonce: u8[24] = [0; 24];
    if !random_bytes(nonce) { return false; }
    let start = out.len;
    out.push(SEALED_VERSION);
    out.append(nonce);
    out.append(secret);
    var tag: u8[16] = [0; 16];
    xchacha20_poly1305_seal_core(key, nonce, context, out[start + 25..], tag);
    out.append(tag);
    return true;
}

// Appends the secret to out. False, with out unchanged, if sealed is not
// intact or was made with another key or context.
fn open_secret(key: const u8[:], context: const u8[:], sealed: const u8[:], out: u8[>..]&) -> bool {
    let result = open_secret_core(key, context, sealed, out);
    wipe_small_stack();
    return result;
}
recursive fn open_secret_core(key: const u8[:], context: const u8[:], sealed: const u8[:], out: u8[>..]&) -> bool {
    if wipe_count == 0 {
        let again = open_secret_core(key, context, sealed, out);
        wipe_count += 1;
        return again;
    }
    assert(key.len == 32);
    if sealed.len < SEALED_EXTRA || sealed[0] != SEALED_VERSION { return false; }
    let nonce = sealed[1..25];
    let body = sealed[25..sealed.len - 16];
    let tag = sealed[sealed.len - 16..];
    // Check before out grows, because it can only grow.
    var want: u8[16] = [0; 16];
    let short = xchacha20_nonce(nonce);
    let subkey = hchacha20(key, nonce[..16]);
    chacha20_poly1305_tag(subkey, short, context, body, want);
    if !equal(want, tag) { return false; }
    let start = out.len;
    out.append(body);
    chacha20_xor(subkey, short, 1, out[start..]);
    return true;
}

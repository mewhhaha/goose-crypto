// HMAC (RFC 2104) over any hash state with update, finish, digest_size and
// block_size.
namespace crypto;

import std;
import crypto.wipe;
import crypto.support;
import crypto.sha256;
import crypto.sha512;

struct Hmac<H> { inner: H, outer: H }

// Erases the key and what was hashed so far.
fn wipe_state<H>(m: Hmac<H>&) {
    wipe_state(m.inner);
    wipe_state(m.outer);
}

// Pass a fresh hash state: hmac_keyed(Sha256 {}, key).
fn hmac_keyed<H>(fresh: H, key: const u8[:]) -> Hmac<H> {
    var m = Hmac<H> { inner: fresh, outer: fresh };
    hmac_set_key(m, fresh, key);
    return m;
}

// Sets m up for a key and drops what it held. Unlike hmac_keyed, it leaves no
// copy of the state on the caller's stack. finish erases m, and so does
// wipe_state.
fn hmac_set_key<H>(m: Hmac<H>&, fresh: H, key: const u8[:]) {
    hmac_set_key_core(m, fresh, key);
    wipe_small_stack();
}
recursive fn hmac_set_key_core<H>(m: Hmac<H>&, fresh: H, key: const u8[:]) {
    if wipe_count == 0 {
        hmac_set_key_core(m, fresh, key);
        wipe_count += 1;
    }
    m.inner = fresh;
    m.outer = fresh;
    var ipad: u8[128] = [0; 128];
    let size = block_size(fresh);
    if key.len > size {
        var k = fresh;
        update(k, key);
        finish(k, ipad[..digest_size(fresh)]);
    } else {
        copy_bytes(ipad[..key.len], key);
    }
    for i in size { ipad[i] ^= 0x36; }
    update(m.inner, ipad[..size]);
    for i in size { ipad[i] ^= 0x36 ^ 0x5c; }
    update(m.outer, ipad[..size]);
}
// For use inside other core functions, whose callers erase the stack.
fn hmac_keyed_core<H>(fresh: H, key: const u8[:]) -> Hmac<H> {
    var m = Hmac<H> { inner: fresh, outer: fresh };
    hmac_set_key_core(m, fresh, key);
    return m;
}

fn update<H>(m: Hmac<H>&, data: const u8[:]) { update(m.inner, data); }

// Writes the tag to out, which must be exactly the hash's digest size. The
// state is spent. Copy it first to reuse the key for another message.
fn finish<H>(m: Hmac<H>&, out: u8[:]) {
    finish_core(m, out);
    wipe_state(m);
    wipe_small_stack();
}
recursive fn finish_core<H>(m: Hmac<H>&, out: u8[:]) {
    if wipe_count == 0 {
        finish_core(m, out);
        wipe_count += 1;
    }
    finish(m.inner, out);
    update(m.outer, out);
    finish(m.outer, out);
}

// One call for the tag of data. out must be exactly the digest size.
fn hmac<H>(fresh: H, key: const u8[:], data: const u8[:], out: u8[:]) {
    hmac_core(fresh, key, data, out);
    wipe_small_stack();
}
recursive fn hmac_core<H>(fresh: H, key: const u8[:], data: const u8[:], out: u8[:]) {
    if wipe_count == 0 {
        hmac_core(fresh, key, data, out);
        wipe_count += 1;
    }
    var m = hmac_keyed_core(fresh, key);
    update(m, data);
    finish_core(m, out);
}

fn hmac_sha256(key: const u8[:], data: const u8[:]) -> u8[32] {
    var out: u8[32] = [0; 32];
    hmac(Sha256 {}, key, data, out);
    return out;
}
fn hmac_sha384(key: const u8[:], data: const u8[:]) -> u8[48] {
    var out: u8[48] = [0; 48];
    hmac(sha384_state(), key, data, out);
    return out;
}
fn hmac_sha512(key: const u8[:], data: const u8[:]) -> u8[64] {
    var out: u8[64] = [0; 64];
    hmac(Sha512 {}, key, data, out);
    return out;
}

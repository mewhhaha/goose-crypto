// HMAC (RFC 2104) over any hash state with update, finish, digest_size and
// block_size.
namespace crypto;

import std;
import crypto.support;
import crypto.sha256;
import crypto.sha512;

struct Hmac<H> { inner: H, outer: H }

// Pass a fresh hash state: hmac_keyed(Sha256 {}, key).
fn hmac_keyed<H>(fresh: H, key: const u8[:]) -> Hmac<H> {
    var m = Hmac<H> { inner: fresh, outer: fresh };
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
    return m;
}

fn update<H>(m: Hmac<H>&, data: const u8[:]) { update(m.inner, data); }

// Writes the tag to out, which must be exactly the hash's digest size. The
// state is spent. Copy it first to reuse the key for another message.
fn finish<H>(m: Hmac<H>&, out: u8[:]) {
    finish(m.inner, out);
    update(m.outer, out);
    finish(m.outer, out);
}

fn hmac_sha256(key: const u8[:], data: const u8[:]) -> u8[32] {
    var out: u8[32] = [0; 32];
    var m = hmac_keyed(Sha256 {}, key);
    update(m, data);
    finish(m, out);
    return out;
}
fn hmac_sha384(key: const u8[:], data: const u8[:]) -> u8[48] {
    var out: u8[48] = [0; 48];
    var m = hmac_keyed(sha384_state(), key);
    update(m, data);
    finish(m, out);
    return out;
}
fn hmac_sha512(key: const u8[:], data: const u8[:]) -> u8[64] {
    var out: u8[64] = [0; 64];
    var m = hmac_keyed(Sha512 {}, key);
    update(m, data);
    finish(m, out);
    return out;
}

// HKDF (RFC 5869) and PBKDF2 (RFC 8018), generic over the hash. Each takes
// a fresh hash state, such as Sha256 {} or sha384_state().
namespace crypto;

import std;
import crypto.support;
import crypto.hmac;

// prk must be exactly the digest size. An empty salt means a block of zeros.
fn hkdf_extract<H>(fresh: H, salt: const u8[:], ikm: const u8[:], prk: u8[:]) {
    var m = hmac_keyed(fresh, salt);
    update(m, ikm);
    finish(m, prk);
}

// Fills okm. False, with okm untouched, beyond 255 digests.
fn hkdf_expand<H>(fresh: H, prk: const u8[:], info: const u8[:], okm: u8[:]) -> bool {
    let size = digest_size(fresh);
    if okm.len > 255 * size { return false; }
    let keyed = hmac_keyed(fresh, prk);
    var t: u8[64] = [0; 64];
    var at: i64 = 0;
    var n: u8 = 0;
    while at < okm.len {
        var m = keyed;
        if n > 0 { update(m, t[..size]); }
        n += 1;
        update(m, info);
        update(m, [n]);
        finish(m, t[..size]);
        let take = min(size, okm.len - at);
        copy_bytes(okm[at..at + take], t[..take]);
        at += take;
    }
    return true;
}

fn hkdf<H>(fresh: H, salt: const u8[:], ikm: const u8[:], info: const u8[:], okm: u8[:]) -> bool {
    var prk: u8[64] = [0; 64];
    let size = digest_size(fresh);
    hkdf_extract(fresh, salt, ikm, prk[..size]);
    return hkdf_expand(fresh, prk[..size], info, okm);
}

// Fills out. False, with out untouched, for fewer than one round or more
// output than the 32-bit block counter covers.
fn pbkdf2<H>(fresh: H, password: const u8[:], salt: const u8[:], rounds: i64, out: u8[:]) -> bool {
    let size = digest_size(fresh);
    if rounds < 1 || out.len > 0xffffffff * size { return false; }
    let keyed = hmac_keyed(fresh, password);
    var u: u8[64] = [0; 64];
    var t: u8[64] = [0; 64];
    var at: i64 = 0;
    var n: u32 = 0;
    while at < out.len {
        n += 1;
        var count: u8[4] = [0; 4];
        put_u32be(count, 0, n);
        var m = keyed;
        update(m, salt);
        update(m, count);
        finish(m, u[..size]);
        copy_bytes(t[..size], u[..size]);
        for _ in rounds - 1 {
            m = keyed;
            update(m, u[..size]);
            finish(m, u[..size]);
            for i in size { t[i] ^= u[i]; }
        }
        let take = min(size, out.len - at);
        copy_bytes(out[at..at + take], t[..take]);
        at += take;
    }
    return true;
}

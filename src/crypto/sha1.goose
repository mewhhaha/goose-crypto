// SHA-1 (FIPS 180-4) and HMAC-SHA1, for protocols that still demand them,
// such as SRTP and STUN. Collisions in SHA-1 are practical, so never use it
// for signatures or fingerprints. HMAC-SHA1 is not known to be broken.
namespace crypto;

import std;
import crypto.wipe;
import binary;
import crypto.support;
import crypto.hmac;

struct Sha1 {
    h: u32[5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0],
    tail: u8[64] = [0; 64],
    used: i64 = 0,      // bytes waiting in tail, always under 64
    size: u64 = 0,      // bytes hashed so far
}

// Erases s. It has to be made again before its next use.
fn wipe_state(s: Sha1&) {
    wipe(s.h);
    wipe(s.tail);
}

fn digest_size(s: const Sha1&) -> i64 { 20 }
fn block_size(s: const Sha1&) -> i64 { 64 }

// Absorbs complete blocks. data.len must be a multiple of 64.
fn sha1_blocks(state: u32[5]&, data: const u8[:]) {
    assert(data.len % 64 == 0);
    var w: u32[80] = [0; 80];
    var at: i64 = 0;
    while at < data.len {
        for i in 16 { w[i] = binary::u32be(data, at + i * 4); }
        for i in 16..80 { w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1); }
        var a = state[0];
        var b = state[1];
        var c = state[2];
        var d = state[3];
        var e = state[4];
        for i in 80 {
            // The choice depends on the round number alone.
            let f = if i < 20 { (d ^ (b & (c ^ d))) + 0x5a827999 }
                else if i < 40 { (b ^ c ^ d) + 0x6ed9eba1 }
                else if i < 60 { ((b & c) | (d & (b | c))) + 0x8f1bbcdc }
                else { (b ^ c ^ d) + 0xca62c1d6 };
            let t = rotl(a, 5) + f + e + w[i];
            e = d;
            d = c;
            c = rotl(b, 30);
            b = a;
            a = t;
        }
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        at += 64;
    }
}

fn update(s: Sha1&, data: const u8[:]) {
    var at: i64 = 0;
    s.size += data.len as u64;
    if s.used > 0 {
        at = min(64 - s.used, data.len);
        copy_bytes(s.tail[s.used..s.used + at], data[..at]);
        s.used += at;
        if s.used < 64 { return; }
        sha1_blocks(s.h, s.tail);
        s.used = 0;
    }
    let whole = (data.len - at) / 64 * 64;
    if whole > 0 { sha1_blocks(s.h, data[at..at + whole]); }
    at += whole;
    s.used = data.len - at;
    copy_bytes(s.tail[..s.used], data[at..]);
}

// Pads, then writes the digest to out, which must be exactly digest_size
// long. The state is spent: start a new one for the next message.
fn finish(s: Sha1&, out: u8[:]) {
    assert(out.len == digest_size(s));
    s.tail[s.used] = 0x80;
    clear_bytes(s.tail[s.used + 1..]);
    if s.used >= 56 {
        sha1_blocks(s.h, s.tail);
        clear_bytes(s.tail);
    }
    put_u64be(s.tail, 56, s.size << 3);
    sha1_blocks(s.h, s.tail);
    for i in out.len / 4 { put_u32be(out, i * 4, s.h[i]); }
}

fn sha1(data: const u8[:]) -> u8[20] {
    var out: u8[20] = [0; 20];
    hash_core(Sha1 {}, data, out);
    return out;
}

fn hmac_sha1(key: const u8[:], data: const u8[:]) -> u8[20] {
    var out: u8[20] = [0; 20];
    hmac(Sha1 {}, key, data, out);
    return out;
}

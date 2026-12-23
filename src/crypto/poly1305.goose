// Poly1305 (RFC 8439) with five 26-bit limbs, so every product fits 64 bits.
namespace crypto;

import std;
import binary;
import crypto.support;

const LIMB26: u64 = 0x3ffffff;

struct Poly1305 {
    r: u64[5],
    h: u64[5] = [0; 5],
    s: u32[4],
    tail: u8[16] = [0; 16],
    used: i64 = 0,
}

// key is 32 bytes and must never authenticate a second message.
fn poly1305_keyed(key: const u8[:]) -> Poly1305 {
    assert(key.len == 32);
    return Poly1305 {
        r: [
            (binary::u32le(key, 0) & 0x3ffffff) as u64,
            ((binary::u32le(key, 3) >> 2) & 0x3ffff03) as u64,
            ((binary::u32le(key, 6) >> 4) & 0x3ffc0ff) as u64,
            ((binary::u32le(key, 9) >> 6) & 0x3f03fff) as u64,
            ((binary::u32le(key, 12) >> 8) & 0x00fffff) as u64,
        ],
        s: [binary::u32le(key, 16), binary::u32le(key, 20), binary::u32le(key, 24), binary::u32le(key, 28)],
    };
}

// high is the bit above each 16-byte block: 1 << 24, or 0 when the caller
// has already placed it.
fn poly1305_blocks(m: Poly1305&, data: const u8[:], high: u64) {
    let r0 = m.r[0];
    let r1 = m.r[1];
    let r2 = m.r[2];
    let r3 = m.r[3];
    let r4 = m.r[4];
    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;
    var h0 = m.h[0];
    var h1 = m.h[1];
    var h2 = m.h[2];
    var h3 = m.h[3];
    var h4 = m.h[4];
    var at: i64 = 0;
    while at < data.len {
        let lo = binary::u64le(data, at);
        let hi = binary::u64le(data, at + 8);
        h0 += lo & LIMB26;
        h1 += (lo >> 26) & LIMB26;
        h2 += ((lo >> 52) | (hi << 12)) & LIMB26;
        h3 += (hi >> 14) & LIMB26;
        h4 += (hi >> 40) | high;
        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2 + (d0 >> 26);
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3 + (d1 >> 26);
        let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4 + (d2 >> 26);
        let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0 + (d3 >> 26);
        h0 = (d0 & LIMB26) + (d4 >> 26) * 5;
        h1 = (d1 & LIMB26) + (h0 >> 26);
        h0 &= LIMB26;
        h2 = d2 & LIMB26;
        h3 = d3 & LIMB26;
        h4 = d4 & LIMB26;
        at += 16;
    }
    m.h = [h0, h1, h2, h3, h4];
}

fn update(m: Poly1305&, data: const u8[:]) {
    var at: i64 = 0;
    if m.used > 0 {
        at = min(16 - m.used, data.len);
        copy_bytes(m.tail[m.used..m.used + at], data[..at]);
        m.used += at;
        if m.used < 16 { return; }
        poly1305_blocks(m, m.tail, 1 << 24);
        m.used = 0;
    }
    let whole = (data.len - at) / 16 * 16;
    if whole > 0 { poly1305_blocks(m, data[at..at + whole], 1 << 24); }
    at += whole;
    m.used = data.len - at;
    copy_bytes(m.tail[..m.used], data[at..]);
}

// Writes the 16-byte tag. The state is spent.
fn finish(m: Poly1305&, out: u8[:]) {
    assert(out.len == 16);
    if m.used > 0 {
        m.tail[m.used] = 1;
        clear_bytes(m.tail[m.used + 1..]);
        poly1305_blocks(m, m.tail, 0);
    }
    // Carry fully, then subtract p = 2^130 - 5 without branching if h >= p.
    var h = m.h;
    var c: u64 = 0;
    for i in 10 {
        let k = i % 5;
        h[k] += c;
        c = h[k] >> 26;
        h[k] &= LIMB26;
        if k == 4 { c *= 5; }
    }
    h[0] += c;
    var g: u64[5] = [0; 5];
    c = 5;
    for i in 5 {
        g[i] = h[i] + c;
        c = g[i] >> 26;
        g[i] &= LIMB26;
    }
    let mask = 0 - c;       // all ones when h + 5 reached 2^130
    for i in 5 { h[i] = (h[i] & ~mask) | (g[i] & mask); }
    let w: u64[4] = [
        (h[0] | (h[1] << 26)) & 0xffffffff,
        ((h[1] >> 6) | (h[2] << 20)) & 0xffffffff,
        ((h[2] >> 12) | (h[3] << 14)) & 0xffffffff,
        ((h[3] >> 18) | (h[4] << 8)) & 0xffffffff,
    ];
    c = 0;
    for i in 4 {
        c += w[i] + m.s[i];
        put_u32le(out, i * 4, c as! u32);
        c >>= 32;
    }
}

fn poly1305(key: const u8[:], data: const u8[:]) -> u8[16] {
    var out: u8[16] = [0; 16];
    var m = poly1305_keyed(key);
    update(m, data);
    finish(m, out);
    return out;
}

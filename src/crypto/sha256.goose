// SHA-256 (FIPS 180-4). The message schedule and the rounds use only
// additions, rotations and logic, so timing depends on the length alone.
namespace crypto;

import std;
import crypto.wipe;
import binary;
import crypto.support;

const SHA256_K: u32[64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    h: u32[8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ],
    tail: u8[64] = [0; 64],
    used: i64 = 0,      // bytes waiting in tail, always under 64
    size: u64 = 0,      // bytes hashed so far
}

// Erases s. It has to be made again before its next use.
fn wipe_state(s: Sha256&) {
    wipe(s.h);
    wipe(s.tail);
}

fn digest_size(s: const Sha256&) -> i64 { 32 }
fn block_size(s: const Sha256&) -> i64 { 64 }

inline fn sha256_round(a: u32, b: u32, c: u32, d: u32, e: u32, f: u32, g: u32, h: u32, kw: u32) -> u32, u32 {
    let t1 = h + kw + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + (g ^ (e & (f ^ g)));
    let t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) | (c & (a | b)));
    return d + t1, t1 + t2;
}

inline fn sha256_expand(w0: u32, w1: u32, w9: u32, w14: u32) -> u32 {
    return w0 + (rotr(w1, 7) ^ rotr(w1, 18) ^ (w1 >> 3)) + w9
        + (rotr(w14, 17) ^ rotr(w14, 19) ^ (w14 >> 10));
}

// Absorbs complete blocks. data.len must be a multiple of 64.
fn sha256_blocks(state: u32[8]&, data: const u8[:]) {
    assert(data.len % 64 == 0);
    var at: i64 = 0;
    while at < data.len {
        let p = data[at..at + 64];
        assert(p.len == 64);
        var w0 = binary::u32be(p, 0);
        var w1 = binary::u32be(p, 4);
        var w2 = binary::u32be(p, 8);
        var w3 = binary::u32be(p, 12);
        var w4 = binary::u32be(p, 16);
        var w5 = binary::u32be(p, 20);
        var w6 = binary::u32be(p, 24);
        var w7 = binary::u32be(p, 28);
        var w8 = binary::u32be(p, 32);
        var w9 = binary::u32be(p, 36);
        var w10 = binary::u32be(p, 40);
        var w11 = binary::u32be(p, 44);
        var w12 = binary::u32be(p, 48);
        var w13 = binary::u32be(p, 52);
        var w14 = binary::u32be(p, 56);
        var w15 = binary::u32be(p, 60);
        var a = state[0];
        var b = state[1];
        var c = state[2];
        var d = state[3];
        var e = state[4];
        var f = state[5];
        var g = state[6];
        var h = state[7];
        {
            let k = SHA256_K[..16];
            assert(k.len == 16);
            d, h = sha256_round(a, b, c, d, e, f, g, h, k[0] + w0);
            c, g = sha256_round(h, a, b, c, d, e, f, g, k[1] + w1);
            b, f = sha256_round(g, h, a, b, c, d, e, f, k[2] + w2);
            a, e = sha256_round(f, g, h, a, b, c, d, e, k[3] + w3);
            h, d = sha256_round(e, f, g, h, a, b, c, d, k[4] + w4);
            g, c = sha256_round(d, e, f, g, h, a, b, c, k[5] + w5);
            f, b = sha256_round(c, d, e, f, g, h, a, b, k[6] + w6);
            e, a = sha256_round(b, c, d, e, f, g, h, a, k[7] + w7);
            d, h = sha256_round(a, b, c, d, e, f, g, h, k[8] + w8);
            c, g = sha256_round(h, a, b, c, d, e, f, g, k[9] + w9);
            b, f = sha256_round(g, h, a, b, c, d, e, f, k[10] + w10);
            a, e = sha256_round(f, g, h, a, b, c, d, e, k[11] + w11);
            h, d = sha256_round(e, f, g, h, a, b, c, d, k[12] + w12);
            g, c = sha256_round(d, e, f, g, h, a, b, c, k[13] + w13);
            f, b = sha256_round(c, d, e, f, g, h, a, b, k[14] + w14);
            e, a = sha256_round(b, c, d, e, f, g, h, a, k[15] + w15);
        }
        for r in 1..4 {
            let k = SHA256_K[r * 16..r * 16 + 16];
            assert(k.len == 16);
            w0 = sha256_expand(w0, w1, w9, w14);
            d, h = sha256_round(a, b, c, d, e, f, g, h, k[0] + w0);
            w1 = sha256_expand(w1, w2, w10, w15);
            c, g = sha256_round(h, a, b, c, d, e, f, g, k[1] + w1);
            w2 = sha256_expand(w2, w3, w11, w0);
            b, f = sha256_round(g, h, a, b, c, d, e, f, k[2] + w2);
            w3 = sha256_expand(w3, w4, w12, w1);
            a, e = sha256_round(f, g, h, a, b, c, d, e, k[3] + w3);
            w4 = sha256_expand(w4, w5, w13, w2);
            h, d = sha256_round(e, f, g, h, a, b, c, d, k[4] + w4);
            w5 = sha256_expand(w5, w6, w14, w3);
            g, c = sha256_round(d, e, f, g, h, a, b, c, k[5] + w5);
            w6 = sha256_expand(w6, w7, w15, w4);
            f, b = sha256_round(c, d, e, f, g, h, a, b, k[6] + w6);
            w7 = sha256_expand(w7, w8, w0, w5);
            e, a = sha256_round(b, c, d, e, f, g, h, a, k[7] + w7);
            w8 = sha256_expand(w8, w9, w1, w6);
            d, h = sha256_round(a, b, c, d, e, f, g, h, k[8] + w8);
            w9 = sha256_expand(w9, w10, w2, w7);
            c, g = sha256_round(h, a, b, c, d, e, f, g, k[9] + w9);
            w10 = sha256_expand(w10, w11, w3, w8);
            b, f = sha256_round(g, h, a, b, c, d, e, f, k[10] + w10);
            w11 = sha256_expand(w11, w12, w4, w9);
            a, e = sha256_round(f, g, h, a, b, c, d, e, k[11] + w11);
            w12 = sha256_expand(w12, w13, w5, w10);
            h, d = sha256_round(e, f, g, h, a, b, c, d, k[12] + w12);
            w13 = sha256_expand(w13, w14, w6, w11);
            g, c = sha256_round(d, e, f, g, h, a, b, c, k[13] + w13);
            w14 = sha256_expand(w14, w15, w7, w12);
            f, b = sha256_round(c, d, e, f, g, h, a, b, k[14] + w14);
            w15 = sha256_expand(w15, w0, w8, w13);
            e, a = sha256_round(b, c, d, e, f, g, h, a, k[15] + w15);
        }
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
        at += 64;
    }
}

fn update(s: Sha256&, data: const u8[:]) {
    var at: i64 = 0;
    s.size += data.len as u64;
    if s.used > 0 {
        at = min(64 - s.used, data.len);
        copy_bytes(s.tail[s.used..s.used + at], data[..at]);
        s.used += at;
        if s.used < 64 { return; }
        sha256_blocks(s.h, s.tail);
        s.used = 0;
    }
    let whole = (data.len - at) / 64 * 64;
    if whole > 0 { sha256_blocks(s.h, data[at..at + whole]); }
    at += whole;
    s.used = data.len - at;
    copy_bytes(s.tail[..s.used], data[at..]);
}

// Pads, then writes the digest to out, which must be exactly digest_size
// long. The state is spent: start a new one for the next message.
fn finish(s: Sha256&, out: u8[:]) {
    assert(out.len == digest_size(s));
    s.tail[s.used] = 0x80;
    clear_bytes(s.tail[s.used + 1..]);
    if s.used >= 56 {
        sha256_blocks(s.h, s.tail);
        clear_bytes(s.tail);
    }
    put_u64be(s.tail, 56, s.size << 3);
    sha256_blocks(s.h, s.tail);
    for i in out.len / 4 { put_u32be(out, i * 4, s.h[i]); }
}

fn sha256(data: const u8[:]) -> u8[32] {
    var out: u8[32] = [0; 32];
    hash_core(Sha256 {}, data, out);
    return out;
}

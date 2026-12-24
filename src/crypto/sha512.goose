// SHA-384 and SHA-512 (FIPS 180-4). The message schedule and the rounds use only
// additions, rotations and logic, so timing depends on the length alone.
namespace crypto;

import std;
import crypto.wipe;
import binary;
import crypto.support;

const SHA512_K: u64[80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

struct Sha512 {
    h: u64[8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ],
    tail: u8[128] = [0; 128],
    used: i64 = 0,      // bytes waiting in tail, always under 128
    size: u64 = 0,      // bytes hashed so far
    digest: i64 = 64,   // 48 for SHA-384
}

// Erases s. It has to be made again before its next use.
fn wipe_state(s: Sha512&) {
    wipe(s.h);
    wipe(s.tail);
}

fn sha384_state() -> Sha512 {
    return Sha512 {
        h: [
            0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
            0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
        ],
        digest: 48,
    };
}

fn digest_size(s: const Sha512&) -> i64 { s.digest }
fn block_size(s: const Sha512&) -> i64 { 128 }

inline fn sha512_round(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64, kw: u64) -> u64, u64 {
    let t1 = h + kw + (rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)) + (g ^ (e & (f ^ g)));
    let t2 = (rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)) + ((a & b) | (c & (a | b)));
    return d + t1, t1 + t2;
}

inline fn sha512_expand(w0: u64, w1: u64, w9: u64, w14: u64) -> u64 {
    return w0 + (rotr(w1, 1) ^ rotr(w1, 8) ^ (w1 >> 7)) + w9
        + (rotr(w14, 19) ^ rotr(w14, 61) ^ (w14 >> 6));
}

// Absorbs complete blocks. data.len must be a multiple of 128.
fn sha512_blocks(state: u64[8]&, data: const u8[:]) {
    assert(data.len % 128 == 0);
    var at: i64 = 0;
    while at < data.len {
        let p = data[at..at + 128];
        assert(p.len == 128);
        var w0 = binary::u64be(p, 0);
        var w1 = binary::u64be(p, 8);
        var w2 = binary::u64be(p, 16);
        var w3 = binary::u64be(p, 24);
        var w4 = binary::u64be(p, 32);
        var w5 = binary::u64be(p, 40);
        var w6 = binary::u64be(p, 48);
        var w7 = binary::u64be(p, 56);
        var w8 = binary::u64be(p, 64);
        var w9 = binary::u64be(p, 72);
        var w10 = binary::u64be(p, 80);
        var w11 = binary::u64be(p, 88);
        var w12 = binary::u64be(p, 96);
        var w13 = binary::u64be(p, 104);
        var w14 = binary::u64be(p, 112);
        var w15 = binary::u64be(p, 120);
        var a = state[0];
        var b = state[1];
        var c = state[2];
        var d = state[3];
        var e = state[4];
        var f = state[5];
        var g = state[6];
        var h = state[7];
        {
            let k = SHA512_K[..16];
            assert(k.len == 16);
            d, h = sha512_round(a, b, c, d, e, f, g, h, k[0] + w0);
            c, g = sha512_round(h, a, b, c, d, e, f, g, k[1] + w1);
            b, f = sha512_round(g, h, a, b, c, d, e, f, k[2] + w2);
            a, e = sha512_round(f, g, h, a, b, c, d, e, k[3] + w3);
            h, d = sha512_round(e, f, g, h, a, b, c, d, k[4] + w4);
            g, c = sha512_round(d, e, f, g, h, a, b, c, k[5] + w5);
            f, b = sha512_round(c, d, e, f, g, h, a, b, k[6] + w6);
            e, a = sha512_round(b, c, d, e, f, g, h, a, k[7] + w7);
            d, h = sha512_round(a, b, c, d, e, f, g, h, k[8] + w8);
            c, g = sha512_round(h, a, b, c, d, e, f, g, k[9] + w9);
            b, f = sha512_round(g, h, a, b, c, d, e, f, k[10] + w10);
            a, e = sha512_round(f, g, h, a, b, c, d, e, k[11] + w11);
            h, d = sha512_round(e, f, g, h, a, b, c, d, k[12] + w12);
            g, c = sha512_round(d, e, f, g, h, a, b, c, k[13] + w13);
            f, b = sha512_round(c, d, e, f, g, h, a, b, k[14] + w14);
            e, a = sha512_round(b, c, d, e, f, g, h, a, k[15] + w15);
        }
        for r in 1..5 {
            let k = SHA512_K[r * 16..r * 16 + 16];
            assert(k.len == 16);
            w0 = sha512_expand(w0, w1, w9, w14);
            d, h = sha512_round(a, b, c, d, e, f, g, h, k[0] + w0);
            w1 = sha512_expand(w1, w2, w10, w15);
            c, g = sha512_round(h, a, b, c, d, e, f, g, k[1] + w1);
            w2 = sha512_expand(w2, w3, w11, w0);
            b, f = sha512_round(g, h, a, b, c, d, e, f, k[2] + w2);
            w3 = sha512_expand(w3, w4, w12, w1);
            a, e = sha512_round(f, g, h, a, b, c, d, e, k[3] + w3);
            w4 = sha512_expand(w4, w5, w13, w2);
            h, d = sha512_round(e, f, g, h, a, b, c, d, k[4] + w4);
            w5 = sha512_expand(w5, w6, w14, w3);
            g, c = sha512_round(d, e, f, g, h, a, b, c, k[5] + w5);
            w6 = sha512_expand(w6, w7, w15, w4);
            f, b = sha512_round(c, d, e, f, g, h, a, b, k[6] + w6);
            w7 = sha512_expand(w7, w8, w0, w5);
            e, a = sha512_round(b, c, d, e, f, g, h, a, k[7] + w7);
            w8 = sha512_expand(w8, w9, w1, w6);
            d, h = sha512_round(a, b, c, d, e, f, g, h, k[8] + w8);
            w9 = sha512_expand(w9, w10, w2, w7);
            c, g = sha512_round(h, a, b, c, d, e, f, g, k[9] + w9);
            w10 = sha512_expand(w10, w11, w3, w8);
            b, f = sha512_round(g, h, a, b, c, d, e, f, k[10] + w10);
            w11 = sha512_expand(w11, w12, w4, w9);
            a, e = sha512_round(f, g, h, a, b, c, d, e, k[11] + w11);
            w12 = sha512_expand(w12, w13, w5, w10);
            h, d = sha512_round(e, f, g, h, a, b, c, d, k[12] + w12);
            w13 = sha512_expand(w13, w14, w6, w11);
            g, c = sha512_round(d, e, f, g, h, a, b, c, k[13] + w13);
            w14 = sha512_expand(w14, w15, w7, w12);
            f, b = sha512_round(c, d, e, f, g, h, a, b, k[14] + w14);
            w15 = sha512_expand(w15, w0, w8, w13);
            e, a = sha512_round(b, c, d, e, f, g, h, a, k[15] + w15);
        }
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
        at += 128;
    }
}

fn update(s: Sha512&, data: const u8[:]) {
    var at: i64 = 0;
    s.size += data.len as u64;
    if s.used > 0 {
        at = min(128 - s.used, data.len);
        copy_bytes(s.tail[s.used..s.used + at], data[..at]);
        s.used += at;
        if s.used < 128 { return; }
        sha512_blocks(s.h, s.tail);
        s.used = 0;
    }
    let whole = (data.len - at) / 128 * 128;
    if whole > 0 { sha512_blocks(s.h, data[at..at + whole]); }
    at += whole;
    s.used = data.len - at;
    copy_bytes(s.tail[..s.used], data[at..]);
}

// Pads, then writes the digest to out, which must be exactly digest_size
// long. The state is spent: start a new one for the next message.
fn finish(s: Sha512&, out: u8[:]) {
    assert(out.len == digest_size(s));
    s.tail[s.used] = 0x80;
    clear_bytes(s.tail[s.used + 1..]);
    if s.used >= 112 {
        sha512_blocks(s.h, s.tail);
        clear_bytes(s.tail);
    }
    put_u64be(s.tail, 112, s.size >> 61);
    put_u64be(s.tail, 120, s.size << 3);
    sha512_blocks(s.h, s.tail);
    for i in out.len / 8 { put_u64be(out, i * 8, s.h[i]); }
}

fn sha512(data: const u8[:]) -> u8[64] {
    var out: u8[64] = [0; 64];
    hash_core(Sha512 {}, data, out);
    return out;
}

fn sha384(data: const u8[:]) -> u8[48] {
    var out: u8[48] = [0; 48];
    hash_core(sha384_state(), data, out);
    return out;
}

// BLAKE2b (RFC 7693) without a key, with digests of 1 to 64 bytes. It uses
// only additions, rotations and logic, so timing depends on the length alone.
namespace crypto;

import std;
import crypto.wipe;
import binary;
import crypto.support;

const BLAKE2B_IV: u64[8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

struct Blake2b {
    // The first word also holds the digest size.
    h: u64[8] = [
        0x6a09e667f2bdc948, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ],
    tail: u8[128] = [0; 128],
    used: i64 = 0,      // bytes waiting in tail, up to a full block
    size: u64 = 0,      // bytes compressed so far
    digest: i64 = 64,
}

// Erases s. It has to be made again before its next use.
fn wipe_state(s: Blake2b&) {
    wipe(s.h);
    wipe(s.tail);
}

// A state for digests of size bytes. A shorter digest is a different hash,
// not the start of a longer one.
fn blake2b_state(size: i64) -> Blake2b {
    assert(size >= 1 && size <= 64);
    var s = Blake2b { digest: size };
    s.h[0] ^= 64 ^ size as! u64;
    return s;
}

fn digest_size(s: const Blake2b&) -> i64 { s.digest }
fn block_size(s: const Blake2b&) -> i64 { 128 }

inline fn blake2b_mix(a: u64, b: u64, c: u64, d: u64, x: u64, y: u64) -> u64, u64, u64, u64 {
    let a1 = a + b + x;
    let d1 = rotr(d ^ a1, 32);
    let c1 = c + d1;
    let b1 = rotr(b ^ c1, 24);
    let a2 = a1 + b1 + y;
    let d2 = rotr(d1 ^ a2, 16);
    let c2 = c1 + d2;
    return a2, rotr(b1 ^ c2, 63), c2, d2;
}

// Absorbs complete blocks. size counts the bytes through each block's end,
// and last is all ones for the final block, otherwise 0.
fn blake2b_blocks(s: Blake2b&, data: const u8[:], last: u64) {
    assert(data.len % 128 == 0);
    var at: i64 = 0;
    while at < data.len {
        let p = data[at..at + 128];
        assert(p.len == 128);
        let m0 = binary::u64le(p, 0);
        let m1 = binary::u64le(p, 8);
        let m2 = binary::u64le(p, 16);
        let m3 = binary::u64le(p, 24);
        let m4 = binary::u64le(p, 32);
        let m5 = binary::u64le(p, 40);
        let m6 = binary::u64le(p, 48);
        let m7 = binary::u64le(p, 56);
        let m8 = binary::u64le(p, 64);
        let m9 = binary::u64le(p, 72);
        let m10 = binary::u64le(p, 80);
        let m11 = binary::u64le(p, 88);
        let m12 = binary::u64le(p, 96);
        let m13 = binary::u64le(p, 104);
        let m14 = binary::u64le(p, 112);
        let m15 = binary::u64le(p, 120);
        var v0 = s.h[0];
        var v1 = s.h[1];
        var v2 = s.h[2];
        var v3 = s.h[3];
        var v4 = s.h[4];
        var v5 = s.h[5];
        var v6 = s.h[6];
        var v7 = s.h[7];
        var v8 = BLAKE2B_IV[0];
        var v9 = BLAKE2B_IV[1];
        var v10 = BLAKE2B_IV[2];
        var v11 = BLAKE2B_IV[3];
        var v12 = BLAKE2B_IV[4] ^ s.size;
        var v13 = BLAKE2B_IV[5];
        var v14 = BLAKE2B_IV[6] ^ last;
        var v15 = BLAKE2B_IV[7];
        v0, v4, v8, v12 = blake2b_mix(v0, v4, v8, v12, m0, m1);
        v1, v5, v9, v13 = blake2b_mix(v1, v5, v9, v13, m2, m3);
        v2, v6, v10, v14 = blake2b_mix(v2, v6, v10, v14, m4, m5);
        v3, v7, v11, v15 = blake2b_mix(v3, v7, v11, v15, m6, m7);
        v0, v5, v10, v15 = blake2b_mix(v0, v5, v10, v15, m8, m9);
        v1, v6, v11, v12 = blake2b_mix(v1, v6, v11, v12, m10, m11);
        v2, v7, v8, v13 = blake2b_mix(v2, v7, v8, v13, m12, m13);
        v3, v4, v9, v14 = blake2b_mix(v3, v4, v9, v14, m14, m15);
        v0, v4, v8, v12 = blake2b_mix(v0, v4, v8, v12, m14, m10);
        v1, v5, v9, v13 = blake2b_mix(v1, v5, v9, v13, m4, m8);
        v2, v6, v10, v14 = blake2b_mix(v2, v6, v10, v14, m9, m15);
        v3, v7, v11, v15 = blake2b_mix(v3, v7, v11, v15, m13, m6);
        v0, v5, v10, v15 = blake2b_mix(v0, v5, v10, v15, m1, m12);
        v1, v6, v11, v12 = blake2b_mix(v1, v6, v11, v12, m0, m2);
        v2, v7, v8, v13 = blake2b_mix(v2, v7, v8, v13, m11, m7);
        v3, v4, v9, v14 = blake2b_mix(v3, v4, v9, v14, m5, m3);
        v0, v4, v8, v12 = blake2b_mix(v0, v4, v8, v12, m11, m8);
        v1, v5, v9, v13 = blake2b_mix(v1, v5, v9, v13, m12, m0);
        v2, v6, v10, v14 = blake2b_mix(v2, v6, v10, v14, m5, m2);
        v3, v7, v11, v15 = blake2b_mix(v3, v7, v11, v15, m15, m13);
        v0, v5, v10, v15 = blake2b_mix(v0, v5, v10, v15, m10, m14);
        v1, v6, v11, v12 = blake2b_mix(v1, v6, v11, v12, m3, m6);
        v2, v7, v8, v13 = blake2b_mix(v2, v7, v8, v13, m7, m1);
        v3, v4, v9, v14 = blake2b_mix(v3, v4, v9, v14, m9, m4);
        v0, v4, v8, v12 = blake2b_mix(v0, v4, v8, v12, m7, m9);
        v1, v5, v9, v13 = blake2b_mix(v1, v5, v9, v13, m3, m1);
        v2, v6, v10, v14 = blake2b_mix(v2, v6, v10, v14, m13, m12);
        v3, v7, v11, v15 = blake2b_mix(v3, v7, v11, v15, m11, m14);
        v0, v5, v10, v15 = blake2b_mix(v0, v5, v10, v15, m2, m6);
        v1, v6, v11, v12 = blake2b_mix(v1, v6, v11, v12, m5, m10);
        v2, v7, v8, v13 = blake2b_mix(v2, v7, v8, v13, m4, m0);
        v3, v4, v9, v14 = blake2b_mix(v3, v4, v9, v14, m15, m8);
        v0, v4, v8, v12 = blake2b_mix(v0, v4, v8, v12, m9, m0);
        v1, v5, v9, v13 = blake2b_mix(v1, v5, v9, v13, m5, m7);
        v2, v6, v10, v14 = blake2b_mix(v2, v6, v10, v14, m2, m4);
        v3, v7, v11, v15 = blake2b_mix(v3, v7, v11, v15, m10, m15);
        v0, v5, v10, v15 = blake2b_mix(v0, v5, v10, v15, m14, m1);
        v1, v6, v11, v12 = blake2b_mix(v1, v6, v11, v12, m11, m12);
        v2, v7, v8, v13 = blake2b_mix(v2, v7, v8, v13, m6, m8);
        v3, v4, v9, v14 = blake2b_mix(v3, v4, v9, v14, m3, m13);
        v0, v4, v8, v12 = blake2b_mix(v0, v4, v8, v12, m2, m12);
        v1, v5, v9, v13 = blake2b_mix(v1, v5, v9, v13, m6, m10);
        v2, v6, v10, v14 = blake2b_mix(v2, v6, v10, v14, m0, m11);
        v3, v7, v11, v15 = blake2b_mix(v3, v7, v11, v15, m8, m3);
        v0, v5, v10, v15 = blake2b_mix(v0, v5, v10, v15, m4, m13);
        v1, v6, v11, v12 = blake2b_mix(v1, v6, v11, v12, m7, m5);
        v2, v7, v8, v13 = blake2b_mix(v2, v7, v8, v13, m15, m14);
        v3, v4, v9, v14 = blake2b_mix(v3, v4, v9, v14, m1, m9);
        v0, v4, v8, v12 = blake2b_mix(v0, v4, v8, v12, m12, m5);
        v1, v5, v9, v13 = blake2b_mix(v1, v5, v9, v13, m1, m15);
        v2, v6, v10, v14 = blake2b_mix(v2, v6, v10, v14, m14, m13);
        v3, v7, v11, v15 = blake2b_mix(v3, v7, v11, v15, m4, m10);
        v0, v5, v10, v15 = blake2b_mix(v0, v5, v10, v15, m0, m7);
        v1, v6, v11, v12 = blake2b_mix(v1, v6, v11, v12, m6, m3);
        v2, v7, v8, v13 = blake2b_mix(v2, v7, v8, v13, m9, m2);
        v3, v4, v9, v14 = blake2b_mix(v3, v4, v9, v14, m8, m11);
        v0, v4, v8, v12 = blake2b_mix(v0, v4, v8, v12, m13, m11);
        v1, v5, v9, v13 = blake2b_mix(v1, v5, v9, v13, m7, m14);
        v2, v6, v10, v14 = blake2b_mix(v2, v6, v10, v14, m12, m1);
        v3, v7, v11, v15 = blake2b_mix(v3, v7, v11, v15, m3, m9);
        v0, v5, v10, v15 = blake2b_mix(v0, v5, v10, v15, m5, m0);
        v1, v6, v11, v12 = blake2b_mix(v1, v6, v11, v12, m15, m4);
        v2, v7, v8, v13 = blake2b_mix(v2, v7, v8, v13, m8, m6);
        v3, v4, v9, v14 = blake2b_mix(v3, v4, v9, v14, m2, m10);
        v0, v4, v8, v12 = blake2b_mix(v0, v4, v8, v12, m6, m15);
        v1, v5, v9, v13 = blake2b_mix(v1, v5, v9, v13, m14, m9);
        v2, v6, v10, v14 = blake2b_mix(v2, v6, v10, v14, m11, m3);
        v3, v7, v11, v15 = blake2b_mix(v3, v7, v11, v15, m0, m8);
        v0, v5, v10, v15 = blake2b_mix(v0, v5, v10, v15, m12, m2);
        v1, v6, v11, v12 = blake2b_mix(v1, v6, v11, v12, m13, m7);
        v2, v7, v8, v13 = blake2b_mix(v2, v7, v8, v13, m1, m4);
        v3, v4, v9, v14 = blake2b_mix(v3, v4, v9, v14, m10, m5);
        v0, v4, v8, v12 = blake2b_mix(v0, v4, v8, v12, m10, m2);
        v1, v5, v9, v13 = blake2b_mix(v1, v5, v9, v13, m8, m4);
        v2, v6, v10, v14 = blake2b_mix(v2, v6, v10, v14, m7, m6);
        v3, v7, v11, v15 = blake2b_mix(v3, v7, v11, v15, m1, m5);
        v0, v5, v10, v15 = blake2b_mix(v0, v5, v10, v15, m15, m11);
        v1, v6, v11, v12 = blake2b_mix(v1, v6, v11, v12, m9, m14);
        v2, v7, v8, v13 = blake2b_mix(v2, v7, v8, v13, m3, m12);
        v3, v4, v9, v14 = blake2b_mix(v3, v4, v9, v14, m13, m0);
        v0, v4, v8, v12 = blake2b_mix(v0, v4, v8, v12, m0, m1);
        v1, v5, v9, v13 = blake2b_mix(v1, v5, v9, v13, m2, m3);
        v2, v6, v10, v14 = blake2b_mix(v2, v6, v10, v14, m4, m5);
        v3, v7, v11, v15 = blake2b_mix(v3, v7, v11, v15, m6, m7);
        v0, v5, v10, v15 = blake2b_mix(v0, v5, v10, v15, m8, m9);
        v1, v6, v11, v12 = blake2b_mix(v1, v6, v11, v12, m10, m11);
        v2, v7, v8, v13 = blake2b_mix(v2, v7, v8, v13, m12, m13);
        v3, v4, v9, v14 = blake2b_mix(v3, v4, v9, v14, m14, m15);
        v0, v4, v8, v12 = blake2b_mix(v0, v4, v8, v12, m14, m10);
        v1, v5, v9, v13 = blake2b_mix(v1, v5, v9, v13, m4, m8);
        v2, v6, v10, v14 = blake2b_mix(v2, v6, v10, v14, m9, m15);
        v3, v7, v11, v15 = blake2b_mix(v3, v7, v11, v15, m13, m6);
        v0, v5, v10, v15 = blake2b_mix(v0, v5, v10, v15, m1, m12);
        v1, v6, v11, v12 = blake2b_mix(v1, v6, v11, v12, m0, m2);
        v2, v7, v8, v13 = blake2b_mix(v2, v7, v8, v13, m11, m7);
        v3, v4, v9, v14 = blake2b_mix(v3, v4, v9, v14, m5, m3);
        s.h[0] ^= v0 ^ v8;
        s.h[1] ^= v1 ^ v9;
        s.h[2] ^= v2 ^ v10;
        s.h[3] ^= v3 ^ v11;
        s.h[4] ^= v4 ^ v12;
        s.h[5] ^= v5 ^ v13;
        s.h[6] ^= v6 ^ v14;
        s.h[7] ^= v7 ^ v15;
        at += 128;
        if at < data.len { s.size += 128; }
    }
}

fn update(s: Blake2b&, data: const u8[:]) {
    if data.len == 0 { return; }
    var at: i64 = 0;
    // The final block needs a flag, so a full tail waits until more arrives.
    if s.used > 0 {
        at = min(128 - s.used, data.len);
        copy_bytes(s.tail[s.used..s.used + at], data[..at]);
        s.used += at;
        if at == data.len { return; }
        s.size += 128;
        blake2b_blocks(s, s.tail, 0);
    }
    let whole = (data.len - at - 1) / 128 * 128;
    if whole > 0 {
        s.size += 128;
        blake2b_blocks(s, data[at..at + whole], 0);
        at += whole;
    }
    s.used = data.len - at;
    copy_bytes(s.tail[..s.used], data[at..]);
}

// Writes the digest to out, which must be exactly digest_size long. The
// state is spent: start a new one for the next message.
fn finish(s: Blake2b&, out: u8[:]) {
    assert(out.len == digest_size(s));
    clear_bytes(s.tail[s.used..]);
    s.size += s.used as! u64;
    blake2b_blocks(s, s.tail, ~0);
    var full: u8[64] = [0; 64];
    for i in 8 { put_u64le(full, i * 8, s.h[i]); }
    copy_bytes(out, full[..out.len]);
}

fn blake2b(data: const u8[:]) -> u8[64] {
    var out: u8[64] = [0; 64];
    hash_core(Blake2b {}, data, out);
    return out;
}

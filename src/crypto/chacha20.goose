// ChaCha20 (RFC 8439). Additions, rotations and XOR only.
namespace crypto;

import std;
import binary;
import crypto.support;

inline fn chacha20_quarter(a0: u32, b0: u32, c0: u32, d0: u32) -> u32, u32, u32, u32 {
    let a1 = a0 + b0;
    let d1 = rotl(d0 ^ a1, 16);
    let c1 = c0 + d1;
    let b1 = rotl(b0 ^ c1, 12);
    let a2 = a1 + b1;
    let d2 = rotl(d1 ^ a2, 8);
    let c2 = c1 + d2;
    return a2, rotl(b1 ^ c2, 7), c2, d2;
}

// The keystream block for one counter value.
fn chacha20_block(key: const u8[:], nonce: const u8[:], counter: u32, out: u32[16]&) {
    assert(key.len == 32 && nonce.len == 12);
    let k0 = binary::u32le(key, 0);
    let k1 = binary::u32le(key, 4);
    let k2 = binary::u32le(key, 8);
    let k3 = binary::u32le(key, 12);
    let k4 = binary::u32le(key, 16);
    let k5 = binary::u32le(key, 20);
    let k6 = binary::u32le(key, 24);
    let k7 = binary::u32le(key, 28);
    let n0 = binary::u32le(nonce, 0);
    let n1 = binary::u32le(nonce, 4);
    let n2 = binary::u32le(nonce, 8);
    var x0: u32 = 0x61707865;
    var x1: u32 = 0x3320646e;
    var x2: u32 = 0x79622d32;
    var x3: u32 = 0x6b206574;
    var x4 = k0;
    var x5 = k1;
    var x6 = k2;
    var x7 = k3;
    var x8 = k4;
    var x9 = k5;
    var x10 = k6;
    var x11 = k7;
    var x12 = counter;
    var x13 = n0;
    var x14 = n1;
    var x15 = n2;
    for _ in 10 {
        x0, x4, x8, x12 = chacha20_quarter(x0, x4, x8, x12);
        x1, x5, x9, x13 = chacha20_quarter(x1, x5, x9, x13);
        x2, x6, x10, x14 = chacha20_quarter(x2, x6, x10, x14);
        x3, x7, x11, x15 = chacha20_quarter(x3, x7, x11, x15);
        x0, x5, x10, x15 = chacha20_quarter(x0, x5, x10, x15);
        x1, x6, x11, x12 = chacha20_quarter(x1, x6, x11, x12);
        x2, x7, x8, x13 = chacha20_quarter(x2, x7, x8, x13);
        x3, x4, x9, x14 = chacha20_quarter(x3, x4, x9, x14);
    }
    out[0] = x0 + 0x61707865;
    out[1] = x1 + 0x3320646e;
    out[2] = x2 + 0x79622d32;
    out[3] = x3 + 0x6b206574;
    out[4] = x4 + k0;
    out[5] = x5 + k1;
    out[6] = x6 + k2;
    out[7] = x7 + k3;
    out[8] = x8 + k4;
    out[9] = x9 + k5;
    out[10] = x10 + k6;
    out[11] = x11 + k7;
    out[12] = x12 + counter;
    out[13] = x13 + n0;
    out[14] = x14 + n1;
    out[15] = x15 + n2;
}

// XORs the keystream into data. The key is 32 bytes and the nonce 12.
// Aborts rather than let the 32-bit block counter wrap and repeat.
fn chacha20_xor(key: const u8[:], nonce: const u8[:], counter: u32, data: u8[:]) {
    assert(data.len as! u64 <= (0x100000000 - counter as u64) * 64);
    var ks: u32[16] = [0; 16];
    var n = counter;
    var at: i64 = 0;
    while at + 64 <= data.len {
        chacha20_block(key, nonce, n, ks);
        let p = data[at..at + 64];
        for i in 16 { put_u32le(p, i * 4, binary::u32le(p, i * 4) ^ ks[i]); }
        n += 1;
        at += 64;
    }
    if at < data.len {
        chacha20_block(key, nonce, n, ks);
        for i in data.len - at { data[at + i] ^= (ks[i / 4] >> ((i % 4) * 8)) as! u8; }
    }
}

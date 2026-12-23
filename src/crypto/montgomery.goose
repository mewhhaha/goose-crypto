// Arithmetic modulo a public odd 256-bit prime, in Montgomery form with
// nine 29-bit limbs. Used for both of P-256's primes.
//
// Every number passed in or out is below the modulus, with each limb below
// 2^29. Nothing here branches or indexes on a value, except mont_power on
// its exponent, which must be public.
namespace crypto;

import std;
import binary;
import crypto.support;

const LIMB29: u64 = 0x1fffffff;

struct Modulus {
    m: u64[9],
    inverse: u64,       // -1/m modulo 2^29
    one: u64[9],        // 2^261 modulo m, which stands for 1
    square: u64[9],     // 2^522 modulo m, which converts into this form
}

struct Mont { v: u64[9] = [0; 9] }

// Subtracts the modulus once if t, which is below twice the modulus, reaches
// it. A borrow is the top bit of a limb that went below zero.
fn mont_reduce(r: Mont&, t: const u64[9]&, m: const Modulus&) {
    let d0 = t[0] - m.m[0];
    let d1 = t[1] - m.m[1] - (d0 >> 63);
    let d2 = t[2] - m.m[2] - (d1 >> 63);
    let d3 = t[3] - m.m[3] - (d2 >> 63);
    let d4 = t[4] - m.m[4] - (d3 >> 63);
    let d5 = t[5] - m.m[5] - (d4 >> 63);
    let d6 = t[6] - m.m[6] - (d5 >> 63);
    let d7 = t[7] - m.m[7] - (d6 >> 63);
    let d8 = t[8] - m.m[8] - (d7 >> 63);
    let keep = 0 - (d8 >> 63);
    r.v[0] = (t[0] & keep) | (d0 & LIMB29 & ~keep);
    r.v[1] = (t[1] & keep) | (d1 & LIMB29 & ~keep);
    r.v[2] = (t[2] & keep) | (d2 & LIMB29 & ~keep);
    r.v[3] = (t[3] & keep) | (d3 & LIMB29 & ~keep);
    r.v[4] = (t[4] & keep) | (d4 & LIMB29 & ~keep);
    r.v[5] = (t[5] & keep) | (d5 & LIMB29 & ~keep);
    r.v[6] = (t[6] & keep) | (d6 & LIMB29 & ~keep);
    r.v[7] = (t[7] & keep) | (d7 & LIMB29 & ~keep);
    r.v[8] = (t[8] & keep) | (d8 & LIMB29 & ~keep);
}

fn mont_add(r: Mont&, a: const Mont&, b: const Mont&, m: const Modulus&) {
    let c0 = a.v[0] + b.v[0];
    let c1 = a.v[1] + b.v[1] + (c0 >> 29);
    let c2 = a.v[2] + b.v[2] + (c1 >> 29);
    let c3 = a.v[3] + b.v[3] + (c2 >> 29);
    let c4 = a.v[4] + b.v[4] + (c3 >> 29);
    let c5 = a.v[5] + b.v[5] + (c4 >> 29);
    let c6 = a.v[6] + b.v[6] + (c5 >> 29);
    let c7 = a.v[7] + b.v[7] + (c6 >> 29);
    let c8 = a.v[8] + b.v[8] + (c7 >> 29);
    let t: u64[9] = [
        c0 & LIMB29, c1 & LIMB29, c2 & LIMB29, c3 & LIMB29, c4 & LIMB29,
        c5 & LIMB29, c6 & LIMB29, c7 & LIMB29, c8,
    ];
    mont_reduce(r, t, m);
}

fn mont_sub(r: Mont&, a: const Mont&, b: const Mont&, m: const Modulus&) {
    let d0 = a.v[0] - b.v[0];
    let d1 = a.v[1] - b.v[1] - (d0 >> 63);
    let d2 = a.v[2] - b.v[2] - (d1 >> 63);
    let d3 = a.v[3] - b.v[3] - (d2 >> 63);
    let d4 = a.v[4] - b.v[4] - (d3 >> 63);
    let d5 = a.v[5] - b.v[5] - (d4 >> 63);
    let d6 = a.v[6] - b.v[6] - (d5 >> 63);
    let d7 = a.v[7] - b.v[7] - (d6 >> 63);
    let d8 = a.v[8] - b.v[8] - (d7 >> 63);
    // Adds the modulus back if the result went below zero.
    let mask = 0 - (d8 >> 63);
    let c0 = (d0 & LIMB29) + (m.m[0] & mask);
    let c1 = (d1 & LIMB29) + (m.m[1] & mask) + (c0 >> 29);
    let c2 = (d2 & LIMB29) + (m.m[2] & mask) + (c1 >> 29);
    let c3 = (d3 & LIMB29) + (m.m[3] & mask) + (c2 >> 29);
    let c4 = (d4 & LIMB29) + (m.m[4] & mask) + (c3 >> 29);
    let c5 = (d5 & LIMB29) + (m.m[5] & mask) + (c4 >> 29);
    let c6 = (d6 & LIMB29) + (m.m[6] & mask) + (c5 >> 29);
    let c7 = (d7 & LIMB29) + (m.m[7] & mask) + (c6 >> 29);
    let c8 = (d8 & LIMB29) + (m.m[8] & mask) + (c7 >> 29);
    r.v[0] = c0 & LIMB29;
    r.v[1] = c1 & LIMB29;
    r.v[2] = c2 & LIMB29;
    r.v[3] = c3 & LIMB29;
    r.v[4] = c4 & LIMB29;
    r.v[5] = c5 & LIMB29;
    r.v[6] = c6 & LIMB29;
    r.v[7] = c7 & LIMB29;
    r.v[8] = c8 & LIMB29;
}

// a * b / 2^261. Each t holds at most 18 products of 58 bits and a carry,
// under 2^63. The result before the last step is below twice the modulus.
fn mont_mul(r: Mont&, a: const Mont&, b: const Mont&, m: const Modulus&) {
    let b0 = b.v[0];
    let b1 = b.v[1];
    let b2 = b.v[2];
    let b3 = b.v[3];
    let b4 = b.v[4];
    let b5 = b.v[5];
    let b6 = b.v[6];
    let b7 = b.v[7];
    let b8 = b.v[8];
    let m0 = m.m[0];
    let m1 = m.m[1];
    let m2 = m.m[2];
    let m3 = m.m[3];
    let m4 = m.m[4];
    let m5 = m.m[5];
    let m6 = m.m[6];
    let m7 = m.m[7];
    let m8 = m.m[8];
    var t0: u64 = 0;
    var t1: u64 = 0;
    var t2: u64 = 0;
    var t3: u64 = 0;
    var t4: u64 = 0;
    var t5: u64 = 0;
    var t6: u64 = 0;
    var t7: u64 = 0;
    var t8: u64 = 0;
    for x in a.v {
        let low = t0 + x * b0;
        let q = ((low & LIMB29) * m.inverse) & LIMB29;
        t0 = t1 + x * b1 + q * m1 + ((low + q * m0) >> 29);
        t1 = t2 + x * b2 + q * m2;
        t2 = t3 + x * b3 + q * m3;
        t3 = t4 + x * b4 + q * m4;
        t4 = t5 + x * b5 + q * m5;
        t5 = t6 + x * b6 + q * m6;
        t6 = t7 + x * b7 + q * m7;
        t7 = t8 + x * b8 + q * m8;
        t8 = 0;
    }
    let c0 = t0;
    let c1 = t1 + (c0 >> 29);
    let c2 = t2 + (c1 >> 29);
    let c3 = t3 + (c2 >> 29);
    let c4 = t4 + (c3 >> 29);
    let c5 = t5 + (c4 >> 29);
    let c6 = t6 + (c5 >> 29);
    let c7 = t7 + (c6 >> 29);
    let c8 = t8 + (c7 >> 29);
    let t: u64[9] = [
        c0 & LIMB29, c1 & LIMB29, c2 & LIMB29, c3 & LIMB29, c4 & LIMB29,
        c5 & LIMB29, c6 & LIMB29, c7 & LIMB29, c8,
    ];
    mont_reduce(r, t, m);
}

// a to a public power, given as 32 big-endian bytes.
fn mont_power(a: const Mont&, exponent: const u8[:], m: const Modulus&) -> Mont {
    var r = Mont { v: m.one };
    for byte in exponent {
        for i in 8 {
            mont_mul(r, r, r, m);
            if (byte >> (7 - i)) & 1 == 1 { mont_mul(r, r, a, m); }
        }
    }
    return r;
}

// 1/a, or 0 for 0.
fn mont_invert(a: const Mont&, m: const Modulus&) -> Mont {
    let plain = Mont { v: m.m };
    var exponent = mont_bytes(plain);
    exponent[31] -= 2;      // both primes end in a byte above 2
    return mont_power(a, exponent, m);
}

// Splits 32 big-endian bytes into limbs, without converting or reducing.
fn mont_limbs(b: const u8[:]) -> Mont {
    assert(b.len == 32);
    let w0 = binary::u64be(b, 24);
    let w1 = binary::u64be(b, 16);
    let w2 = binary::u64be(b, 8);
    let w3 = binary::u64be(b, 0);
    return Mont { v: [
        w0 & LIMB29,
        (w0 >> 29) & LIMB29,
        ((w0 >> 58) | (w1 << 6)) & LIMB29,
        (w1 >> 23) & LIMB29,
        ((w1 >> 52) | (w2 << 12)) & LIMB29,
        (w2 >> 17) & LIMB29,
        ((w2 >> 46) | (w3 << 18)) & LIMB29,
        (w3 >> 11) & LIMB29,
        w3 >> 40,
    ] };
}

fn mont_bytes(a: const Mont&) -> u8[32] {
    var out: u8[32] = [0; 32];
    let v = a.v;
    put_u64be(out, 24, v[0] | (v[1] << 29) | (v[2] << 58));
    put_u64be(out, 16, (v[2] >> 6) | (v[3] << 23) | (v[4] << 52));
    put_u64be(out, 8, (v[4] >> 12) | (v[5] << 17) | (v[6] << 46));
    put_u64be(out, 0, (v[6] >> 18) | (v[7] << 11) | (v[8] << 40));
    return out;
}

// Whether 32 big-endian bytes are below the modulus.
fn mont_in_range(b: const u8[:], m: const Modulus&) -> bool {
    let a = mont_limbs(b);
    var borrow: u64 = 0;
    for i in 9 { borrow = (a.v[i] - m.m[i] - borrow) >> 63; }
    return borrow == 1;
}

// Reads any 32 big-endian bytes and reduces them. Both primes exceed 2^255,
// so one subtraction is enough.
fn mont_read(b: const u8[:], m: const Modulus&) -> Mont {
    var a = mont_limbs(b);
    mont_reduce(a, a.v, m);
    let square = Mont { v: m.square };
    mont_mul(a, a, square, m);
    return a;
}

fn mont_write(a: const Mont&, m: const Modulus&) -> u8[32] {
    var one = Mont {};
    one.v[0] = 1;
    var r = Mont {};
    mont_mul(r, a, one, m);
    return mont_bytes(r);
}

fn mont_is_zero(a: const Mont&) -> bool {
    var d: u64 = 0;
    for x in a.v { d |= x; }
    return d == 0;
}

fn mont_equal(a: const Mont&, b: const Mont&) -> bool {
    var d: u64 = 0;
    for i in 9 { d |= a.v[i] ^ b.v[i]; }
    return d == 0;
}

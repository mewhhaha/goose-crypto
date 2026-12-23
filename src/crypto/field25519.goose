// Arithmetic modulo p = 2^255 - 19 for X25519 and Ed25519. An element is ten
// limbs of alternately 26 and 25 bits, held in u64 so that sums of products
// cannot overflow. Nothing here branches or indexes on a limb's value.
//
// "Reduced" below means what field_carry leaves: every limb within its own
// width, except that limb 1 may run over by up to 2^17, less than 1%.
// field_mul and field_square accept limbs up to 5 times that size and return
// reduced limbs. At that size the largest sum, for limb 0, holds
// 25 * 124.5 * 2^52, just under 2^64.
namespace crypto;

import std;
import binary;
import crypto.support;

const LIMB25: u64 = 0x1ffffff;
const LOW26: u64 = 0x3ffffff;

struct Field { v: u64[10] = [0; 10] }

fn field_small(x: u64) -> Field {
    var r = Field {};
    r.v[0] = x;
    return r;
}

// Carries once around the limbs. Input limbs may use all 64 bits as long as
// adding a carry cannot overflow them.
fn field_carry(r: Field&, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64, a8: u64, a9: u64) {
    let b0 = a0;
    let b1 = a1 + (b0 >> 26);
    let b2 = a2 + (b1 >> 25);
    let b3 = a3 + (b2 >> 26);
    let b4 = a4 + (b3 >> 25);
    let b5 = a5 + (b4 >> 26);
    let b6 = a6 + (b5 >> 25);
    let b7 = a7 + (b6 >> 26);
    let b8 = a8 + (b7 >> 25);
    let b9 = a9 + (b8 >> 26);
    let c0 = (b0 & LOW26) + (b9 >> 25) * 19;
    r.v[0] = c0 & LOW26;
    r.v[1] = (b1 & LIMB25) + (c0 >> 26);
    r.v[2] = b2 & LOW26;
    r.v[3] = b3 & LIMB25;
    r.v[4] = b4 & LOW26;
    r.v[5] = b5 & LIMB25;
    r.v[6] = b6 & LOW26;
    r.v[7] = b7 & LIMB25;
    r.v[8] = b8 & LOW26;
    r.v[9] = b9 & LIMB25;
}

// These are written out per limb because a loop kept its index checks and
// took four times as long.
//
// Adds without carrying, so the bounds of a and b add up.
fn field_add(r: Field&, a: const Field&, b: const Field&) {
    r.v[0] = a.v[0] + b.v[0];
    r.v[1] = a.v[1] + b.v[1];
    r.v[2] = a.v[2] + b.v[2];
    r.v[3] = a.v[3] + b.v[3];
    r.v[4] = a.v[4] + b.v[4];
    r.v[5] = a.v[5] + b.v[5];
    r.v[6] = a.v[6] + b.v[6];
    r.v[7] = a.v[7] + b.v[7];
    r.v[8] = a.v[8] + b.v[8];
    r.v[9] = a.v[9] + b.v[9];
}

// a - b, for reduced b. Adds 2p first so that no limb goes negative, which
// makes each limb at most a's bound plus twice the reduced size.
fn field_sub(r: Field&, a: const Field&, b: const Field&) {
    r.v[0] = a.v[0] + 0x7ffffda - b.v[0];
    r.v[1] = a.v[1] + 0x3fffffe - b.v[1];
    r.v[2] = a.v[2] + 0x7fffffe - b.v[2];
    r.v[3] = a.v[3] + 0x3fffffe - b.v[3];
    r.v[4] = a.v[4] + 0x7fffffe - b.v[4];
    r.v[5] = a.v[5] + 0x3fffffe - b.v[5];
    r.v[6] = a.v[6] + 0x7fffffe - b.v[6];
    r.v[7] = a.v[7] + 0x3fffffe - b.v[7];
    r.v[8] = a.v[8] + 0x7fffffe - b.v[8];
    r.v[9] = a.v[9] + 0x3fffffe - b.v[9];
}

fn field_mul(r: Field&, a: const Field&, b: const Field&) {
    let f0 = a.v[0];
    let f1 = a.v[1];
    let f2 = a.v[2];
    let f3 = a.v[3];
    let f4 = a.v[4];
    let f5 = a.v[5];
    let f6 = a.v[6];
    let f7 = a.v[7];
    let f8 = a.v[8];
    let f9 = a.v[9];
    let g0 = b.v[0];
    let g1 = b.v[1];
    let g2 = b.v[2];
    let g3 = b.v[3];
    let g4 = b.v[4];
    let g5 = b.v[5];
    let g6 = b.v[6];
    let g7 = b.v[7];
    let g8 = b.v[8];
    let g9 = b.v[9];
    let f1x2 = f1 * 2;
    let f3x2 = f3 * 2;
    let f5x2 = f5 * 2;
    let f7x2 = f7 * 2;
    let f9x2 = f9 * 2;
    let g1x19 = g1 * 19;
    let g2x19 = g2 * 19;
    let g3x19 = g3 * 19;
    let g4x19 = g4 * 19;
    let g5x19 = g5 * 19;
    let g6x19 = g6 * 19;
    let g7x19 = g7 * 19;
    let g8x19 = g8 * 19;
    let g9x19 = g9 * 19;
    let h0 = f0 * g0 + f1x2 * g9x19 + f2 * g8x19 + f3x2 * g7x19 + f4 * g6x19
        + f5x2 * g5x19 + f6 * g4x19 + f7x2 * g3x19 + f8 * g2x19 + f9x2 * g1x19;
    let h1 = f0 * g1 + f1 * g0 + f2 * g9x19 + f3 * g8x19 + f4 * g7x19
        + f5 * g6x19 + f6 * g5x19 + f7 * g4x19 + f8 * g3x19 + f9 * g2x19;
    let h2 = f0 * g2 + f1x2 * g1 + f2 * g0 + f3x2 * g9x19 + f4 * g8x19
        + f5x2 * g7x19 + f6 * g6x19 + f7x2 * g5x19 + f8 * g4x19 + f9x2 * g3x19;
    let h3 = f0 * g3 + f1 * g2 + f2 * g1 + f3 * g0 + f4 * g9x19
        + f5 * g8x19 + f6 * g7x19 + f7 * g6x19 + f8 * g5x19 + f9 * g4x19;
    let h4 = f0 * g4 + f1x2 * g3 + f2 * g2 + f3x2 * g1 + f4 * g0
        + f5x2 * g9x19 + f6 * g8x19 + f7x2 * g7x19 + f8 * g6x19 + f9x2 * g5x19;
    let h5 = f0 * g5 + f1 * g4 + f2 * g3 + f3 * g2 + f4 * g1
        + f5 * g0 + f6 * g9x19 + f7 * g8x19 + f8 * g7x19 + f9 * g6x19;
    let h6 = f0 * g6 + f1x2 * g5 + f2 * g4 + f3x2 * g3 + f4 * g2
        + f5x2 * g1 + f6 * g0 + f7x2 * g9x19 + f8 * g8x19 + f9x2 * g7x19;
    let h7 = f0 * g7 + f1 * g6 + f2 * g5 + f3 * g4 + f4 * g3
        + f5 * g2 + f6 * g1 + f7 * g0 + f8 * g9x19 + f9 * g8x19;
    let h8 = f0 * g8 + f1x2 * g7 + f2 * g6 + f3x2 * g5 + f4 * g4
        + f5x2 * g3 + f6 * g2 + f7x2 * g1 + f8 * g0 + f9x2 * g9x19;
    let h9 = f0 * g9 + f1 * g8 + f2 * g7 + f3 * g6 + f4 * g5
        + f5 * g4 + f6 * g3 + f7 * g2 + f8 * g1 + f9 * g0;
    field_carry(r, h0, h1, h2, h3, h4, h5, h6, h7, h8, h9);
}

fn field_square(r: Field&, a: const Field&) {
    let f0 = a.v[0];
    let f1 = a.v[1];
    let f2 = a.v[2];
    let f3 = a.v[3];
    let f4 = a.v[4];
    let f5 = a.v[5];
    let f6 = a.v[6];
    let f7 = a.v[7];
    let f8 = a.v[8];
    let f9 = a.v[9];
    let f0x2 = f0 * 2;
    let f1x2 = f1 * 2;
    let f1x4 = f1 * 4;
    let f2x2 = f2 * 2;
    let f3x2 = f3 * 2;
    let f3x4 = f3 * 4;
    let f4x2 = f4 * 2;
    let f5x19 = f5 * 19;
    let f5x2 = f5 * 2;
    let f5x4 = f5 * 4;
    let f6x19 = f6 * 19;
    let f6x2 = f6 * 2;
    let f7x19 = f7 * 19;
    let f7x2 = f7 * 2;
    let f7x4 = f7 * 4;
    let f8x19 = f8 * 19;
    let f8x2 = f8 * 2;
    let f9x19 = f9 * 19;
    let f9x2 = f9 * 2;
    let h0 = f0 * f0 + f1x4 * f9x19 + f2x2 * f8x19 + f3x4 * f7x19 + f4x2 * f6x19 + f5x2 * f5x19;
    let h1 = f0x2 * f1 + f2x2 * f9x19 + f3x2 * f8x19 + f4x2 * f7x19 + f5x2 * f6x19;
    let h2 = f0x2 * f2 + f1x2 * f1 + f3x4 * f9x19 + f4x2 * f8x19 + f5x4 * f7x19 + f6 * f6x19;
    let h3 = f0x2 * f3 + f1x2 * f2 + f4x2 * f9x19 + f5x2 * f8x19 + f6x2 * f7x19;
    let h4 = f0x2 * f4 + f1x4 * f3 + f2 * f2 + f5x4 * f9x19 + f6x2 * f8x19 + f7x2 * f7x19;
    let h5 = f0x2 * f5 + f1x2 * f4 + f2x2 * f3 + f6x2 * f9x19 + f7x2 * f8x19;
    let h6 = f0x2 * f6 + f1x4 * f5 + f2x2 * f4 + f3x2 * f3 + f7x4 * f9x19 + f8 * f8x19;
    let h7 = f0x2 * f7 + f1x2 * f6 + f2x2 * f5 + f3x2 * f4 + f8x2 * f9x19;
    let h8 = f0x2 * f8 + f1x4 * f7 + f2x2 * f6 + f3x4 * f5 + f4 * f4 + f9x2 * f9x19;
    let h9 = f0x2 * f9 + f1x2 * f8 + f2x2 * f7 + f3x2 * f6 + f4x2 * f5;
    field_carry(r, h0, h1, h2, h3, h4, h5, h6, h7, h8, h9);
}

fn field_squares(r: Field&, a: const Field&, count: i64) {
    var t = a;
    for _ in count { field_square(t, t); }
    r = t;
}

// b must be under 2^20 and a may have limbs of 4 times the reduced size.
fn field_scale(r: Field&, a: const Field&, b: u64) {
    field_carry(r, a.v[0] * b, a.v[1] * b, a.v[2] * b, a.v[3] * b, a.v[4] * b, a.v[5] * b, a.v[6] * b, a.v[7] * b, a.v[8] * b, a.v[9] * b);
}

// a^(2^250 - 1) and a^11, the shared part of both exponentiations below.
fn field_ladder(a: const Field&, a11: Field&) -> Field {
    var a2 = Field {};
    var a9 = Field {};
    var x5 = Field {};      // xN is a^(2^N - 1)
    var x10 = Field {};
    var x20 = Field {};
    var x50 = Field {};
    var x100 = Field {};
    var t = Field {};
    field_square(a2, a);
    field_squares(t, a2, 2);
    field_mul(a9, t, a);
    field_mul(a11, a9, a2);
    field_square(t, a11);
    field_mul(x5, t, a9);
    field_squares(t, x5, 5);
    field_mul(x10, t, x5);
    field_squares(t, x10, 10);
    field_mul(x20, t, x10);
    field_squares(t, x20, 20);
    field_mul(t, t, x20);
    field_squares(t, t, 10);
    field_mul(x50, t, x10);
    field_squares(t, x50, 50);
    field_mul(x100, t, x50);
    field_squares(t, x100, 100);
    field_mul(t, t, x100);
    field_squares(t, t, 50);
    field_mul(t, t, x50);
    return t;
}

// a^(p - 2), which is 1/a, or 0 for 0.
fn field_invert(r: Field&, a: const Field&) {
    var a11 = Field {};
    var t = field_ladder(a, a11);
    field_squares(t, t, 5);
    field_mul(r, t, a11);
}

// a^((p - 5) / 8), used for square roots.
fn field_root_power(r: Field&, a: const Field&) {
    var a11 = Field {};
    var t = field_ladder(a, a11);
    field_squares(t, t, 2);
    field_mul(r, t, a);
}

// Exchanges a and b when flag is 1 and leaves them when it is 0.
fn field_swap(a: Field&, b: Field&, flag: u64) {
    let mask = 0 - flag;
    for i in 10 {
        let t = mask & (a.v[i] ^ b.v[i]);
        a.v[i] ^= t;
        b.v[i] ^= t;
    }
}

// Reads 255 bits, little-endian, and ignores the top bit. Values from p up
// are accepted.
fn field_read(b: const u8[:]) -> Field {
    assert(b.len == 32);
    let w0 = binary::u64le(b, 0);
    let w1 = binary::u64le(b, 8);
    let w2 = binary::u64le(b, 16);
    let w3 = binary::u64le(b, 24);
    return Field { v: [
        w0 & LOW26,
        (w0 >> 26) & LIMB25,
        ((w0 >> 51) | (w1 << 13)) & LOW26,
        (w1 >> 13) & LIMB25,
        (w1 >> 38) & LOW26,
        w2 & LIMB25,
        (w2 >> 25) & LOW26,
        ((w2 >> 51) | (w3 << 13)) & LIMB25,
        (w3 >> 12) & LOW26,
        (w3 >> 38) & LIMB25,
    ] };
}

// Writes the one encoding below p.
fn field_write(a: const Field&) -> u8[32] {
    var t = Field {};
    field_scale(t, a, 1);
    field_scale(t, t, 1);
    // t is now below 2p. Adding 19 overflows 2^255 exactly when t >= p.
    var c: u64 = 19;
    for i in 10 { c = (t.v[i] + c) >> (26 - i % 2); }
    t.v[0] += c * 19;
    c = 0;
    for i in 10 {
        t.v[i] += c;
        c = t.v[i] >> (26 - i % 2);
        t.v[i] &= if i % 2 == 0 { LOW26 } else { LIMB25 };
    }
    var out: u8[32] = [0; 32];
    let v = t.v;
    put_u64le(out, 0, v[0] | (v[1] << 26) | (v[2] << 51));
    put_u64le(out, 8, (v[2] >> 13) | (v[3] << 13) | (v[4] << 38));
    put_u64le(out, 16, v[5] | (v[6] << 25) | (v[7] << 51));
    put_u64le(out, 24, (v[7] >> 13) | (v[8] << 12) | (v[9] << 38));
    return out;
}

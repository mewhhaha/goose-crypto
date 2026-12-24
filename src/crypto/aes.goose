// AES (FIPS 197) forward cipher in counter mode, bitsliced over four blocks
// so that no table index or branch depends on the key or data.
namespace crypto;

import std;
import crypto.wipe;
import binary;
import crypto.support;

// Bit b of every byte is gathered in q[b], where the byte at a row and
// column of block k sits at bit 16 * row + 4 * column + k. ShiftRows is then
// a rotation inside 16-bit lanes and MixColumns uses 16-bit rotations of q.

struct Aes {
    keys: u64[120] = [0; 120],      // eight bit planes for each round key
    rounds: i64 = 0,
}

// Erases the key.
fn wipe_state(a: Aes&) { wipe(a.keys); }

inline fn aes_swap(x: u64, y: u64, low: u64, shift: i64) -> u64, u64 {
    return (x & low) | ((y & low) << shift), ((x >> shift) & low) | (y & ~low);
}

// Turns eight words into bit planes, and back.
fn aes_transpose(q: u64[8]&) {
    let a0, a1 = aes_swap(q[0], q[1], 0x5555555555555555, 1);
    let a2, a3 = aes_swap(q[2], q[3], 0x5555555555555555, 1);
    let a4, a5 = aes_swap(q[4], q[5], 0x5555555555555555, 1);
    let a6, a7 = aes_swap(q[6], q[7], 0x5555555555555555, 1);
    let b0, b2 = aes_swap(a0, a2, 0x3333333333333333, 2);
    let b1, b3 = aes_swap(a1, a3, 0x3333333333333333, 2);
    let b4, b6 = aes_swap(a4, a6, 0x3333333333333333, 2);
    let b5, b7 = aes_swap(a5, a7, 0x3333333333333333, 2);
    q[0], q[4] = aes_swap(b0, b4, 0x0f0f0f0f0f0f0f0f, 4);
    q[1], q[5] = aes_swap(b1, b5, 0x0f0f0f0f0f0f0f0f, 4);
    q[2], q[6] = aes_swap(b2, b6, 0x0f0f0f0f0f0f0f0f, 4);
    q[3], q[7] = aes_swap(b3, b7, 0x0f0f0f0f0f0f0f0f, 4);
}

// The S-box as the 115-gate circuit of Boyer and Peralta
// (https://eprint.iacr.org/2011/332).
fn aes_sub(q: u64[8]&) {
    let x0 = q[7];
    let x1 = q[6];
    let x2 = q[5];
    let x3 = q[4];
    let x4 = q[3];
    let x5 = q[2];
    let x6 = q[1];
    let x7 = q[0];
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;
    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;
    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ ~t62;
    let s7 = t48 ^ ~t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ ~s3;
    let s2 = t55 ^ ~t67;
    q[7] = s0;
    q[6] = s1;
    q[5] = s2;
    q[4] = s3;
    q[3] = s4;
    q[2] = s5;
    q[1] = s6;
    q[0] = s7;
}

inline fn aes_shift_rows(x: u64) -> u64 {
    return (x & 0x000000000000ffff)
        | ((x >> 4) & 0x000000000fff0000) | ((x << 12) & 0x00000000f0000000)
        | ((x >> 8) & 0x000000ff00000000) | ((x << 8) & 0x0000ff0000000000)
        | ((x >> 12) & 0x000f000000000000) | ((x << 4) & 0xfff0000000000000);
}

fn aes_mix(q: u64[8]&, k: const u64[:]) {
    assert(k.len == 8);
    let a0 = aes_shift_rows(q[0]);
    let r0 = rotr(a0, 16);
    let t0 = a0 ^ r0;
    let a1 = aes_shift_rows(q[1]);
    let r1 = rotr(a1, 16);
    let t1 = a1 ^ r1;
    let a2 = aes_shift_rows(q[2]);
    let r2 = rotr(a2, 16);
    let t2 = a2 ^ r2;
    let a3 = aes_shift_rows(q[3]);
    let r3 = rotr(a3, 16);
    let t3 = a3 ^ r3;
    let a4 = aes_shift_rows(q[4]);
    let r4 = rotr(a4, 16);
    let t4 = a4 ^ r4;
    let a5 = aes_shift_rows(q[5]);
    let r5 = rotr(a5, 16);
    let t5 = a5 ^ r5;
    let a6 = aes_shift_rows(q[6]);
    let r6 = rotr(a6, 16);
    let t6 = a6 ^ r6;
    let a7 = aes_shift_rows(q[7]);
    let r7 = rotr(a7, 16);
    let t7 = a7 ^ r7;
    q[0] = k[0] ^ t7 ^ r0 ^ rotr(t0, 32);
    q[1] = k[1] ^ t0 ^ t7 ^ r1 ^ rotr(t1, 32);
    q[2] = k[2] ^ t1 ^ r2 ^ rotr(t2, 32);
    q[3] = k[3] ^ t2 ^ t7 ^ r3 ^ rotr(t3, 32);
    q[4] = k[4] ^ t3 ^ t7 ^ r4 ^ rotr(t4, 32);
    q[5] = k[5] ^ t4 ^ r5 ^ rotr(t5, 32);
    q[6] = k[6] ^ t5 ^ r6 ^ rotr(t6, 32);
    q[7] = k[7] ^ t6 ^ r7 ^ rotr(t7, 32);
}

// Spreads a column so that its row r starts at bit 16 * r.
inline fn aes_spread(x: u32) -> u64 {
    let a = (x | (x as u64 << 16)) & 0x0000ffff0000ffff;
    return (a | (a << 8)) & 0x00ff00ff00ff00ff;
}
inline fn aes_gather(x: u64) -> u32 {
    let a = x & 0x00ff00ff00ff00ff;
    let b = (a | (a >> 8)) & 0x0000ffff0000ffff;
    return (b | (b >> 16)) as! u32;
}

fn aes_sub_word(x: u32) -> u32 {
    var q: u64[8] = [0; 8];
    q[0] = x;
    aes_transpose(q);
    aes_sub(q);
    aes_transpose(q);
    return q[0] as! u32;
}

// The key is 16, 24 or 32 bytes. Any other length aborts.
fn aes_keyed(key: const u8[:]) -> Aes {
    var a = Aes {};
    aes_set_key(a, key);
    return a;
}

// Sets a up for a key of 16, 24 or 32 bytes. Unlike aes_keyed, it leaves no
// copy of the round keys on the caller's stack. Erase a with wipe_state.
fn aes_set_key(a: Aes&, key: const u8[:]) {
    aes_set_key_core(a, key);
    wipe_small_stack();
}
recursive fn aes_set_key_core(a: Aes&, key: const u8[:]) {
    if wipe_count == 0 {
        aes_set_key_core(a, key);
        wipe_count += 1;
    }
    assert(key.len == 16 || key.len == 24 || key.len == 32);
    let nk = key.len / 4;
    a.rounds = nk + 6;
    var w: u32[60] = [0; 60];
    for i in nk { w[i] = binary::u32le(key, i * 4); }
    var rcon: u32 = 1;
    for i in nk..(a.rounds + 1) * 4 {
        var t = w[i - 1];
        if i % nk == 0 {
            t = aes_sub_word(rotr(t, 8)) ^ rcon;
            rcon = (rcon << 1) ^ ((rcon >> 7) * 0x11b);
        } else if nk > 6 && i % nk == 4 {
            t = aes_sub_word(t);
        }
        w[i] = w[i - nk] ^ t;
    }
    for r in a.rounds + 1 {
        let even = aes_spread(w[r * 4]) | (aes_spread(w[r * 4 + 2]) << 8);
        let odd = aes_spread(w[r * 4 + 1]) | (aes_spread(w[r * 4 + 3]) << 8);
        var q: u64[8] = [even, even, even, even, odd, odd, odd, odd];
        aes_transpose(q);
        for i in 8 { a.keys[r * 8 + i] = q[i]; }
    }
}

// Encrypts four blocks held as little-endian words.
fn aes_encrypt4(a: const Aes&, w: u32[16]&) {
    var q: u64[8] = [0; 8];
    for i in 4 {
        q[i] = aes_spread(w[i * 4]) | (aes_spread(w[i * 4 + 2]) << 8);
        q[i + 4] = aes_spread(w[i * 4 + 1]) | (aes_spread(w[i * 4 + 3]) << 8);
    }
    aes_transpose(q);
    for i in 8 { q[i] ^= a.keys[i]; }
    for r in 1..a.rounds {
        aes_sub(q);
        aes_mix(q, a.keys[r * 8..r * 8 + 8]);
    }
    aes_sub(q);
    for i in 8 { q[i] = aes_shift_rows(q[i]) ^ a.keys[a.rounds * 8 + i]; }
    aes_transpose(q);
    for i in 4 {
        w[i * 4] = aes_gather(q[i]);
        w[i * 4 + 1] = aes_gather(q[i + 4]);
        w[i * 4 + 2] = aes_gather(q[i] >> 8);
        w[i * 4 + 3] = aes_gather(q[i + 4] >> 8);
    }
}

// XORs the keystream into data. first is the 16-byte initial counter block.
// Its last four bytes count up, big-endian, and wrap without touching the
// rest, as GCM requires.
fn aes_ctr32_xor(a: const Aes&, first: const u8[:], data: u8[:]) {
    aes_ctr32_xor_core(a, first, data);
    wipe_small_stack();
}
recursive fn aes_ctr32_xor_core(a: const Aes&, first: const u8[:], data: u8[:]) {
    if wipe_count == 0 {
        aes_ctr32_xor_core(a, first, data);
        wipe_count += 1;
    }
    assert(first.len == 16);
    let c0 = binary::u32le(first, 0);
    let c1 = binary::u32le(first, 4);
    let c2 = binary::u32le(first, 8);
    var n = binary::u32be(first, 12);
    var at: i64 = 0;
    while at < data.len {
        var w: u32[16] = [
            c0, c1, c2, byte_swap(n),
            c0, c1, c2, byte_swap(n + 1),
            c0, c1, c2, byte_swap(n + 2),
            c0, c1, c2, byte_swap(n + 3),
        ];
        aes_encrypt4(a, w);
        n += 4;
        if at + 64 <= data.len {
            let p = data[at..at + 64];
            for i in 16 { put_u32le(p, i * 4, binary::u32le(p, i * 4) ^ w[i]); }
        } else {
            for i in data.len - at { data[at + i] ^= (w[i / 4] >> ((i % 4) * 8)) as! u8; }
        }
        at += 64;
    }
}

// One block, for GCM's hash key and tag mask.
fn aes_block(a: const Aes&, block_in: const u8[:]) -> u8[16] {
    var out: u8[16] = [0; 16];
    aes_ctr32_xor_core(a, block_in, out);
    return out;
}

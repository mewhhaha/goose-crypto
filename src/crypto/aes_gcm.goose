// AES-GCM (SP 800-38D) with 16-byte tags. GHASH multiplies with masked
// integer products instead of tables, so its timing does not depend on data.
namespace crypto;

import std;
import crypto.wipe;
import binary;
import crypto.support;
import crypto.aes;

struct AesGcm {
    aes: Aes = Aes {},
    h: u64[2] = [0; 2],     // the hash key: h[1] holds its first eight bytes
}

// Erases the key.
fn wipe_state(k: AesGcm&) {
    wipe_state(k.aes);
    wipe(k.h);
}

fn aes_gcm_keyed(key: const u8[:]) -> AesGcm {
    var k = AesGcm {};
    aes_gcm_set_key(k, key);
    return k;
}

// Sets k up for a key. Unlike aes_gcm_keyed, it leaves no copy of the round
// keys on the caller's stack. Erase k with wipe_state.
fn aes_gcm_set_key(k: AesGcm&, key: const u8[:]) {
    aes_gcm_set_key_core(k, key);
    wipe_small_stack();
}
recursive fn aes_gcm_set_key_core(k: AesGcm&, key: const u8[:]) {
    if wipe_count == 0 {
        aes_gcm_set_key_core(k, key);
        wipe_count += 1;
    }
    aes_set_key_core(k.aes, key);
    let zeros: u8[16] = [0; 16];
    let h = aes_block(k.aes, zeros);
    k.h[0] = binary::u64be(h, 8);
    k.h[1] = binary::u64be(h, 0);
}

inline fn reverse_bits(x: u64) -> u64 {
    let a = ((x >> 1) & 0x5555555555555555) | ((x & 0x5555555555555555) << 1);
    let b = ((a >> 2) & 0x3333333333333333) | ((a & 0x3333333333333333) << 2);
    let c = ((b >> 4) & 0x0f0f0f0f0f0f0f0f) | ((b & 0x0f0f0f0f0f0f0f0f) << 4);
    return byte_swap(c);
}

// The low 64 bits of the carry-less product. Each factor keeps every fourth
// bit, which leaves room for the integer carries that the masks discard.
inline fn clmul_low(x: u64, y: u64) -> u64 {
    let x0 = x & 0x1111111111111111;
    let x1 = x & 0x2222222222222222;
    let x2 = x & 0x4444444444444444;
    let x3 = x & 0x8888888888888888;
    let y0 = y & 0x1111111111111111;
    let y1 = y & 0x2222222222222222;
    let y2 = y & 0x4444444444444444;
    let y3 = y & 0x8888888888888888;
    return (((x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1)) & 0x1111111111111111)
        | (((x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2)) & 0x2222222222222222)
        | (((x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3)) & 0x4444444444444444)
        | (((x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0)) & 0x8888888888888888);
}

struct Ghash { y0: u64 = 0, y1: u64 = 0 }

fn ghash_block(k: const AesGcm&, g: Ghash&, hi: u64, lo: u64) {
    let y1 = g.y1 ^ hi;
    let y0 = g.y0 ^ lo;
    let h0 = k.h[0];
    let h1 = k.h[1];
    let y0r = reverse_bits(y0);
    let y1r = reverse_bits(y1);
    let h0r = reverse_bits(h0);
    let h1r = reverse_bits(h1);
    // Karatsuba. The reversed operands yield the high halves.
    let z0 = clmul_low(y0, h0);
    let z1 = clmul_low(y1, h1);
    let z2 = clmul_low(y0 ^ y1, h0 ^ h1) ^ z0 ^ z1;
    let t0 = clmul_low(y0r, h0r);
    let t1 = clmul_low(y1r, h1r);
    let t2 = clmul_low(y0r ^ y1r, h0r ^ h1r) ^ t0 ^ t1;
    let a0 = z0;
    let a1 = (reverse_bits(t0) >> 1) ^ z2;
    let a2 = z1 ^ (reverse_bits(t2) >> 1);
    let a3 = reverse_bits(t1) >> 1;
    // GCM numbers bits backwards, which shifts the product by one. Then
    // reduce modulo x^128 + x^7 + x^2 + x + 1.
    let b0 = a0 << 1;
    let b1 = ((a1 << 1) | (a0 >> 63)) ^ (b0 << 63) ^ (b0 << 62) ^ (b0 << 57);
    let b2 = ((a2 << 1) | (a1 >> 63)) ^ b0 ^ (b0 >> 1) ^ (b0 >> 2) ^ (b0 >> 7);
    let b3 = (a3 << 1) | (a2 >> 63);
    g.y0 = b2 ^ (b1 << 63) ^ (b1 << 62) ^ (b1 << 57);
    g.y1 = b3 ^ b1 ^ (b1 >> 1) ^ (b1 >> 2) ^ (b1 >> 7);
}

// Absorbs data padded with zeros to whole blocks.
fn ghash_padded(k: const AesGcm&, g: Ghash&, data: const u8[:]) {
    var at: i64 = 0;
    while at + 16 <= data.len {
        ghash_block(k, g, binary::u64be(data, at), binary::u64be(data, at + 8));
        at += 16;
    }
    if at < data.len {
        var last: u8[16] = [0; 16];
        copy_bytes(last[..data.len - at], data[at..]);
        ghash_block(k, g, binary::u64be(last, 0), binary::u64be(last, 8));
    }
}

fn aes_gcm_start(k: const AesGcm&, nonce: const u8[:]) -> u8[16] {
    assert(nonce.len > 0);
    var j: u8[16] = [0; 16];
    if nonce.len == 12 {
        copy_bytes(j[..12], nonce);
        j[15] = 1;
    } else {
        var g = Ghash {};
        ghash_padded(k, g, nonce);
        ghash_block(k, g, 0, nonce.len as! u64 * 8);
        put_u64be(j, 0, g.y1);
        put_u64be(j, 8, g.y0);
    }
    return j;
}

fn aes_gcm_tag(k: const AesGcm&, start: const u8[:], aad: const u8[:], data: const u8[:], out: u8[:]) {
    assert(out.len == 16);
    var g = Ghash {};
    ghash_padded(k, g, aad);
    ghash_padded(k, g, data);
    ghash_block(k, g, aad.len as! u64 * 8, data.len as! u64 * 8);
    let mask = aes_block(k.aes, start);
    put_u64be(out, 0, g.y1 ^ binary::u64be(mask, 0));
    put_u64be(out, 8, g.y0 ^ binary::u64be(mask, 8));
}

fn aes_gcm_xor(k: const AesGcm&, start: const u8[:], data: u8[:]) {
    assert(data.len <= 68719476704);        // 2^32 - 2 blocks
    var c: u8[16] = [0; 16];
    copy_bytes(c, start);
    put_u32be(c, 12, binary::u32be(c, 12) + 1);
    aes_ctr32_xor_core(k.aes, c, data);
}

// Encrypts data in place and writes the 16-byte tag. Never seal two
// messages under the same key and nonce. Use a 12-byte nonce unless a
// protocol demands another length.
fn aes_gcm_seal(k: const AesGcm&, nonce: const u8[:], aad: const u8[:], data: u8[:], tag: u8[:]) {
    aes_gcm_seal_core(k, nonce, aad, data, tag);
    wipe_small_stack();
}
recursive fn aes_gcm_seal_core(k: const AesGcm&, nonce: const u8[:], aad: const u8[:], data: u8[:], tag: u8[:]) {
    if wipe_count == 0 {
        aes_gcm_seal_core(k, nonce, aad, data, tag);
        wipe_count += 1;
    }
    let start = aes_gcm_start(k, nonce);
    aes_gcm_xor(k, start, data);
    aes_gcm_tag(k, start, aad, data, tag);
}

// Checks the tag, then decrypts data in place. On false data is untouched
// and must not be used.
fn aes_gcm_open(k: const AesGcm&, nonce: const u8[:], aad: const u8[:], data: u8[:], tag: const u8[:]) -> bool {
    let result = aes_gcm_open_core(k, nonce, aad, data, tag);
    wipe_small_stack();
    return result;
}
recursive fn aes_gcm_open_core(k: const AesGcm&, nonce: const u8[:], aad: const u8[:], data: u8[:], tag: const u8[:]) -> bool {
    if wipe_count == 0 {
        let again = aes_gcm_open_core(k, nonce, aad, data, tag);
        wipe_count += 1;
        return again;
    }
    let start = aes_gcm_start(k, nonce);
    var want: u8[16] = [0; 16];
    aes_gcm_tag(k, start, aad, data, want);
    if !equal(want, tag) { return false; }
    aes_gcm_xor(k, start, data);
    return true;
}

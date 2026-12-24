// NIST P-256: ECDH key exchange (SP 800-56A) and ECDSA signatures (FIPS
// 186-5) with deterministic nonces (RFC 6979).
//
// Points use projective coordinates, x = X/Z and y = Y/Z, and the complete
// formulas of Renes, Costello and Batina (https://eprint.iacr.org/2015/1060).
// Those hold for all inputs, so equal points and the point at infinity need
// no special cases that a secret could reach.
namespace crypto;

import std;
import crypto.wipe;
import crypto.support;
import crypto.sha256;
import crypto.hmac;
import crypto.montgomery;

const P256_FIELD: Modulus = Modulus {
    m: [
        0x1fffffff, 0x1fffffff, 0x1fffffff, 0x000001ff, 0x00000000,
        0x00000000, 0x00040000, 0x1fe00000, 0x00ffffff,
    ],
    inverse: 0x1,
    one: [
        0x00000020, 0x00000000, 0x00000000, 0x1fffc000, 0x1fffffff,
        0x1fffffff, 0x1f7fffff, 0x03ffffff, 0x00000000,
    ],
    square: [
        0x00000c00, 0x00000000, 0x1fff0000, 0x1fdfffff, 0x1fbfffff,
        0x1fffffff, 0x1fffffff, 0x1ffffffe, 0x00000013,
    ],
};

// The order of the group.
const P256_ORDER: Modulus = Modulus {
    m: [
        0x1c632551, 0x1dce5617, 0x05e7a13c, 0x0df55b4e, 0x1ffffbce,
        0x1fffffff, 0x0003ffff, 0x1fe00000, 0x00ffffff,
    ],
    inverse: 0xe00bc4f,
    one: [
        0x139b55e0, 0x06353d03, 0x030bd862, 0x0154963a, 0x00008632,
        0x00000000, 0x1f800000, 0x03ffffff, 0x00000000,
    ],
    square: [
        0x148d9ef5, 0x0f4e7f75, 0x14c6a651, 0x03f8b765, 0x165861f1,
        0x1256d7d8, 0x1c185b23, 0x0d4cab0f, 0x0084b655,
    ],
};

// The curve is y^2 = x^3 - 3x + b. These are in Montgomery form.
const P256_B: Mont = Mont {
    v: [
        0x1897bbfb, 0x1cdf6229, 0x018486c4, 0x01732821, 0x1dad59e0,
        0x0abf7212, 0x1a06d110, 0x17721d20, 0x008600c3,
    ],
};
const P256_BASE_X: Mont = Mont {
    v: [
        0x15228783, 0x0730d418, 0x0db00bcf, 0x057f11fb, 0x0a20eb75,
        0x12b77622, 0x0330fdb9, 0x1af4dd57, 0x00120bee,
    ],
};
const P256_BASE_Y: Mont = Mont {
    v: [
        0x12aac150, 0x125357ce, 0x0f22e6ef, 0x0e390e86, 0x064b1695,
        0x088dd21f, 0x02a97443, 0x02962176, 0x00ae3fe3,
    ],
};

// mont_mul for the field alone, about twice as fast. The prime is
// 2^256 - 2^224 + 2^192 + 2^96 - 1, so adding q times it clears the lowest
// limb and needs two multiplications. Each t stays under 2^63.
fn p256_field_mul(r: Mont&, a: const Mont&, b: const Mont&) {
    let b0 = b.v[0];
    let b1 = b.v[1];
    let b2 = b.v[2];
    let b3 = b.v[3];
    let b4 = b.v[4];
    let b5 = b.v[5];
    let b6 = b.v[6];
    let b7 = b.v[7];
    let b8 = b.v[8];
    var t0: u64 = 0;
    var t1: u64 = 0;
    var t2: u64 = 0;
    var t3: u64 = 0;
    var t4: u64 = 0;
    var t5: u64 = 0;
    var t6: u64 = 0;
    var t7: u64 = 0;
    for x in a.v {
        let low = t0 + x * b0;
        let q = low & LIMB29;
        t0 = t1 + x * b1 + (low >> 29);
        t1 = t2 + x * b2;
        t2 = t3 + x * b3 + (q << 9);
        t3 = t4 + x * b4;
        t4 = t5 + x * b5;
        t5 = t6 + x * b6 + (q << 18);
        t6 = t7 + x * b7 + q * 0x1fe00000;
        t7 = x * b8 + q * 0xffffff;
    }
    let c0 = t0;
    let c1 = t1 + (c0 >> 29);
    let c2 = t2 + (c1 >> 29);
    let c3 = t3 + (c2 >> 29);
    let c4 = t4 + (c3 >> 29);
    let c5 = t5 + (c4 >> 29);
    let c6 = t6 + (c5 >> 29);
    let c7 = t7 + (c6 >> 29);
    let t: u64[9] = [
        c0 & LIMB29, c1 & LIMB29, c2 & LIMB29, c3 & LIMB29, c4 & LIMB29,
        c5 & LIMB29, c6 & LIMB29, c7 & LIMB29, c7 >> 29,
    ];
    mont_reduce(r, t, P256_FIELD);
}

// Squares a the given number of times, then multiplies by b.
fn p256_field_shift(a: const Mont&, squarings: i64, b: const Mont&) -> Mont {
    var r = a;
    for _ in squarings { p256_field_mul(r, r, r); }
    p256_field_mul(r, r, b);
    return r;
}

// 1/a, or 0 for 0: a to the power p - 2. runN is a to the power 2^N - 1.
fn p256_field_invert(a: const Mont&) -> Mont {
    let run2 = p256_field_shift(a, 1, a);
    let run4 = p256_field_shift(run2, 2, run2);
    let run8 = p256_field_shift(run4, 4, run4);
    let run16 = p256_field_shift(run8, 8, run8);
    let run24 = p256_field_shift(run16, 8, run8);
    let run28 = p256_field_shift(run24, 4, run4);
    let run30 = p256_field_shift(run28, 2, run2);
    let run32 = p256_field_shift(run30, 2, run2);
    // The exponent in 32-bit words, from the top: ffffffff 00000001 0 0 0
    // ffffffff ffffffff fffffffd.
    var r = p256_field_shift(run32, 32, a);
    r = p256_field_shift(r, 128, run32);
    r = p256_field_shift(r, 32, run32);
    r = p256_field_shift(r, 30, run30);
    return p256_field_shift(r, 2, a);
}

struct P256Point { x: Mont, y: Mont, z: Mont }

fn p256_infinity() -> P256Point { P256Point { x: Mont {}, y: Mont { v: P256_FIELD.one }, z: Mont {} } }
fn p256_base() -> P256Point { P256Point { x: P256_BASE_X, y: P256_BASE_Y, z: Mont { v: P256_FIELD.one } } }

// Algorithm 4 of the paper.
fn p256_add(p: P256Point&, q: const P256Point&) {
    let b = P256_B;
    var x = Mont {};
    var y = Mont {};
    var z = Mont {};
    var t0 = Mont {};
    var t1 = Mont {};
    var t2 = Mont {};
    var t3 = Mont {};
    var t4 = Mont {};
    p256_field_mul(t0, p.x, q.x);
    p256_field_mul(t1, p.y, q.y);
    p256_field_mul(t2, p.z, q.z);
    mont_add(t3, p.x, p.y, P256_FIELD);
    mont_add(t4, q.x, q.y, P256_FIELD);
    p256_field_mul(t3, t3, t4);
    mont_add(t4, t0, t1, P256_FIELD);
    mont_sub(t3, t3, t4, P256_FIELD);
    mont_add(t4, p.y, p.z, P256_FIELD);
    mont_add(x, q.y, q.z, P256_FIELD);
    p256_field_mul(t4, t4, x);
    mont_add(x, t1, t2, P256_FIELD);
    mont_sub(t4, t4, x, P256_FIELD);
    mont_add(x, p.x, p.z, P256_FIELD);
    mont_add(y, q.x, q.z, P256_FIELD);
    p256_field_mul(x, x, y);
    mont_add(y, t0, t2, P256_FIELD);
    mont_sub(y, x, y, P256_FIELD);
    p256_field_mul(z, b, t2);
    mont_sub(x, y, z, P256_FIELD);
    mont_add(z, x, x, P256_FIELD);
    mont_add(x, x, z, P256_FIELD);
    mont_sub(z, t1, x, P256_FIELD);
    mont_add(x, t1, x, P256_FIELD);
    p256_field_mul(y, b, y);
    mont_add(t1, t2, t2, P256_FIELD);
    mont_add(t2, t1, t2, P256_FIELD);
    mont_sub(y, y, t2, P256_FIELD);
    mont_sub(y, y, t0, P256_FIELD);
    mont_add(t1, y, y, P256_FIELD);
    mont_add(y, t1, y, P256_FIELD);
    mont_add(t1, t0, t0, P256_FIELD);
    mont_add(t0, t1, t0, P256_FIELD);
    mont_sub(t0, t0, t2, P256_FIELD);
    p256_field_mul(t1, t4, y);
    p256_field_mul(t2, t0, y);
    p256_field_mul(y, x, z);
    mont_add(y, y, t2, P256_FIELD);
    p256_field_mul(x, t3, x);
    mont_sub(x, x, t1, P256_FIELD);
    p256_field_mul(z, t4, z);
    p256_field_mul(t1, t3, t0);
    mont_add(z, z, t1, P256_FIELD);
    p.x = x;
    p.y = y;
    p.z = z;
}

// Algorithm 6 of the paper.
fn p256_double(p: P256Point&) {
    let b = P256_B;
    var x = Mont {};
    var y = Mont {};
    var z = Mont {};
    var t0 = Mont {};
    var t1 = Mont {};
    var t2 = Mont {};
    var t3 = Mont {};
    p256_field_mul(t0, p.x, p.x);
    p256_field_mul(t1, p.y, p.y);
    p256_field_mul(t2, p.z, p.z);
    p256_field_mul(t3, p.x, p.y);
    mont_add(t3, t3, t3, P256_FIELD);
    p256_field_mul(z, p.x, p.z);
    mont_add(z, z, z, P256_FIELD);
    p256_field_mul(y, b, t2);
    mont_sub(y, y, z, P256_FIELD);
    mont_add(x, y, y, P256_FIELD);
    mont_add(y, x, y, P256_FIELD);
    mont_sub(x, t1, y, P256_FIELD);
    mont_add(y, t1, y, P256_FIELD);
    p256_field_mul(y, x, y);
    p256_field_mul(x, x, t3);
    mont_add(t3, t2, t2, P256_FIELD);
    mont_add(t2, t2, t3, P256_FIELD);
    p256_field_mul(z, b, z);
    mont_sub(z, z, t2, P256_FIELD);
    mont_sub(z, z, t0, P256_FIELD);
    mont_add(t3, z, z, P256_FIELD);
    mont_add(z, z, t3, P256_FIELD);
    mont_add(t3, t0, t0, P256_FIELD);
    mont_add(t0, t3, t0, P256_FIELD);
    mont_sub(t0, t0, t2, P256_FIELD);
    p256_field_mul(t0, t0, z);
    mont_add(y, y, t0, P256_FIELD);
    p256_field_mul(t0, p.y, p.z);
    mont_add(t0, t0, t0, P256_FIELD);
    p256_field_mul(z, t0, z);
    mont_sub(x, x, z, P256_FIELD);
    p256_field_mul(z, t0, t1);
    mont_add(z, z, z, P256_FIELD);
    mont_add(z, z, z, P256_FIELD);
    p.x = x;
    p.y = y;
    p.z = z;
}

// The multiples 0 to 15 of p.
fn p256_multiples(p: const P256Point&) -> P256Point[16] {
    var q = p256_infinity();
    var out: P256Point[16] = [q; 16];
    for i in 1..16 {
        p256_add(q, p);
        out[i] = q;
    }
    return out;
}

// Copies table[digit] for a secret digit, by reading every entry.
fn p256_pick(table: const P256Point[16]&, digit: u64) -> P256Point {
    var r = P256Point { x: Mont {}, y: Mont {}, z: Mont {} };
    for n in 16 {
        let mask = 0 - (((digit ^ n as! u64) - 1) >> 63);
        for i in 9 {
            r.x.v[i] |= mask & table[n].x.v[i];
            r.y.v[i] |= mask & table[n].y.v[i];
            r.z.v[i] |= mask & table[n].z.v[i];
        }
    }
    return r;
}

// scalar * p for a secret scalar of 32 big-endian bytes: a fixed sequence of
// doublings and additions.
fn p256_mul(p: const P256Point&, scalar: const u8[:]) -> P256Point {
    assert(scalar.len == 32);
    let table = p256_multiples(p);
    var r = p256_infinity();
    for i in 64 {
        for _ in 4 { p256_double(r); }
        let digit = (scalar[i / 2] >> ((1 - i % 2) * 4)) & 15;
        let q = p256_pick(table, digit);
        p256_add(r, q);
    }
    return r;
}

// The affine x coordinate as bytes. All zeros at infinity.
fn p256_write_x(p: const P256Point&) -> u8[32] {
    let i = p256_field_invert(p.z);
    var x = Mont {};
    p256_field_mul(x, p.x, i);
    return mont_write(x, P256_FIELD);
}

// Reads an uncompressed public point: a byte 4, x and y. False if it is not
// on the curve or not in that form. The group has prime order, so every
// point that passes is safe to use.
fn p256_read(bytes: const u8[:], p: P256Point&) -> bool {
    if bytes.len != 65 || bytes[0] != 4 { return false; }
    if !mont_in_range(bytes[1..33], P256_FIELD) || !mont_in_range(bytes[33..], P256_FIELD) { return false; }
    p.x = mont_read(bytes[1..33], P256_FIELD);
    p.y = mont_read(bytes[33..], P256_FIELD);
    p.z = Mont { v: P256_FIELD.one };
    // y^2 = (x^2 - 3) x + b
    var three = Mont {};
    mont_add(three, p.z, p.z, P256_FIELD);
    mont_add(three, three, p.z, P256_FIELD);
    var right = Mont {};
    let b = P256_B;
    p256_field_mul(right, p.x, p.x);
    mont_sub(right, right, three, P256_FIELD);
    p256_field_mul(right, right, p.x);
    mont_add(right, right, b, P256_FIELD);
    var left = Mont {};
    p256_field_mul(left, p.y, p.y);
    return mont_equal(left, right);
}

// Whether secret is a usable private key: 1 to the group order minus 1.
fn p256_secret_ok(secret: const u8[:]) -> bool {
    let zeros: u8[32] = [0; 32];
    // The early exit reveals only that a key was unusable.
    return mont_in_range(secret, P256_ORDER) && !equal(secret, zeros);
}

// Writes the 65-byte uncompressed public key for a private key of 32 secret
// random bytes. False if the bytes are 0 or not below the group order,
// about once in 2^32 draws. Then draw again.
fn p256_public(secret: const u8[:], out: u8[:]) -> bool {
    let result = p256_public_core(secret, out);
    wipe_stack();
    return result;
}
recursive fn p256_public_core(secret: const u8[:], out: u8[:]) -> bool {
    if wipe_count == 0 {
        let again = p256_public_core(secret, out);
        wipe_count += 1;
        return again;
    }
    assert(secret.len == 32 && out.len == 65);
    if !p256_secret_ok(secret) { return false; }
    let base = p256_base();
    let p = p256_mul(base, secret);
    let i = p256_field_invert(p.z);
    var x = Mont {};
    var y = Mont {};
    p256_field_mul(x, p.x, i);
    p256_field_mul(y, p.y, i);
    out[0] = 4;
    copy_bytes(out[1..33], mont_write(x, P256_FIELD));
    copy_bytes(out[33..], mont_write(y, P256_FIELD));
    return true;
}

// Writes the shared x coordinate, which is what TLS uses. False for an
// unusable private key or a peer key that is not a point on the curve.
fn p256_shared(secret: const u8[:], peer: const u8[:], out: u8[:]) -> bool {
    let result = p256_shared_core(secret, peer, out);
    wipe_stack();
    return result;
}
recursive fn p256_shared_core(secret: const u8[:], peer: const u8[:], out: u8[:]) -> bool {
    if wipe_count == 0 {
        let again = p256_shared_core(secret, peer, out);
        wipe_count += 1;
        return again;
    }
    assert(secret.len == 32 && out.len == 32);
    var q = p256_infinity();
    if !p256_secret_ok(secret) || !p256_read(peer, q) { return false; }
    let p = p256_mul(q, secret);
    copy_bytes(out, p256_write_x(p));
    return true;
}

// Signs a digest of at least 32 bytes, of which ECDSA uses the first 32.
// Writes r and s, 32 bytes each. False for an unusable private key.
fn ecdsa_p256_sign(secret: const u8[:], digest: const u8[:], out: u8[:]) -> bool {
    let result = ecdsa_p256_sign_core(secret, digest, out);
    wipe_stack();
    return result;
}
recursive fn ecdsa_p256_sign_core(secret: const u8[:], digest: const u8[:], out: u8[:]) -> bool {
    if wipe_count == 0 {
        let again = ecdsa_p256_sign_core(secret, digest, out);
        wipe_count += 1;
        return again;
    }
    assert(secret.len == 32 && digest.len >= 32 && out.len == 64);
    if !p256_secret_ok(secret) { return false; }
    let z = mont_read(digest[..32], P256_ORDER);
    let d = mont_read(secret, P256_ORDER);
    let base = p256_base();

    // RFC 6979: a generator keyed with the secret and the digest.
    let reduced = mont_write(z, P256_ORDER);
    var key: u8[32] = [0; 32];
    var v: u8[32] = [1; 32];
    for round in 2 {
        var m = hmac_keyed_core(Sha256 {}, key);
        update(m, v);
        update(m, [round as! u8]);
        update(m, secret);
        update(m, reduced);
        finish_core(m, key);
        hmac_core(Sha256 {}, key, v, v);
    }
    loop {
        hmac_core(Sha256 {}, key, v, v);
        // Rejecting a nonce says nothing about the one that is used.
        if p256_secret_ok(v) {
            let p = p256_mul(base, v);
            let r = mont_read(p256_write_x(p), P256_ORDER);
            var s = Mont {};
            mont_mul(s, r, d, P256_ORDER);
            mont_add(s, s, z, P256_ORDER);
            let k = mont_read(v, P256_ORDER);
            let i = mont_invert(k, P256_ORDER);
            mont_mul(s, s, i, P256_ORDER);
            if !mont_is_zero(r) && !mont_is_zero(s) {
                copy_bytes(out[..32], mont_write(r, P256_ORDER));
                copy_bytes(out[32..], mont_write(s, P256_ORDER));
                return true;
            }
        }
        var m = hmac_keyed_core(Sha256 {}, key);
        update(m, v);
        update(m, [0]);
        finish_core(m, key);
        hmac_core(Sha256 {}, key, v, v);
    }
}

// Whether signature, r and s of 32 bytes each, is valid for a digest of at
// least 32 bytes under a 65-byte public key. As the standard allows, the
// same signature with s negated is valid too. Not constant time, since
// every input is public.
fn ecdsa_p256_verify(key: const u8[:], digest: const u8[:], signature: const u8[:]) -> bool {
    if digest.len < 32 || signature.len != 64 { return false; }
    if !p256_secret_ok(signature[..32]) || !p256_secret_ok(signature[32..]) { return false; }
    var q = p256_infinity();
    if !p256_read(key, q) { return false; }
    let r = mont_read(signature[..32], P256_ORDER);
    let s = mont_read(signature[32..], P256_ORDER);
    let i = mont_invert(s, P256_ORDER);
    var u = mont_read(digest[..32], P256_ORDER);
    var v = Mont {};
    mont_mul(u, u, i, P256_ORDER);
    mont_mul(v, r, i, P256_ORDER);
    let base_scalar = mont_write(u, P256_ORDER);
    let key_scalar = mont_write(v, P256_ORDER);

    let base = p256_base();
    let bases = p256_multiples(base);
    let keys = p256_multiples(q);
    var p = p256_infinity();
    for n in 64 {
        for _ in 4 { p256_double(p); }
        let shift = (1 - n % 2) * 4;
        let x = ((base_scalar[n / 2] >> shift) & 15) as i64;
        let y = ((key_scalar[n / 2] >> shift) & 15) as i64;
        if x != 0 { p256_add(p, bases[x]); }
        if y != 0 { p256_add(p, keys[y]); }
    }
    if mont_is_zero(p.z) { return false; }
    let got = mont_read(p256_write_x(p), P256_ORDER);
    return mont_equal(got, r);
}

fn der_write_integer(x: const u8[:], out: u8[>..]&) {
    var at: i64 = 0;
    while at < x.len - 1 && x[at] == 0 { at += 1; }
    let sign: i64 = if x[at] >= 128 { 1 } else { 0 };
    out.push(2);
    out.push((x.len - at + sign) as! u8);
    if sign == 1 { out.push(0); }
    out.append(x[at..]);
}

// Appends a 64-byte signature in the DER form that certificates and TLS use.
fn ecdsa_der_write(signature: const u8[:], out: u8[>..]&) {
    assert(signature.len == 64);
    var body: u8[>..] = [];
    der_write_integer(signature[..32], body);
    der_write_integer(signature[32..], body);
    out.push(0x30);
    out.push(body.len as! u8);
    out.append(body);
}

// Reads one integer at at into 32 bytes and moves at past it.
fn der_read_integer(der: const u8[:], at: i64&, out: u8[:]) -> bool {
    if at + 2 > der.len || der[at] != 2 { return false; }
    let size = der[at + 1] as i64;
    if size == 0 || size > 33 || at + 2 + size > der.len { return false; }
    var x = der[at + 2..at + 2 + size];
    at += 2 + size;
    if x[0] >= 128 { return false; }
    if x[0] == 0 && size > 1 {
        if x[1] < 128 { return false; }
        x = x[1..];
    }
    if x.len > 32 { return false; }
    clear_bytes(out);
    copy_bytes(out[32 - x.len..], x);
    return true;
}

// Reads a DER signature into 64 bytes. False unless it is the one shortest
// encoding with nothing after it.
fn ecdsa_der_read(der: const u8[:], out: u8[:]) -> bool {
    assert(out.len == 64);
    if der.len < 2 || der[0] != 0x30 || der[1] != der.len - 2 { return false; }
    var at: i64 = 2;
    return der_read_integer(der, at, out[..32]) && der_read_integer(der, at, out[32..]) && at == der.len;
}

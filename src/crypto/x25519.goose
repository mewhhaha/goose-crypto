// X25519 (RFC 7748).
namespace crypto;

import std;
import crypto.wipe;
import crypto.support;
import crypto.field25519;

// Writes the shared point to out. False means the result is all zeros, which
// happens for a peer key of small order. Treat that as a failed exchange.
fn x25519(secret: const u8[:], peer: const u8[:], out: u8[:]) -> bool {
    let result = x25519_core(secret, peer, out);
    wipe_small_stack();
    return result;
}
recursive fn x25519_core(secret: const u8[:], peer: const u8[:], out: u8[:]) -> bool {
    if wipe_count == 0 {
        let again = x25519_core(secret, peer, out);
        wipe_count += 1;
        return again;
    }
    assert(secret.len == 32 && out.len == 32);
    var k: u8[32] = [0; 32];
    copy_bytes(k, secret);
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;

    let x1 = field_read(peer);
    var x2 = field_small(1);
    var z2 = Field {};
    var x3 = x1;
    var z3 = field_small(1);
    var a = Field {};
    var b = Field {};
    var c = Field {};
    var d = Field {};
    var e = Field {};
    var swapped: u64 = 0;
    for i in 255 {
        let t = 254 - i;
        let bit = ((k[t / 8] >> (t % 8)) & 1) as u64;
        field_swap(x2, x3, swapped ^ bit);
        field_swap(z2, z3, swapped ^ bit);
        swapped = bit;

        field_add(a, x2, z2);
        field_sub(b, x2, z2);
        field_add(c, x3, z3);
        field_sub(d, x3, z3);
        field_mul(d, d, a);
        field_mul(c, c, b);
        field_square(a, a);
        field_square(b, b);
        field_sub(e, a, b);
        field_mul(x2, a, b);
        field_add(x3, d, c);
        field_square(x3, x3);
        field_sub(d, d, c);
        field_square(d, d);
        field_mul(z3, d, x1);
        field_scale(c, e, 121665);
        field_add(c, c, a);
        field_mul(z2, e, c);
    }
    field_swap(x2, x3, swapped);
    field_swap(z2, z3, swapped);
    field_invert(z2, z2);
    field_mul(x2, x2, z2);
    copy_bytes(out, field_write(x2));
    let zeros: u8[32] = [0; 32];
    return !equal(out, zeros);
}

// The public key for 32 secret random bytes.
fn x25519_public(secret: const u8[:]) -> u8[32] {
    let result = x25519_public_core(secret);
    wipe_small_stack();
    return result;
}
recursive fn x25519_public_core(secret: const u8[:]) -> u8[32] {
    if wipe_count == 0 {
        let again = x25519_public_core(secret);
        wipe_count += 1;
        return again;
    }
    var base: u8[32] = [0; 32];
    base[0] = 9;
    var out: u8[32] = [0; 32];
    x25519_core(secret, base, out);
    return out;
}

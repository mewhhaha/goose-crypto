// Byte helpers shared by every primitive.
namespace crypto;

import std;

inline fn put_u32be(out: u8[:], at: i64, x: u32) {
    let b = out[at..];
    assert(b.len >= 4);
    b[0] = (x >> 24) as! u8;
    b[1] = (x >> 16) as! u8;
    b[2] = (x >> 8) as! u8;
    b[3] = x as! u8;
}
inline fn put_u32le(out: u8[:], at: i64, x: u32) { put_u32be(out, at, byte_swap(x)); }
inline fn put_u64be(out: u8[:], at: i64, x: u64) {
    put_u32be(out, at, (x >> 32) as! u32);
    put_u32be(out, at + 4, x as! u32);
}
inline fn put_u64le(out: u8[:], at: i64, x: u64) { put_u64be(out, at, byte_swap(x)); }

fn copy_bytes(out: u8[:], from: const u8[:]) {
    assert(out.len == from.len);
    for i in out.len { out[i] = from[i]; }
}
fn clear_bytes(out: u8[:]) {
    for i in out.len { out[i] = 0; }
}

// Whether a and b hold the same bytes. The time depends on the lengths,
// which are treated as public, never on where the bytes differ. Use it for
// every comparison with a secret or a MAC.
fn equal(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    var d: u8 = 0;
    for i in a.len { d |= a[i] ^ b[i]; }
    return d == 0;
}

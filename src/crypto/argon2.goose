// Argon2id (RFC 9106), which turns a password into a key and makes every guess
// cost memory as well as time.
//
// Unlike the rest of this library, it is not constant time, by design. From
// the middle of the first pass on, it picks the memory to read from the data
// itself. Someone who can watch the CPU's cache can use that to guess
// passwords for less memory.
namespace crypto;

import std;
import crypto.wipe;
import binary;
import crypto.support;
import crypto.blake2b;

// The cost of one key. The defaults are RFC 9106's choice for machines with
// little memory: 64 MiB, three passes and four lanes. Its first choice is
// 2 GiB and one pass. The lanes run one after another here, so more lanes
// save an attacker time, but not you.
struct Argon2 {
    memory: i64 = 65536,    // KiB
    passes: i64 = 3,
    lanes: i64 = 4,
}

inline fn argon2_add(x: u64, y: u64) -> u64 { x + y + 2 * (x & 0xffffffff) * (y & 0xffffffff) }

inline fn argon2_mix(a: u64, b: u64, c: u64, d: u64) -> u64, u64, u64, u64 {
    let a1 = argon2_add(a, b);
    let d1 = rotr(d ^ a1, 32);
    let c1 = argon2_add(c, d1);
    let b1 = rotr(b ^ c1, 24);
    let a2 = argon2_add(a1, b1);
    let d2 = rotr(d1 ^ a2, 16);
    let c2 = argon2_add(c1, d2);
    return a2, rotr(b1 ^ c2, 63), c2, d2;
}

// Mixes one 1 KiB block in place, without the outer exclusive or.
fn argon2_permute(q: u64[128]&) {
    // Rows of 16 words.
    for n in 8 {
        let at = n * 16;
        var v0 = q[at];
        var v1 = q[at + 1];
        var v2 = q[at + 2];
        var v3 = q[at + 3];
        var v4 = q[at + 4];
        var v5 = q[at + 5];
        var v6 = q[at + 6];
        var v7 = q[at + 7];
        var v8 = q[at + 8];
        var v9 = q[at + 9];
        var v10 = q[at + 10];
        var v11 = q[at + 11];
        var v12 = q[at + 12];
        var v13 = q[at + 13];
        var v14 = q[at + 14];
        var v15 = q[at + 15];
        v0, v4, v8, v12 = argon2_mix(v0, v4, v8, v12);
        v1, v5, v9, v13 = argon2_mix(v1, v5, v9, v13);
        v2, v6, v10, v14 = argon2_mix(v2, v6, v10, v14);
        v3, v7, v11, v15 = argon2_mix(v3, v7, v11, v15);
        v0, v5, v10, v15 = argon2_mix(v0, v5, v10, v15);
        v1, v6, v11, v12 = argon2_mix(v1, v6, v11, v12);
        v2, v7, v8, v13 = argon2_mix(v2, v7, v8, v13);
        v3, v4, v9, v14 = argon2_mix(v3, v4, v9, v14);
        q[at] = v0;
        q[at + 1] = v1;
        q[at + 2] = v2;
        q[at + 3] = v3;
        q[at + 4] = v4;
        q[at + 5] = v5;
        q[at + 6] = v6;
        q[at + 7] = v7;
        q[at + 8] = v8;
        q[at + 9] = v9;
        q[at + 10] = v10;
        q[at + 11] = v11;
        q[at + 12] = v12;
        q[at + 13] = v13;
        q[at + 14] = v14;
        q[at + 15] = v15;
    }
    // Columns two words wide.
    for n in 8 {
        let at = n * 2;
        var v0 = q[at];
        var v1 = q[at + 1];
        var v2 = q[at + 16];
        var v3 = q[at + 17];
        var v4 = q[at + 32];
        var v5 = q[at + 33];
        var v6 = q[at + 48];
        var v7 = q[at + 49];
        var v8 = q[at + 64];
        var v9 = q[at + 65];
        var v10 = q[at + 80];
        var v11 = q[at + 81];
        var v12 = q[at + 96];
        var v13 = q[at + 97];
        var v14 = q[at + 112];
        var v15 = q[at + 113];
        v0, v4, v8, v12 = argon2_mix(v0, v4, v8, v12);
        v1, v5, v9, v13 = argon2_mix(v1, v5, v9, v13);
        v2, v6, v10, v14 = argon2_mix(v2, v6, v10, v14);
        v3, v7, v11, v15 = argon2_mix(v3, v7, v11, v15);
        v0, v5, v10, v15 = argon2_mix(v0, v5, v10, v15);
        v1, v6, v11, v12 = argon2_mix(v1, v6, v11, v12);
        v2, v7, v8, v13 = argon2_mix(v2, v7, v8, v13);
        v3, v4, v9, v14 = argon2_mix(v3, v4, v9, v14);
        q[at] = v0;
        q[at + 1] = v1;
        q[at + 16] = v2;
        q[at + 17] = v3;
        q[at + 32] = v4;
        q[at + 33] = v5;
        q[at + 48] = v6;
        q[at + 49] = v7;
        q[at + 64] = v8;
        q[at + 65] = v9;
        q[at + 80] = v10;
        q[at + 81] = v11;
        q[at + 96] = v12;
        q[at + 97] = v13;
        q[at + 112] = v14;
        q[at + 113] = v15;
    }
}

// Computes the block numbered to from the blocks numbered x and y. Later
// passes also mix in what the block held before.
fn argon2_fill(memory: u64[:], to: i64, x: i64, y: i64, keep: bool) {
    var r: u64[128] = [0; 128];
    {
        let a = memory[x * 128..x * 128 + 128];
        let b = memory[y * 128..y * 128 + 128];
        assert(a.len == 128 && b.len == 128);
        for i in 128 { r[i] = a[i] ^ b[i]; }
    }
    var q = r;
    argon2_permute(q);
    let out = memory[to * 128..to * 128 + 128];
    assert(out.len == 128);
    if keep { for i in 128 { out[i] ^= q[i] ^ r[i]; } }
    else { for i in 128 { out[i] = q[i] ^ r[i]; } }
}

// The next 128 values that choose blocks to read without looking at data.
fn argon2_addresses(input: u64[128]&, out: u64[128]&) {
    input[6] += 1;
    out = input;
    argon2_permute(out);
    for i in 128 { out[i] ^= input[i]; }
    let middle = out;
    argon2_permute(out);
    for i in 128 { out[i] ^= middle[i]; }
}

fn argon2_number(s: Blake2b&, n: i64) {
    var b: u8[4] = [0; 4];
    put_u32le(b, 0, n as! u32);
    update(s, b);
}
fn argon2_field(s: Blake2b&, data: const u8[:]) {
    argon2_number(s, data.len);
    update(s, data);
}

// BLAKE2b stretched to any length, called H' in the RFC.
fn argon2_hash(input: const u8[:], out: u8[:]) {
    var s = blake2b_state(min(out.len, 64));
    argon2_number(s, out.len);
    update(s, input);
    if out.len <= 64 {
        finish(s, out);
        return;
    }
    var v: u8[64] = [0; 64];
    finish(s, v);
    var at: i64 = 0;
    while out.len - at > 64 {
        copy_bytes(out[at..at + 32], v[..32]);
        at += 32;
        let left = min(out.len - at, 64);
        s = blake2b_state(left);
        update(s, v);
        finish(s, v[..left]);
    }
    copy_bytes(out[at..], v[..out.len - at]);
}

// Fills out with a key made from the password. The salt should be 16 random
// bytes, stored next to whatever the key protects. False, with out untouched,
// if the RFC does not allow the arguments: a salt under 8 bytes, an output
// under 4 bytes, no pass or lane, or under 8 KiB for each lane. Aborts if the
// memory does not fit in one of the program's stacks. goosew reserves 64 MiB
// for each, which the default cost just exceeds, so build with
// --wasm-stack-reserve 256M or more.
fn argon2id(cost: Argon2, password: const u8[:], salt: const u8[:], out: u8[:]) -> bool {
    return argon2id(cost, password, salt, "", "", out);
}

// The same with the RFC's two optional inputs: a secret key kept apart from
// the salts, and context, which the result is then bound to.
fn argon2id(cost: Argon2, password: const u8[:], salt: const u8[:], secret: const u8[:],
        context: const u8[:], out: u8[:]) -> bool {
    let result = argon2id_core(cost, password, salt, secret, context, out);
    wipe_stack();
    return result;
}
recursive fn argon2id_core(cost: Argon2, password: const u8[:], salt: const u8[:], secret: const u8[:],
        context: const u8[:], out: u8[:]) -> bool {
    if wipe_count == 0 {
        let again = argon2id_core(cost, password, salt, secret, context, out);
        wipe_count += 1;
        return again;
    }
    let limit: i64 = 0xffffffff;
    let lanes = cost.lanes;
    if lanes < 1 || lanes > 0xffffff || cost.passes < 1 || cost.passes > limit { return false; }
    if cost.memory < 8 * lanes || cost.memory > limit { return false; }
    if salt.len < 8 || out.len < 4 || out.len > limit { return false; }
    if password.len > limit || salt.len > limit || secret.len > limit || context.len > limit { return false; }

    var start: u8[72] = [0; 72];
    var s = Blake2b {};
    argon2_number(s, lanes);
    argon2_number(s, out.len);
    argon2_number(s, cost.memory);
    argon2_number(s, cost.passes);
    argon2_number(s, 0x13);     // the version
    argon2_number(s, 2);        // Argon2id
    argon2_field(s, password);
    argon2_field(s, salt);
    argon2_field(s, secret);
    argon2_field(s, context);
    finish(s, start[..64]);

    // Each lane is a row of blocks, cut into four segments.
    let segment = cost.memory / (4 * lanes);
    let width = segment * 4;
    var memory: u64[>..] = [];
    memory.resize(width * lanes * 128, 0);
    var bytes: u8[1024] = [0; 1024];
    for lane in lanes {
        for column in 2 {
            put_u32le(start, 64, column as! u32);
            put_u32le(start, 68, lane as! u32);
            argon2_hash(start, bytes);
            let at = (lane * width + column) * 128;
            for i in 128 { memory[at + i] = binary::u64le(bytes, i * 8); }
        }
    }

    for pass in cost.passes {
        for slice in 4 {
            for lane in lanes { argon2_segment(memory, cost, segment, pass, slice, lane); }
        }
    }

    var last: u64[128] = [0; 128];
    for lane in lanes {
        let at = (lane * width + width - 1) * 128;
        for i in 128 { last[i] ^= memory[at + i]; }
    }
    for i in 128 { put_u64le(bytes, i * 8, last[i]); }
    argon2_hash(bytes, out);
    wipe(memory[..]);
    return true;
}

fn argon2_segment(memory: u64[:], cost: const Argon2&, segment: i64, pass: i64, slice: i64, lane: i64) {
    let width = segment * 4;
    let lanes = cost.lanes;
    // Only the first half of the first pass hides which blocks it reads.
    let hidden = pass == 0 && slice < 2;
    var input: u64[128] = [0; 128];
    var addresses: u64[128] = [0; 128];
    input[0] = pass as! u64;
    input[1] = lane as! u64;
    input[2] = slice as! u64;
    input[3] = (width * lanes) as! u64;
    input[4] = cost.passes as! u64;
    input[5] = 2;

    // The first two blocks of each lane are already there.
    let first: i64 = if pass == 0 && slice == 0 { 2 } else { 0 };
    if hidden && first > 0 { argon2_addresses(input, addresses); }
    for n in first..segment {
        let column = slice * segment + n;
        let previous = lane * width + (if column == 0 { width - 1 } else { column - 1 });
        if hidden && n % 128 == 0 { argon2_addresses(input, addresses); }
        let random = if hidden { addresses[n % 128] } else { memory[previous * 128] };

        // Which lane, and how many of its finished blocks can be chosen.
        let from = if pass == 0 && slice == 0 { lane } else { (random >> 32) as! i64 % lanes };
        let done = if pass == 0 { slice * segment } else { width - segment };
        let count = if from == lane { done + n - 1 } else if n == 0 { done - 1 } else { done };
        // Prefers recent blocks.
        let x = random & 0xffffffff;
        let back = (((x * x) >> 32) * count as! u64) >> 32;
        let oldest = if pass == 0 { 0 } else { (slice + 1) * segment };
        let chosen = (oldest + count - 1 - back as! i64) % width;
        argon2_fill(memory, lane * width + column, previous, from * width + chosen, pass > 0);
    }
}

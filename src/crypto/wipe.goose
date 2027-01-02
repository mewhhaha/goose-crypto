// Erases secrets from memory once they are no longer needed.
//
// Compilers drop writes that nothing reads, and they copy secrets to places
// the source does not name: temporaries, and registers saved to the stack.
// So the library does not try to clear each variable. It works like this:
//
//  1. The code that touches secrets runs in a function of its own, named
//     ..._core, whose frames all lie below its caller's.
//  2. The public function calls it, then wipe_stack, which overwrites the
//     stack where those frames were.
//  3. wipe and wipe_state clear what outlives a call.
//
// Clang does drop a plain loop that clears an array nobody reads again. So
// every erasing write here stores a value the compiler cannot know, and
// wipe_seen then uses one of them.
//
// Both steps fail if a compiler moves a core function into its caller. A
// core function therefore calls itself if wipe_count is 0. That never
// happens, but no compiler can know, and none of those used here inlines a
// recursive function. tests/erase.py checks the result in compiled programs.
namespace crypto;

import std;

// Counts erasures. It starts at 1 and would take centuries to wrap to 0.
var wipe_count: u64 = 1;

// Makes the program's later behaviour depend on an element of b that no
// compiler can predict, so that everything written to b has to be there.
inline fn wipe_seen<T>(b: const T[:]) {
    wipe_count += 1;
    if b.len > 0 { wipe_count += b[(wipe_count % b.len as! u64) as! i64] as! u64; }
}

// Overwrites b with zeros. Call it on your own copies of keys.
fn wipe<T>(b: T[:]) {
    // This is 0, but a compiler that knew that could fold the element read
    // below, and then drop the writes.
    let zero = (wipe_count >> 63) as! T;
    for i in b.len { b[i] = zero; }
    wipe_seen(b);
}

// Fills the machine's own stack, where a compiler saves registers and which
// Wasm hides. z is 0, and so is every variable, but the compiler cannot know
// that, and it has to save them all during the call. A frame covers a little
// over 320 bytes.
recursive fn wipe_frames(depth: i64, z: u64) -> u64 {
    if depth == 0 { return z; }
    let v0 = rotl(z, 1) ^ z;
    let v1 = rotl(v0, 3) ^ z;
    let v2 = rotl(v1, 5) ^ z;
    let v3 = rotl(v2, 7) ^ z;
    let v4 = rotl(v3, 9) ^ z;
    let v5 = rotl(v4, 11) ^ z;
    let v6 = rotl(v5, 13) ^ z;
    let v7 = rotl(v6, 15) ^ z;
    let v8 = rotl(v7, 17) ^ z;
    let v9 = rotl(v8, 19) ^ z;
    let v10 = rotl(v9, 21) ^ z;
    let v11 = rotl(v10, 23) ^ z;
    let v12 = rotl(v11, 25) ^ z;
    let v13 = rotl(v12, 27) ^ z;
    let v14 = rotl(v13, 29) ^ z;
    let v15 = rotl(v14, 31) ^ z;
    let v16 = rotl(v15, 1) ^ z;
    let v17 = rotl(v16, 3) ^ z;
    let v18 = rotl(v17, 5) ^ z;
    let v19 = rotl(v18, 7) ^ z;
    let v20 = rotl(v19, 9) ^ z;
    let v21 = rotl(v20, 11) ^ z;
    let v22 = rotl(v21, 13) ^ z;
    let v23 = rotl(v22, 15) ^ z;
    let v24 = rotl(v23, 17) ^ z;
    let v25 = rotl(v24, 19) ^ z;
    let v26 = rotl(v25, 21) ^ z;
    let v27 = rotl(v26, 23) ^ z;
    let v28 = rotl(v27, 25) ^ z;
    let v29 = rotl(v28, 27) ^ z;
    let v30 = rotl(v29, 29) ^ z;
    let v31 = rotl(v30, 31) ^ z;
    let v32 = rotl(v31, 1) ^ z;
    let v33 = rotl(v32, 3) ^ z;
    let v34 = rotl(v33, 5) ^ z;
    let v35 = rotl(v34, 7) ^ z;
    let v36 = rotl(v35, 9) ^ z;
    let v37 = rotl(v36, 11) ^ z;
    let v38 = rotl(v37, 13) ^ z;
    let v39 = rotl(v38, 15) ^ z;
    let r = wipe_frames(depth - 1, z);
    return r
        ^ v0 ^ v1 ^ v2 ^ v3 ^ v4 ^ v5 ^ v6 ^ v7 ^ v8 ^ v9
        ^ v10 ^ v11 ^ v12 ^ v13 ^ v14 ^ v15 ^ v16 ^ v17 ^ v18 ^ v19
        ^ v20 ^ v21 ^ v22 ^ v23 ^ v24 ^ v25 ^ v26 ^ v27 ^ v28 ^ v29
        ^ v30 ^ v31 ^ v32 ^ v33 ^ v34 ^ v35 ^ v36 ^ v37 ^ v38 ^ v39;
}

// Fills the stack that holds arrays and structs. A native build through C has
// just one stack, and this covers all of it.
recursive fn wipe_arrays_small() {
    var zeros: u8[16384] = [(wipe_count >> 63) as! u8; 16384];
    wipe_seen(zeros);
    if wipe_count == 0 {
        wipe_arrays_small();
        wipe_count += 1;
    }
}
recursive fn wipe_arrays_large() {
    var zeros: u8[32768] = [(wipe_count >> 63) as! u8; 32768];
    wipe_seen(zeros);
    if wipe_count == 0 {
        wipe_arrays_large();
        wipe_count += 1;
    }
}

// Every frame has a few bytes that nothing writes, such as padding. A second
// round, moved by the size of this function's own frame, covers those.
recursive fn wipe_frames_twice(depth: i64, z: u64) -> u64 {
    let a = rotl(z, 1) ^ z;
    let b = rotl(a, 3) ^ z;
    let c = rotl(b, 5) ^ z;
    let d = rotl(c, 7) ^ z;
    let e = rotl(d, 9) ^ z;
    let f = rotl(e, 11) ^ z;
    let g = rotl(f, 13) ^ z;
    let h = rotl(g, 15) ^ z;
    let r = if wipe_count == 0 { wipe_frames_twice(depth, z) } else { wipe_frames(depth, z) };
    return r ^ a ^ b ^ c ^ d ^ e ^ f ^ g ^ h;
}

// Replaces what is left in the 16 vector registers of x86-64. Each variable is
// 0.0 and needs a register of its own until the loop ends. Arithmetic on an f64
// leaves the register's upper half as it was in the first operand, and turning an
// integer into one keeps the old upper half of some register. Only a load clears
// it. So the 0.0 comes from memory, at a place the compiler cannot know.
recursive fn wipe_vectors(z: u64) -> u64 {
    var zeros: f64[4] = [z as! f64; 4];
    let zero = zeros[z as! i64];
    var x0 = zero;
    var x1 = zero;
    var x2 = zero;
    var x3 = zero;
    var x4 = zero;
    var x5 = zero;
    var x6 = zero;
    var x7 = zero;
    var x8 = zero;
    var x9 = zero;
    var x10 = zero;
    var x11 = zero;
    var x12 = zero;
    var x13 = zero;
    var x14 = zero;
    var x15 = zero;
    for i in 0..2 + z as! i64 {
        x0 = x0 * x3 + x1;
        x1 = x1 * x10 + x2;
        x2 = x2 * x1 + x3;
        x3 = x3 * x8 + x4;
        x4 = x4 * x15 + x5;
        x5 = x5 * x6 + x6;
        x6 = x6 * x13 + x7;
        x7 = x7 * x4 + x8;
        x8 = x8 * x11 + x9;
        x9 = x9 * x2 + x10;
        x10 = x10 * x9 + x11;
        x11 = x11 * x0 + x12;
        x12 = x12 * x7 + x13;
        x13 = x13 * x14 + x14;
        x14 = x14 * x5 + x15;
        x15 = x15 * x12 + x0;
    }
    if wipe_count == 0 { return wipe_vectors(z) + 1; }
    return (x0 + x1 + x2 + x3 + x4 + x5 + x6 + x7
        + x8 + x9 + x10 + x11 + x12 + x13 + x14 + x15) as! u64;
}

// Copies of a few dozen bytes go through registers that wtime-aot, since
// v0.18.51, gives to no variable of a function with a loop. The copy of 64
// bytes uses all four. The loop makes wtime-aot compile it that way. Without
// optimizations, Clang copies the state of a hash through up to eight registers
// that nothing else uses there. The copy of 256 bytes takes all of those.
recursive fn wipe_fixed_copies(z: u64) {
    var from: u64[8] = [z; 8];
    var to: u64[8] = [z; 8];
    var wide: u64[32] = [z; 32];
    var wide_to: u64[32] = [z; 32];
    for i in 0..2 + z as! i64 {
        wide[i] = z;
        wide_to = wide;
        wipe_seen(wide_to);
        from[i] = z;
        to = from;
        wipe_seen(to);
    }
    if wipe_count == 0 {
        wipe_fixed_copies(z);
        wipe(to);
        wipe(wide_to);
    }
}

// The C library copies memory through vector registers of its own choice,
// which depend on the size and the CPU. These three sizes use all of them. The
// compiler cannot know the sizes, so the copies stay calls to the C library.
recursive fn wipe_copies(z: i64) {
    var from: u8[1024] = [0; 1024];
    var to: u8[1024] = [0; 1024];
    wipe(from);
    for size in [1024, 512, 256] {
        to[..size - z].move_from(from[z..size]);
        wipe_seen(to);
    }
    if wipe_count == 0 {
        wipe_copies(z);
        wipe(to);
    }
}

fn wipe_all_frames(depth: i64) {
    let z = wipe_count >> 63;
    wipe_count += wipe_frames(depth, z) + wipe_frames_twice(depth, z) + wipe_vectors(z) + 1;
    wipe_fixed_copies(z);
}

// Erases what the last operation left on the stack. Operations with a key do
// this themselves. Call it after hashing a secret with a plain hash.
//
// The copies come first. The dynamic linker saves all vector registers on the
// stack when a program calls a function of the C library for the first time, so
// they have to be clean before the stack is.
fn wipe_stack() {
    wipe_copies((wipe_count >> 63) as! i64);
    wipe_arrays_large();
    wipe_all_frames(36);
}
// Enough for everything except P-256, Ed25519, BLAKE2b and Argon2id, and
// about three times faster.
fn wipe_small_stack() {
    wipe_copies((wipe_count >> 63) as! i64);
    wipe_arrays_small();
    wipe_all_frames(9);
}

// Hashes data in one step, apart from the caller so that wipe_stack can erase
// what is left. It does not erase anything itself, because most hashed data
// is public.
recursive fn hash_core<H>(fresh: H, data: const u8[:], out: u8[:]) {
    if wipe_count == 0 {
        hash_core(fresh, data, out);
        wipe_count += 1;
    }
    var s = fresh;
    update(s, data);
    finish(s, out);
}

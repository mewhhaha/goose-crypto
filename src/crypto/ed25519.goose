// Ed25519 (RFC 8032), without prehashing or a context.
namespace crypto;

import std;
import crypto.wipe;
import binary;
import crypto.support;
import crypto.sha512;
import crypto.field25519;

const EDWARDS_D: u64[10] = [56195235, 13857412, 51736253, 6949390, 114729, 24766616, 60832955, 30306712, 48412415, 21499315];
const EDWARDS_2D: u64[10] = [45281625, 27714825, 36363642, 13898781, 229458, 15978800, 54557047, 27058993, 29715967, 9444199];
const ROOT_MINUS_1: u64[10] = [34513072, 25610706, 9377949, 3500415, 12389472, 33281959, 41962654, 31548777, 326685, 11406482];
const BASE_X: u64[10] = [52811034, 25909283, 16144682, 17082669, 27570973, 30858332, 40966398, 8378388, 20764389, 8758491];
const BASE_Y: u64[10] = [40265304, 26843545, 13421772, 20132659, 26843545, 6710886, 53687091, 13421772, 40265318, 26843545];
const BASE_T: u64[10] = [28827043, 27438313, 39759291, 244362, 8635006, 11264893, 19351346, 13413597, 16611511, 27139452];

// The group order 2^252 + 27742317777372353535851937790883648493.
const ORDER: u64[8] = [
    0x5cf5d3ed, 0x5812631a, 0xa2f79cd6, 0x14def9de,
    0x00000000, 0x00000000, 0x00000000, 0x10000000,
];

// Entry n is the sum of 2^(64 b) * B over the bits b set in n, as the
// field elements y + x, y - x and 2 d x y, one to a row.
const BASE_COMB: u64[480] = [
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    25967493, 19198397, 29566455, 3660896, 54414519, 4014786, 27544626, 21800161, 61029707, 2047604,
    54563134, 934261, 64385954, 3049989, 66381436, 9406985, 12720692, 5043384, 19500929, 18085054,
    58370664, 4489569, 9688441, 18769238, 10184608, 21191052, 29287918, 11864899, 42594502, 29115885,
    64091413, 10058205, 1980837, 3964243, 22160966, 12322533, 60677741, 20936246, 12228556, 26550755,
    32944382, 14922211, 44263970, 5188527, 21913450, 24834489, 4001464, 13238564, 60994061, 8653814,
    22865569, 28901697, 27603667, 21009037, 14348957, 8234005, 24808405, 5719875, 28483275, 2841751,
    1989096, 24207704, 30146570, 22753856, 35540176, 4580428, 39151743, 31811522, 40141116, 10201955,
    8676004, 23997863, 60488046, 2834072, 12018111, 1262326, 12154436, 31848867, 24181778, 2479830,
    39561027, 29933814, 55430265, 694157, 1244790, 7563226, 63465557, 12404326, 7987052, 21830081,
    11374242, 12660715, 17861383, 21013599, 10935567, 1099227, 53222788, 24462691, 39381819, 11358503,
    54378055, 10311866, 1510375, 10778093, 64989409, 24408729, 32676002, 11149336, 40985213, 4985767,
    48012542, 341146, 60911379, 33315398, 15756972, 24757770, 66125820, 13794113, 47694557, 17933176,
    62678856, 648056, 31384611, 17204624, 60588021, 8106392, 14624995, 27901610, 38602051, 10126553,
    61028846, 9129668, 44377386, 8611524, 34949269, 16052465, 18704982, 8772605, 61314087, 19357102,
    22472221, 9473251, 20136607, 3545737, 6583525, 28160389, 44807891, 28853391, 37392334, 20479679,
    57279564, 29445960, 16540348, 25812076, 15955698, 18982952, 11561321, 24414771, 15793243, 20534888,
    1208348, 3808679, 57409472, 5250273, 39285616, 191259, 10659206, 6395949, 20314229, 29999239,
    64955422, 4260297, 27710638, 22385792, 58529726, 10918622, 57519664, 245709, 50363324, 26473180,
    64196810, 30815003, 52397853, 27834580, 62775701, 4380255, 6014946, 14545162, 47643912, 29152025,
    10017796, 15920398, 48558718, 26351677, 1984510, 3446813, 46156647, 32357111, 15251529, 2975278,
    12777097, 32531075, 29704761, 4041038, 33834264, 743744, 31466336, 14221651, 51059398, 17073314,
    793280, 24323954, 8836301, 27318725, 39747955, 31184838, 33152842, 28669181, 57202663, 32932579,
    5666214, 525582, 20782575, 25516013, 42570364, 14657739, 16099374, 1468826, 60937436, 18367850,
    62249590, 29775088, 64191105, 26806412, 7778749, 11688288, 36704511, 23683193, 65549940, 23690785,
    10666484, 22545923, 65536337, 14574406, 33913539, 3100313, 54338524, 12065532, 17172465, 18251938,
    21098884, 14267519, 2351070, 8916607, 36545832, 22062925, 15773440, 3623271, 64400693, 16797632,
    48260556, 10532635, 13162400, 32051799, 14345811, 12380276, 55405695, 30009961, 1941254, 18909527,
    30341120, 16430044, 64448384, 2511959, 37804501, 2737271, 66393141, 9193223, 51103317, 20584014,
    65364876, 25449128, 37855835, 21581351, 48802090, 25891747, 6901437, 19434198, 9943479, 28238953,
    31969798, 7967153, 8955209, 7115550, 46463975, 28005022, 28734582, 7563797, 60493502, 8601077,
    48716872, 10736546, 23861626, 9052160, 15955978, 12329328, 31253580, 17876711, 20575600, 32523809,
    16678346, 19195772, 37343158, 8281418, 64240356, 25042205, 32706074, 13869361, 58231188, 578952,
    22694915, 29097656, 29402142, 10609596, 12393514, 10083943, 42271230, 9465662, 9244769, 14895110,
    40048095, 289603, 38929533, 3085685, 2987060, 22894700, 17280211, 29218551, 21357044, 1113015,
    50803223, 5373105, 37854936, 13606270, 51988196, 4323330, 65928888, 15189169, 43316304, 6091070,
    42858948, 8034340, 46507950, 3251098, 23984608, 9786034, 2664017, 9329462, 38376396, 7907776,
    6062367, 8646453, 16804867, 32282464, 9625329, 30556287, 24319371, 23385113, 48259621, 25111823,
    17431460, 21130829, 57583136, 28322584, 3552973, 4201607, 57040169, 15627003, 54598446, 1120551,
    26747231, 21572453, 5341569, 20341171, 7208512, 1498346, 51882680, 11658865, 61197326, 3287151,
    1904716, 29420890, 23638460, 13144862, 16039401, 15035491, 8784782, 14243278, 66047038, 28186097,
    52953536, 9809186, 33066810, 23192064, 33193722, 20167233, 13995683, 22631658, 56480792, 2586799,
    66087039, 4455675, 57952126, 27758363, 24832936, 23462733, 53515022, 5856403, 44841764, 23927224,
    66828354, 29022673, 55665263, 27984904, 31948145, 33081498, 30652344, 33049413, 23313551, 2512041,
    8321084, 3330807, 4510805, 30604446, 39507739, 6611877, 32869763, 31849117, 30301292, 16936235,
    54743236, 21982816, 11962522, 2961320, 35956300, 21626671, 24989996, 28090212, 40912471, 27714978,
];

// Extended coordinates: x = X/Z, y = Y/Z, x * y = T/Z.
struct Point { x: Field, y: Field, z: Field, t: Field }
// A point prepared as the second operand of an addition.
struct Addend { sum: Field, diff: Field, z2: Field, t2d: Field }

fn point_zero() -> Point { Point { x: Field {}, y: field_small(1), z: field_small(1), t: Field {} } }
fn point_base() -> Point {
    return Point { x: Field { v: BASE_X }, y: Field { v: BASE_Y }, z: field_small(1), t: Field { v: BASE_T } };
}

fn point_addend(p: const Point&) -> Addend {
    var a = Addend { sum: Field {}, diff: Field {}, z2: Field {}, t2d: Field {} };
    let d2 = Field { v: EDWARDS_2D };
    field_add(a.sum, p.y, p.x);
    field_sub(a.diff, p.y, p.x);
    field_add(a.z2, p.z, p.z);
    field_mul(a.t2d, p.t, d2);
    return a;
}

// Complete for every pair of points on the curve, so it needs no special
// cases for equal points or the identity.
fn point_add(p: Point&, q: const Addend&) {
    var a = Field {};
    var b = Field {};
    var c = Field {};
    var d = Field {};
    var e = Field {};
    var f = Field {};
    field_sub(a, p.y, p.x);
    field_mul(a, a, q.diff);
    field_add(b, p.y, p.x);
    field_mul(b, b, q.sum);
    field_mul(c, p.t, q.t2d);
    field_mul(d, p.z, q.z2);
    field_sub(e, b, a);
    field_sub(f, d, c);
    field_add(c, d, c);     // g
    field_add(d, b, a);     // h
    field_mul(p.x, e, f);
    field_mul(p.y, c, d);
    field_mul(p.t, e, d);
    field_mul(p.z, f, c);
}

fn point_double(p: Point&) {
    var a = Field {};
    var b = Field {};
    var c = Field {};
    var e = Field {};
    var g = Field {};
    var h = Field {};
    field_square(a, p.x);
    field_square(b, p.y);
    field_square(c, p.z);
    field_add(c, c, c);
    field_add(h, a, b);
    field_add(e, p.x, p.y);
    field_square(e, e);
    field_sub(e, h, e);     // 4 times the reduced size
    field_sub(g, a, b);     // 3 times
    field_add(c, c, g);     // 5 times
    field_mul(p.x, e, c);
    field_mul(p.y, g, h);
    field_mul(p.t, e, h);
    field_mul(p.z, c, g);
}

fn point_write(p: const Point&) -> u8[32] {
    var i = Field {};
    var x = Field {};
    var y = Field {};
    field_invert(i, p.z);
    field_mul(x, p.x, i);
    field_mul(y, p.y, i);
    var out = field_write(y);
    out[31] |= field_write(x)[0] << 7;
    return out;
}

// Decodes a public point. False for y >= p, for x = 0 with its sign set and
// for bytes that are not on the curve.
fn point_read(bytes: const u8[:], p: Point&) -> bool {
    let y = field_read(bytes);
    let sign = bytes[31] >> 7;
    var canonical = field_write(y);
    canonical[31] |= sign << 7;
    if !equal(canonical, bytes) { return false; }

    let one = field_small(1);
    let dd = Field { v: EDWARDS_D };
    var u = Field {};
    var v = Field {};
    var v3 = Field {};
    var x = Field {};
    var t = Field {};
    field_square(t, y);
    field_sub(u, t, one);
    field_mul(v, t, dd);
    field_add(v, v, one);
    // x = u v^3 (u v^7)^((p - 5) / 8) is a root of u/v if one exists, up to
    // a factor of sqrt(-1).
    field_square(v3, v);
    field_mul(v3, v3, v);
    field_square(x, v3);
    field_mul(x, x, v);
    field_mul(x, x, u);
    field_root_power(x, x);
    field_mul(x, x, v3);
    field_mul(x, x, u);
    field_square(t, x);
    field_mul(t, t, v);
    let want = field_write(u);
    if !equal(field_write(t), want) {
        let root = Field { v: ROOT_MINUS_1 };
        field_mul(x, x, root);
        field_square(t, x);
        field_mul(t, t, v);
        if !equal(field_write(t), want) { return false; }
    }
    let zeros: u8[32] = [0; 32];
    let encoded = field_write(x);
    if equal(encoded, zeros) && sign == 1 { return false; }
    if (encoded[0] & 1) != sign {
        let zero = Field {};
        field_sub(x, zero, x);
        field_scale(x, x, 1);
    }
    p.x = x;
    p.y = y;
    p.z = one;
    field_mul(p.t, x, y);
    return true;
}

// Whether p is one of the eight points that 8 * p maps to the identity.
fn point_small_order(p: const Point&) -> bool {
    var q = p;
    for _ in 3 { point_double(q); }
    let zeros: u8[32] = [0; 32];
    return equal(field_write(q.x), zeros);
}

// The multiples 0 to 15 of p.
fn point_multiples(p: const Point&) -> Addend[16] {
    var q = point_zero();
    let step = point_addend(p);
    var out: Addend[16] = [point_addend(q); 16];
    for i in 1..16 {
        point_add(q, step);
        out[i] = point_addend(q);
    }
    return out;
}

// Adds entry digit of BASE_COMB for a secret digit, by reading every entry.
fn point_add_comb(p: Point&, digit: u64) {
    var pick: u64[30] = [0; 30];
    for n in 16 {
        let mask = 0 - (((digit ^ n as! u64) - 1) >> 63);
        let row = BASE_COMB[n * 30..n * 30 + 30];
        assert(row.len == 30);
        for i in 30 { pick[i] |= mask & row[i]; }
    }
    var q = Addend { sum: Field {}, diff: Field {}, z2: field_small(2), t2d: Field {} };
    for i in 10 {
        q.sum.v[i] = pick[i];
        q.diff.v[i] = pick[10 + i];
        q.t2d.v[i] = pick[20 + i];
    }
    point_add(p, q);
}

// scalar * B for a secret scalar. The comb takes bits i, i + 64, i + 128 and
// i + 192 together, so 64 doublings cover all 256.
fn point_mul_base(scalar: const u8[:]) -> Point {
    assert(scalar.len == 32);
    var p = point_zero();
    for n in 64 {
        let i = 63 - n;
        var digit: u64 = 0;
        for b in 4 {
            digit |= ((scalar[b * 8 + i / 8] >> (i % 8)) & 1) as u64 << b;
        }
        point_double(p);
        point_add_comb(p, digit);
    }
    return p;
}

// Reduces 64 little-endian bytes modulo the group order, one bit at a time
// with a masked subtraction for each.
fn scalar_reduce(wide: const u8[:]) -> u8[32] {
    assert(wide.len == 64);
    var r: u64[8] = [0; 8];
    for i in 512 {
        let k = 511 - i;
        var c = ((wide[k / 8] >> (k % 8)) & 1) as u64;
        var s: u64[8] = [0; 8];
        var borrow: u64 = 0;
        for j in 8 {
            let x = (r[j] << 1) | c;
            c = x >> 32;
            r[j] = x & 0xffffffff;
            let y = r[j] - ORDER[j] - borrow;
            borrow = y >> 63;
            s[j] = y & 0xffffffff;
        }
        let keep = 0 - borrow;
        for j in 8 { r[j] = (r[j] & keep) | (s[j] & ~keep); }
    }
    var out: u8[32] = [0; 32];
    for j in 8 { put_u32le(out, j * 4, r[j] as! u32); }
    return out;
}

// (a * b + c) modulo the group order.
fn scalar_mul_add(a: const u8[:], b: const u8[:], c: const u8[:]) -> u8[32] {
    var t: u64[16] = [0; 16];
    for i in 8 { t[i] = binary::u32le(c, i * 4); }
    for i in 8 {
        let x = binary::u32le(a, i * 4) as u64;
        var carry: u64 = 0;
        for j in 8 {
            carry += t[i + j] + x * binary::u32le(b, j * 4) as u64;
            t[i + j] = carry & 0xffffffff;
            carry >>= 32;
        }
        t[i + 8] = carry;
    }
    var wide: u8[64] = [0; 64];
    for i in 16 { put_u32le(wide, i * 4, t[i] as! u32); }
    return scalar_reduce(wide);
}

fn scalar_canonical(s: const u8[:]) -> bool {
    var borrow: u64 = 0;
    for j in 8 { borrow = (binary::u32le(s, j * 4) as u64 - ORDER[j] - borrow) >> 63; }
    return borrow == 1;
}

fn ed25519_expand(seed: const u8[:]) -> u8[64] {
    assert(seed.len == 32);
    var h = sha512(seed);
    h[0] &= 248;
    h[31] = (h[31] & 127) | 64;
    return h;
}

// The public key for a seed of 32 secret random bytes.
fn ed25519_public(seed: const u8[:]) -> u8[32] {
    let result = ed25519_public_core(seed);
    wipe_stack();
    return result;
}
recursive fn ed25519_public_core(seed: const u8[:]) -> u8[32] {
    if wipe_count == 0 {
        let again = ed25519_public_core(seed);
        wipe_count += 1;
        return again;
    }
    let h = ed25519_expand(seed);
    let a = point_mul_base(h[..32]);
    return point_write(a);
}

// Signs message. Deterministic, so it needs no random numbers. The public
// key is derived again from the seed, because signing with a mismatched one
// would reveal the secret.
fn ed25519_sign(seed: const u8[:], message: const u8[:]) -> u8[64] {
    let result = ed25519_sign_core(seed, message);
    wipe_stack();
    return result;
}
recursive fn ed25519_sign_core(seed: const u8[:], message: const u8[:]) -> u8[64] {
    if wipe_count == 0 {
        let again = ed25519_sign_core(seed, message);
        wipe_count += 1;
        return again;
    }
    let h = ed25519_expand(seed);
    let a = point_mul_base(h[..32]);
    let public = point_write(a);
    var wide: u8[64] = [0; 64];
    var s = Sha512 {};
    update(s, h[32..]);
    update(s, message);
    finish(s, wide);
    let r = scalar_reduce(wide);
    var out: u8[64] = [0; 64];
    let big_r = point_mul_base(r);
    copy_bytes(out[..32], point_write(big_r));
    s = Sha512 {};
    update(s, out[..32]);
    update(s, public);
    update(s, message);
    finish(s, wide);
    let k = scalar_reduce(wide);
    copy_bytes(out[32..], scalar_mul_add(k, h[..32], r));
    return out;
}

// Whether signature is valid for message under key. Rejects s at or above
// the group order, noncanonical keys, and keys or R of small order, with
// which one signature can fit many messages. Compares R by its bytes,
// without clearing the cofactor. Not constant time: every input is public.
fn ed25519_verify(key: const u8[:], message: const u8[:], signature: const u8[:]) -> bool {
    if key.len != 32 || signature.len != 64 { return false; }
    if !scalar_canonical(signature[32..]) { return false; }
    var a = point_zero();
    if !point_read(key, a) || point_small_order(a) { return false; }
    var wide: u8[64] = [0; 64];
    var s = Sha512 {};
    update(s, signature[..32]);
    update(s, key);
    update(s, message);
    finish(s, wide);
    let k = scalar_reduce(wide);
    // R should equal s * B - k * A.
    let zero = Field {};
    field_sub(a.x, zero, a.x);
    field_scale(a.x, a.x, 1);
    field_sub(a.t, zero, a.t);
    field_scale(a.t, a.t, 1);
    let base = point_base();
    let bases = point_multiples(base);
    let keys = point_multiples(a);
    var p = point_zero();
    for i in 64 {
        let n = 63 - i;
        if i > 0 { for _ in 4 { point_double(p); } }
        let x = ((signature[32 + n / 2] >> ((n % 2) * 4)) & 15) as i64;
        let y = ((k[n / 2] >> ((n % 2) * 4)) & 15) as i64;
        if x != 0 { point_add(p, bases[x]); }
        if y != 0 { point_add(p, keys[y]); }
    }
    return equal(point_write(p), signature[..32]) && !point_small_order(p);
}

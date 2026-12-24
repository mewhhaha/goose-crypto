// Runs one primitive per input line for the Python tests. Fields are hex,
// separated by spaces, with "-" for an empty one. Results go out as hex.
import std;
import os;
import crypto.sha256;
import crypto.sha512;
import crypto.hmac;
import crypto.kdf;
import crypto.chacha20_poly1305;
import crypto.xchacha20_poly1305;
import crypto.secret;
import crypto.aes_gcm;
import crypto.x25519;
import crypto.ed25519;
import crypto.aes;
import crypto.argon2;
import crypto.blake2b;
import crypto.sha1;
import crypto.tls12;
import crypto.crc32;
import crypto.p256;
import crypto.md5;

const HEX: const u8[:] = "0123456789abcdef";

fn nibble(c: u8) -> u8 { if c >= 'a' { c - 'a' + 10 } else { c - '0' } }

fn field(line: const u8[:], at: i64&, out: u8[>..]&) {
    if at < line.len && line[at] == '-' { at += 2; return; }
    while at + 1 < line.len && line[at] != ' ' {
        out.push((nibble(line[at]) << 4) | nibble(line[at + 1]));
        at += 2;
    }
    at += 1;
}

fn show(ok: bool, b: const u8[:], out: u8[>..]&) {
    if ok {
        for x in b {
            out.push(HEX[(x >> 4) as i64]);
            out.push(HEX[(x & 15) as i64]);
        }
    } else { out.append("fail"); }
    out.push('\n');
}

// Feeds data in pieces of 1, 2, 3 ... bytes to cross every buffer boundary.
fn pieces<S>(s: S&, data: const u8[:]) {
    var at: i64 = 0;
    var n: i64 = 1;
    while at < data.len {
        let take = min(n, data.len - at);
        crypto::update(s, data[at..at + take]);
        at += take;
        n += 1;
    }
}

fn number(b: const u8[:]) -> i64 {
    var n: i64 = 0;
    for x in b { n = n * 256 + x; }
    return n;
}

fn main() {
    var line: u8[>..] = [];
    var out: u8[>..] = [];
    while read_line(line) {
        var at: i64 = 0;
        while line[at] != ' ' { at += 1; }
        let op = line[..at];
        at += 1;
        var a: u8[>..] = [];
        var b: u8[>..] = [];
        var c: u8[>..] = [];
        var d: u8[>..] = [];
        var e: u8[>..] = [];
        field(line, at, a);
        field(line, at, b);
        field(line, at, c);
        field(line, at, d);
        field(line, at, e);
        var d32: u8[32] = [0; 32];
        var d48: u8[48] = [0; 48];
        var d65: u8[65] = [0; 65];
        var d20: u8[20] = [0; 20];
        var d64: u8[64] = [0; 64];
        var tag: u8[16] = [0; 16];
        if op == "sha256" {
            var s = crypto::Sha256 {};
            pieces(s, a);
            crypto::finish(s, d32);
            assert(crypto::equal(d32, crypto::sha256(a)));
            show(true, d32, out);
        } else if op == "sha384" {
            var s = crypto::sha384_state();
            pieces(s, a);
            crypto::finish(s, d48);
            assert(crypto::equal(d48, crypto::sha384(a)));
            show(true, d48, out);
        } else if op == "sha512" {
            var s = crypto::Sha512 {};
            pieces(s, a);
            crypto::finish(s, d64);
            assert(crypto::equal(d64, crypto::sha512(a)));
            show(true, d64, out);
        } else if op == "hmac256" {
            show(true, crypto::hmac_sha256(a, b), out);
        } else if op == "hmac384" {
            show(true, crypto::hmac_sha384(a, b), out);
        } else if op == "hmac512" {
            show(true, crypto::hmac_sha512(a, b), out);
        } else if op == "hkdf256" || op == "hkdf384" || op == "hkdf512" {
            for _ in number(d) { e.push(0); }
            let ok = if op == "hkdf256" { crypto::hkdf(crypto::Sha256 {}, a, b, c, e) }
                else if op == "hkdf384" { crypto::hkdf(crypto::sha384_state(), a, b, c, e) }
                else { crypto::hkdf(crypto::Sha512 {}, a, b, c, e) };
            show(ok, e, out);
        } else if op == "pbkdf256" || op == "pbkdf384" || op == "pbkdf512" {
            for _ in number(d) { e.push(0); }
            let n = number(c);
            let ok = if op == "pbkdf256" { crypto::pbkdf2(crypto::Sha256 {}, a, b, n, e) }
                else if op == "pbkdf384" { crypto::pbkdf2(crypto::sha384_state(), a, b, n, e) }
                else { crypto::pbkdf2(crypto::Sha512 {}, a, b, n, e) };
            show(ok, e, out);
        } else if op == "poly1305" {
            var m = crypto::poly1305_keyed(a);
            pieces(m, b);
            crypto::finish(m, tag);
            assert(crypto::equal(tag, crypto::poly1305(a, b)));
            show(true, tag, out);
        } else if op == "chacha-seal" {
            crypto::chacha20_poly1305_seal(a, b, c, d, tag);
            d.append(tag);
            show(true, d, out);
        } else if op == "chacha-open" {
            let ok = crypto::chacha20_poly1305_open(a, b, c, d, e);
            show(ok, d, out);
        } else if op == "xchacha-seal" {
            crypto::xchacha20_poly1305_seal(a, b, c, d, tag);
            d.append(tag);
            show(true, d, out);
        } else if op == "xchacha-open" {
            let ok = crypto::xchacha20_poly1305_open(a, b, c, d, e);
            show(ok, d, out);
        } else if op == "secret-seal" {
            assert(crypto::seal_secret(a, b, c, d));
            show(true, d, out);
        } else if op == "secret-open" {
            // A failure must leave what was already in the output alone.
            d.append("kept");
            let ok = crypto::open_secret(a, b, c, d);
            assert(d[..4] == "kept" && (ok || d.len == 4));
            show(ok, d[4..], out);
        } else if op == "gcm-seal" {
            let k = crypto::aes_gcm_keyed(a);
            crypto::aes_gcm_seal(k, b, c, d, tag);
            d.append(tag);
            show(true, d, out);
        } else if op == "gcm-open" {
            let k = crypto::aes_gcm_keyed(a);
            let ok = crypto::aes_gcm_open(k, b, c, d, e);
            show(ok, d, out);
        } else if op == "x25519" {
            let ok = crypto::x25519(a, b, d32);
            show(ok, d32, out);
        } else if op == "x25519-public" {
            show(true, crypto::x25519_public(a), out);
        } else if op == "ed-public" {
            show(true, crypto::ed25519_public(a), out);
        } else if op == "ed-sign" {
            show(true, crypto::ed25519_sign(a, b), out);
        } else if op == "ed-verify" {
            show(crypto::ed25519_verify(a, b, c), "", out);
        } else if op == "blake2b" {
            for _ in number(b) { e.push(0); }
            var s = crypto::blake2b_state(e.len);
            pieces(s, a);
            crypto::finish(s, e);
            s = crypto::blake2b_state(e.len);
            crypto::update(s, a);
            crypto::finish(s, d64[..e.len]);
            assert(crypto::equal(d64[..e.len], e));
            if e.len == 64 { assert(crypto::equal(crypto::blake2b(a), e)); }
            show(true, e, out);
        } else if op == "argon2id" {
            // The costs and the output's size are 8 bytes each.
            let cost = crypto::Argon2 {
                memory: number(e[..8]), passes: number(e[8..16]), lanes: number(e[16..24]),
            };
            var key: u8[>..] = [];
            key.resize(number(e[24..32]), 0);
            let ok = crypto::argon2id(cost, a, b, c, d, key);
            if c.len + d.len == 0 && ok {
                var again: u8[>..] = [];
                again.resize(key.len, 0);
                assert(crypto::argon2id(cost, a, b, again) && crypto::equal(again, key));
            }
            show(ok, key, out);
        } else if op == "md5" {
            show(true, crypto::md5(a), out);
        } else if op == "sha1" {
            var s = crypto::Sha1 {};
            pieces(s, a);
            crypto::finish(s, d20);
            assert(crypto::equal(d20, crypto::sha1(a)));
            show(true, d20, out);
        } else if op == "hmac1" {
            show(true, crypto::hmac_sha1(a, b), out);
        } else if op == "prf256" || op == "prf384" {
            for _ in number(d) { e.push(0); }
            if op == "prf256" { crypto::tls12_prf(crypto::Sha256 {}, a, b, c, e); }
            else { crypto::tls12_prf(crypto::sha384_state(), a, b, c, e); }
            show(true, e, out);
        } else if op == "crc32" {
            let sum = crypto::crc32(a);
            let half = a.len / 2;
            assert(crypto::crc32(crypto::crc32(a[..half]), a[half..]) == sum);
            show(true, [(sum >> 24) as! u8, (sum >> 16) as! u8, (sum >> 8) as! u8, sum as! u8], out);
        } else if op == "aes-ctr" {
            let k = crypto::aes_keyed(a);
            crypto::aes_ctr32_xor(k, b, c);
            show(true, c, out);
        } else if op == "p256-public" {
            let ok = crypto::p256_public(a, d65);
            show(ok, d65, out);
        } else if op == "p256-shared" {
            let ok = crypto::p256_shared(a, b, d32);
            show(ok, d32, out);
        } else if op == "ecdsa-sign" {
            let ok = crypto::ecdsa_p256_sign(a, b, d64);
            show(ok, d64, out);
        } else if op == "ecdsa-verify" {
            show(crypto::ecdsa_p256_verify(a, b, c), "", out);
        } else if op == "der-write" {
            crypto::ecdsa_der_write(a, e);
            show(true, e, out);
        } else if op == "der-read" {
            let ok = crypto::ecdsa_der_read(a, d64);
            show(ok, d64, out);
        } else if op == "equal" {
            show(crypto::equal(a, b), "", out);
        } else {
            write_stderr("unknown operation\n");
            exit(2);
        }
        write_stdout(out);
        out.clear();
        line.clear();
    }
}

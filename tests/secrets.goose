// Runs one operation on secrets read from stdin, for tests/timing.py. The
// first byte picks the operation and 128 secret bytes follow. The output is
// raw so that nothing here branches on it.
import std;
import os;
import crypto.hmac;
import crypto.kdf;
import crypto.chacha20_poly1305;
import crypto.xchacha20_poly1305;
import crypto.aes_gcm;
import crypto.x25519;
import crypto.ed25519;

fn main() {
    var input: u8[>..] = [];
    read_stdin(input);
    assert(input.len == 129);
    let a = input[1..33];
    let b = input[33..129];
    var data: u8[96] = [0; 96];
    for i in 96 { data[i] = b[i]; }
    var tag: u8[16] = [0; 16];
    var out: u8[32] = [0; 32];
    let nonce: u8[12] = [7; 12];
    if input[0] == 'h' {
        write_stdout(crypto::hmac_sha256(a, b));
        write_stdout(crypto::hmac_sha512(a, b));
    } else if input[0] == 'k' {
        assert(crypto::pbkdf2(crypto::Sha256 {}, a, "salt", 3, out));
        write_stdout(out);
        assert(crypto::hkdf(crypto::sha384_state(), "salt", a, "info", out));
        write_stdout(out);
    } else if input[0] == 'c' {
        crypto::chacha20_poly1305_seal(a, nonce, "aad", data, tag);
        write_stdout(data);
        write_stdout(tag);
    } else if input[0] == 'n' {
        let long: u8[24] = [7; 24];
        crypto::xchacha20_poly1305_seal(a, long, "aad", data, tag);
        write_stdout(data);
        write_stdout(tag);
    } else if input[0] == 'g' {
        for n in [16, 24, 32] {
            let k = crypto::aes_gcm_keyed(a[..n]);
            crypto::aes_gcm_seal(k, nonce, "aad", data, tag);
            write_stdout(data);
            write_stdout(tag);
        }
    } else if input[0] == 'x' {
        write_stdout(crypto::x25519_public(a));
    } else if input[0] == 's' {
        write_stdout(crypto::ed25519_sign(a, "message"));
    } else if input[0] == 'e' {
        // timing.py makes the halves differ in one secret byte.
        assert(!crypto::equal(b[..48], b[48..]));
    } else if input[0] == 'v' {
        // A control that leaks, to show that timing.py notices.
        if a[0] & 1 == 1 { write_stdout(crypto::x25519_public(a)); }
    } else { exit(2); }
}

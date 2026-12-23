// Prints the SHA-256 or SHA-512 digest of stdin: a small streaming example.
import std;
import os;
import crypto.sha256;
import crypto.sha512;

fn digest<S>(state: S&) {
    var data: u8[>..] = [];
    while read_stdin(data, 65536) {
        crypto::update(state, data);
        data.clear();
    }
    var bytes: u8[64] = [0; 64];
    let size = crypto::digest_size(state);
    crypto::finish(state, bytes[..size]);
    var text: u8[>..] = [];
    for b in bytes[..size] {
        text.push("0123456789abcdef"[(b >> 4) as i64]);
        text.push("0123456789abcdef"[(b & 15) as i64]);
    }
    print(text);
}

fn main() {
    let argv = args();
    if argv.len == 2 && argv[1] == "sha256" {
        var s = crypto::Sha256 {};
        digest(s);
    } else if argv.len == 2 && argv[1] == "sha512" {
        var s = crypto::Sha512 {};
        digest(s);
    } else {
        write_stderr("usage: hash.elf sha256|sha512\n");
        exit(2);
    }
}

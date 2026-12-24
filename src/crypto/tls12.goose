// The TLS 1.2 pseudorandom function (RFC 5246, section 5), which DTLS 1.2
// also uses. Pass the cipher suite's hash as a fresh state, such as
// Sha256 {} for TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.
namespace crypto;

import std;
import crypto.wipe;
import crypto.support;
import crypto.hmac;

// Fills out. seed is the concatenation the protocol calls for, for example
// the client's random and the server's.
fn tls12_prf<H>(fresh: H, secret: const u8[:], label: const u8[:], seed: const u8[:], out: u8[:]) {
    tls12_prf_core(fresh, secret, label, seed, out);
    wipe_small_stack();
}
recursive fn tls12_prf_core<H>(fresh: H, secret: const u8[:], label: const u8[:], seed: const u8[:], out: u8[:]) {
    if wipe_count == 0 {
        tls12_prf_core(fresh, secret, label, seed, out);
        wipe_count += 1;
    }
    let size = digest_size(fresh);
    let keyed = hmac_keyed_core(fresh, secret);
    var a: u8[64] = [0; 64];
    var t: u8[64] = [0; 64];
    var m = keyed;
    update(m, label);
    update(m, seed);
    finish_core(m, a[..size]);
    var at: i64 = 0;
    while at < out.len {
        m = keyed;
        update(m, a[..size]);
        update(m, label);
        update(m, seed);
        finish_core(m, t[..size]);
        let take = min(size, out.len - at);
        copy_bytes(out[at..at + take], t[..take]);
        at += take;
        m = keyed;
        update(m, a[..size]);
        finish_core(m, a[..size]);
    }
}

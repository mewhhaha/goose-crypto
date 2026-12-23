// CRC-32 as Ethernet, gzip and STUN's FINGERPRINT use it. It finds accidents,
// not attacks: anyone can make a message with a chosen CRC.
namespace crypto;

import std;

// Continues from the CRC of the data so far, starting with 0.
fn crc32(so_far: u32, data: const u8[:]) -> u32 {
    var c = ~so_far;
    for b in data {
        c ^= b;
        for _ in 8 { c = (c >> 1) ^ (0xedb88320 & (0 - (c & 1))); }
    }
    return ~c;
}
fn crc32(data: const u8[:]) -> u32 { crc32(0, data) }

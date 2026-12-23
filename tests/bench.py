"""Compares this library with `openssl speed` on one thread.

Prints a Markdown table of the fastest of several alternating rounds, because
other work on a shared machine only ever adds time. Writes every sample to the
.tsv path given as the first argument, if any. The portable column hides the
CPU's crypto and vector instructions from OpenSSL.

Run ./build.sh tests/bench.goose first.
"""
import collections
import os
import pathlib
import re
import subprocess
import sys
import time

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

ROOT = pathlib.Path(__file__).resolve().parent.parent
ROUNDS = 5
BULK = {
    "sha256": ["-evp", "sha256"],
    "sha512": ["-evp", "sha512"],
    "blake2b": ["-evp", "blake2b512"],
    "hmac-sha256": ["-hmac", "sha256"],
    "hmac-sha1": ["-hmac", "sha1"],
    "chacha20-poly1305": ["-evp", "chacha20-poly1305"],
    "aes-128-gcm": ["-evp", "aes-128-gcm"],
    "aes-256-gcm": ["-evp", "aes-256-gcm"],
}


def speed(arguments, portable):
    env = dict(os.environ, **({"OPENSSL_ia32cap": "0:0"} if portable else {}))
    return subprocess.run(["openssl", "speed", "-mr", "-seconds", "1", *arguments],
                          env=env, check=True, capture_output=True, text=True).stdout


def openssl(portable):
    """Yields (name, size, nanoseconds per call)."""
    for name, arguments in BULK.items():
        for size in (64, 16384):
            # +F:<index>:<name>:<bytes per second>
            rate = re.search(r"^\+F:.*:([\d.]+)$", speed([*arguments, "-bytes", str(size)], portable), re.M)
            yield name, size, size / float(rate[1]) * 1e9
    # +F5 lists operations per second, then seconds. +F6 lists signatures and
    # then verifications per second.
    rate = re.search(r"^\+F5:.*:([\d.]+):[\d.]+$", speed(["ecdhx25519"], portable), re.M)
    yield "x25519", 0, 1e9 / float(rate[1])
    rate = re.search(r"^\+F5:.*:([\d.]+):[\d.]+$", speed(["ecdhp256"], portable), re.M)
    yield "p256-shared", 0, 1e9 / float(rate[1])
    rates = re.search(r"^\+F4:.*:([\d.]+):([\d.]+)$", speed(["ecdsap256"], portable), re.M)
    yield "ecdsa-p256-sign", 0, 1e9 / float(rates[1])
    yield "ecdsa-p256-verify", 0, 1e9 / float(rates[2])
    rates = re.search(r"^\+F6:.*:([\d.]+):([\d.]+)$", speed(["ed25519"], portable), re.M)
    yield "ed25519-sign", 0, 1e9 / float(rates[1])
    yield "ed25519-verify", 0, 1e9 / float(rates[2])


def argon2id():
    """OpenSSL 3.0 has no Argon2id, so this uses the newer one in cryptography."""
    start = time.perf_counter_ns()
    Argon2id(salt=bytes(12), length=32, iterations=3, lanes=1, memory_cost=65536).derive(bytes(32))
    return time.perf_counter_ns() - start


def goose():
    out = subprocess.run([ROOT / "build/bench.elf"], check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        name, size, ns = line.split()
        yield name, int(size), float(ns)


def show(size, ns):
    if ns is None:
        return "not measured"
    if ns > 1e7:
        return f"{ns / 1e6:,.0f} ms"
    if size == 16384:
        return f"{size / ns * 1000:,.0f} MB/s"
    return f"{ns / 1000:,.2f} µs"


def main():
    sides = {"goose": goose, "openssl": lambda: [*openssl(False), ("argon2id", 0, argon2id())], "openssl-portable": lambda: openssl(True)}
    samples = collections.defaultdict(list)
    for _ in range(ROUNDS):
        for side, measure in sides.items():
            for name, size, ns in measure():
                samples[name, size, side].append(ns)
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w") as out:
            out.write("primitive\tbytes\tside\tround\tns_per_call\n")
            for (name, size, side), values in samples.items():
                for i, ns in enumerate(values):
                    out.write(f"{name}\t{size}\t{side}\t{i + 1}\t{ns:.1f}\n")
    print("| Primitive | Input | goose-crypto | OpenSSL | OpenSSL, portable code |")
    print("|---|---|---:|---:|---:|")
    for name, size, side in list(samples):
        if side == "goose":
            cells = [show(size, min(samples.get((name, size, s), []), default=None)) for s in sides]
            label = {0: "one operation", 64: "64 B", 16384: "16 KiB"}[size]
            print(f"| {name} | {label} | {' | '.join(cells)} |")


if __name__ == "__main__":
    main()

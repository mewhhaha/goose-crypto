"""Checks that secrets change neither the path nor the addresses of the code.

Valgrind lists every instruction address and every memory address that the
compiled program touches. Each operation runs with several secrets, and the
lists must be identical. This looks at the machine code, after both compilers.
It cannot see instructions whose own duration depends on their operands.

Run ./build.sh tests/secrets.goose first.
"""
import concurrent.futures
import hashlib
import pathlib
import random
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OPERATIONS = {
    "h": "BLAKE2b, MD5, HMAC-SHA-1, HMAC-SHA-256 and HMAC-SHA-512",
    "k": "PBKDF2 and HKDF",
    "c": "ChaCha20-Poly1305 seal",
    "n": "XChaCha20-Poly1305 seal",
    "g": "AES-GCM key setup and seal",
    "x": "X25519",
    "s": "Ed25519 sign",
    "t": "TLS 1.2 key derivation and AES counter mode",
    "p": "P-256 public key and shared secret",
    "d": "ECDSA P-256 sign",
    "e": "equal",
    "v": "control that leaks",
}


def trace(operation, secret):
    """Returns the length and digest of the address list of one run."""
    process = subprocess.Popen(
        ["valgrind", "--tool=lackey", "--trace-mem=yes", ROOT / "build/secrets.elf"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    process.stdin.write(operation.encode() + secret)
    process.stdin.close()
    digest, count = hashlib.sha256(), 0
    for line in process.stderr:
        if not line.startswith(b"=="):
            digest.update(line)
            count += 1
    if process.wait():
        raise RuntimeError(f"{operation} exited with {process.returncode}")
    return count, digest.hexdigest()


def secrets(operation):
    rng = random.Random(operation)
    chosen = [bytes(128), b"\xff" * 128, *(rng.randbytes(128) for _ in range(4))]
    if operation in "pd":
        # Private keys are 1 to the group order minus 1. Include both ends.
        order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
        chosen[:2] = [n.to_bytes(32, "big") + bytes(96) for n in (1, order - 1)]
    if operation == "e":
        # Two 48-byte halves that differ in one byte, in different places.
        half = rng.randbytes(48)
        chosen = []
        for at in (0, 1, 15, 16, 30, 47):
            other = bytearray(half)
            other[at] ^= 1 + at
            chosen.append(bytes(32) + half + other)
    return chosen


def main():
    failed = False
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        runs = {op: [pool.submit(trace, op, s) for s in secrets(op)] for op in OPERATIONS}
        for op, name in OPERATIONS.items():
            found = {run.result() for run in runs[op]}
            same = len(found) == 1
            ok = same != (op == "v")
            failed |= not ok
            verdict = "identical" if same else "DIFFERENT"
            print(f"{'ok  ' if ok else 'FAIL'} {name}: {verdict} over {len(runs[op])} secrets,"
                  f" {max(found)[0]:,} trace lines", flush=True)
    sys.exit(failed)


if __name__ == "__main__":
    main()

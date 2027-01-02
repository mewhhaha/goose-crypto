"""Checks that no trace of a secret stays in memory after an operation.

Each operation runs in a program of its own, three times with one secret and
three times with another. Then all memory the program can write and all its
registers are compared. Address randomization is off, so a byte that depends on
the secret alone is the same in the runs with one secret and differs between the
two. That finds raw keys, and also anything computed from them.

Run ./build.sh tests/erase.goose and ./build.sh --clang tests/erase.goose first.
Arguments: the programs to check, and nothing for both.
"""
import concurrent.futures
import ctypes
import hashlib
import hmac
import os
import pathlib
import random
import resource
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = pathlib.Path(__file__).resolve().parent.parent
OPERATIONS = {
    "h": "HMAC-SHA-256",
    "1": "HMAC-SHA-1",
    "H": "HMAC-SHA-512",
    "m": "HMAC in steps",
    "5": "MD5",
    "2": "SHA-256, then wipe_stack",
    "3": "SHA-512, then wipe_stack",
    "b": "BLAKE2b, then wipe_stack",
    "k": "PBKDF2",
    "f": "HKDF",
    "t": "TLS 1.2 key derivation",
    "c": "ChaCha20-Poly1305 seal",
    "C": "ChaCha20-Poly1305 open",
    "n": "XChaCha20-Poly1305 seal",
    "N": "XChaCha20-Poly1305 open",
    "g": "AES-GCM key setup and seal",
    "G": "AES-GCM key setup and open",
    "r": "AES counter mode",
    "w": "seal_secret",
    "o": "open_secret",
    "x": "X25519 public key",
    "X": "X25519 shared secret",
    "e": "Ed25519 public key",
    "s": "Ed25519 sign",
    "p": "P-256 public key",
    "P": "P-256 shared secret",
    "d": "ECDSA P-256 sign",
    "a": "Argon2id",
    "v": "control that leaks",
}
PEER = ec.derive_private_key(7, ec.SECP256R1()).public_key().public_bytes(
    Encoding.X962, PublicFormat.UncompressedPoint)
PAGE = 4096
REGISTERS = "registers"
# A native Goose program reserves terabytes of addresses, and searching them takes
# hours. It makes do with less if the system doesn't give it that much.
ADDRESSES = 32 << 30

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
PTRACE_DETACH, PTRACE_GETREGSET, PTRACE_SEIZE, PTRACE_INTERRUPT = 17, 0x4204, 0x4206, 0x4207
NT_PRSTATUS, NT_X86_XSTATE = 1, 0x202


class Buffer(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("size", ctypes.c_size_t)]


def ptrace(request, pid, address=None, data=None):
    if libc.ptrace(request, pid, address, data):
        raise OSError(ctypes.get_errno(), f"ptrace request {request:#x}")


def returned(op, secret):
    """The result of a function that returns it by value.

    The caller's frame can keep a copy of such a result, which the library
    cannot reach, so the search leaves it out.
    """
    key, message = secret[:32], secret[32:]
    if op in "h1H":
        return hmac.digest(key, message, {"h": "sha256", "1": "sha1", "H": "sha512"}[op])
    if op == "5":
        return hashlib.md5(key).digest()
    if op in "23b":
        return hashlib.new({"2": "sha256", "3": "sha512", "b": "blake2b"}[op], message).digest()
    if op == "x":
        return x25519.X25519PrivateKey.from_private_bytes(key).public_key().public_bytes_raw()
    if op == "e":
        return ed25519.Ed25519PrivateKey.from_private_bytes(key).public_key().public_bytes_raw()
    if op == "s":
        return ed25519.Ed25519PrivateKey.from_private_bytes(key).sign(b"message")
    return b""


def read_memory(pid):
    """Returns every page the process has written, by address."""
    pages = {}
    with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb", 0) as memory, \
            open(f"/proc/{pid}/pagemap", "rb", 0) as pagemap:
        for line in maps:
            span, access = line.split()[:2]
            if not access.startswith("rw"):
                continue
            low, high = (int(x, 16) // PAGE for x in span.split("-"))
            for start in range(low, high, 1 << 16):
                pagemap.seek(start * 8)
                entries = pagemap.read(8 * min(1 << 16, high - start))
                if not entries.strip(b"\0"):
                    continue
                for i in range(len(entries) // 8):
                    if entries[8 * i + 7] & 0xc0:   # in memory or in swap
                        memory.seek((start + i) * PAGE)
                        pages[(start + i) * PAGE] = bytearray(memory.read(PAGE))
    return pages


def read_registers(pid):
    """Returns the general and the vector registers."""
    ptrace(PTRACE_SEIZE, pid)
    ptrace(PTRACE_INTERRUPT, pid)
    os.waitpid(pid, 0)
    result = bytearray()
    for kind in (NT_PRSTATUS, NT_X86_XSTATE):
        data = ctypes.create_string_buffer(16384)
        buffer = Buffer(ctypes.addressof(data), len(data))
        ptrace(PTRACE_GETREGSET, pid, kind, ctypes.addressof(buffer))
        result += data.raw
    ptrace(PTRACE_DETACH, pid)
    return result


def run(program, op, secret):
    """Returns the memory and registers of the program after one operation."""
    process = subprocess.Popen(["setarch", "-R", program], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, env={"PATH": os.defpath},
                               preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (ADDRESSES, ADDRESSES)))
    process.stdin.write(op.encode() + secret + PEER)
    process.stdin.flush()
    if process.stdout.readline() != b"done\n":
        raise RuntimeError(f"{op} failed with {process.wait()}")
    process.stdin.write(bytes(194))
    process.stdin.flush()
    assert process.stdout.readline() == b"ready\n"
    state = read_memory(process.pid)
    state[REGISTERS] = read_registers(process.pid)
    process.stdin.close()
    process.stdout.close()
    process.wait()

    result, found = returned(op, secret), set()
    for at, page in state.items():
        text = bytes(page)
        if at != REGISTERS:     # a copy can cross into the next page
            text += state.get(at + PAGE, b"")[:7]
        for i in range(len(result) - 7):
            spot = -1
            while (spot := text.find(result[i:i + 8], spot + 1)) >= 0:
                found.update((at, spot + n) for n in range(8))
    for at, spot in found:
        if at != REGISTERS and spot >= PAGE:
            at, spot = at + PAGE, spot - PAGE
        state[at][spot] = 0
    return state


def leftovers(program, op, seed):
    """Returns the places whose content depends on the secret."""
    rng = random.Random(f"{op}{seed}")
    # A first byte of 1 or 2 makes the secret a valid P-256 key.
    secrets = [bytes([n]) + rng.randbytes(127) for n in (1, 2)]
    # The runs alternate, because the C library leaves a clock value on the
    # stack. Its slower bytes would otherwise often change once, in between.
    first, second = zip(*([run(program, op, secret) for secret in secrets] for _ in range(3)))
    empty, places = bytes(PAGE), set()
    for at in set().union(*first, *second):
        a, b = ([state.get(at, empty) for state in states] for states in (first, second))
        if a[0] != b[0]:
            places.update((at, i) for i in range(len(a[0]))
                          if a[0][i] == a[1][i] == a[2][i] != b[0][i] == b[1][i] == b[2][i])
    return places


def check(program, op):
    # Other changing values can still look like a leftover by chance. A real
    # one is there with other secrets too.
    places = leftovers(program, op, 0)
    for seed in range(1, 4):
        if places:
            places &= leftovers(program, op, seed)
    return places


def main():
    programs = sys.argv[1:] or [ROOT / "build/erase.elf", ROOT / "build/erase.clang"]
    failed = False
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        for program in programs:
            print(program)
            results = pool.map(lambda op: check(program, op), OPERATIONS)
            for (op, name), places in zip(OPERATIONS.items(), results):
                ok = bool(places) == (op == "v")
                failed |= not ok
                where = sorted({REGISTERS if at == REGISTERS else hex(at) for at, _ in places})
                print(f"  {'ok  ' if ok else 'FAIL'} {name}: {len(places)} bytes left",
                      *where[:4])
    sys.exit(failed)


if __name__ == "__main__":
    main()

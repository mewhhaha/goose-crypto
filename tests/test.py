"""Checks every primitive against Project Wycheproof's vectors and OpenSSL.

Run ./build.sh first. Vectors are downloaded once into build/vectors.
"""
import hashlib
import hmac
import json
import pathlib
import random
import subprocess
import unittest
import urllib.request
import zlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed, decode_dss_signature, encode_dss_signature)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.poly1305 import Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from nacl import bindings as sodium

ROOT = pathlib.Path(__file__).resolve().parent.parent
DRIVER = ROOT / "build/driver.elf"
WYCHEPROOF = "https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/"
VECTORS = {
    "aes_gcm": "985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7",
    "chacha20_poly1305": "fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d",
    "ecdh_secp256r1_ecpoint": "648f16d077caf2400d02331ca51f44744c72c799830c8d0595d0b18b6dd9f886",
    "ecdsa_secp256r1_sha256": "182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332",
    "ecdsa_secp256r1_sha256_p1363": "c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986",
    "ed25519": "ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3",
    "hkdf_sha256": "bb2b462a38b251cb52a2aede706d6d4b62b26864f4e80c95497507ddb07c5f1e",
    "hkdf_sha384": "69ff6ea3657bb9c1b8cdffbbb4e7832353d08fd15c0d9997b03f7a6b180e3678",
    "hkdf_sha512": "bb9a21f4e86041caf5d7792b030349f8ff289087f195b2fbc0fc0afc39deca6f",
    "hmac_sha1": "b521c6180a862247986392d3cb49b511fc7fe790e75bee236f84e36ca290c7c0",
    "hmac_sha256": "2d201cfa61d1bf95e6f5d07d96634b4a348b31e8eaa277ad7c8d09677b7a743f",
    "hmac_sha384": "28b9776e979dd755d852ca471043ea6cedce8b15f7a28abdf6ea9efd982b43c0",
    "hmac_sha512": "b6c90477bdb4a6fc8ee3d1f7b2c0b69a8dfffab34718abaa6cabd71cc2ba1207",
    "pbkdf2_hmacsha256": "1bf37af2cefe40c829ee9ecebb3505bb6424be8824bc97aa3e1c2076e860d192",
    "pbkdf2_hmacsha512": "6a764a448b7a283478340d58f5dc20455524e8589a935fb0d66fb851e997b1c8",
    "x25519": "35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d",
    "xchacha20_poly1305": "a79de072571b90eb40c3a63ce0c7f75dcb4b62323c8870228e1f61dcc61d63a9",
}
FAIL = None
rng = random.Random(8032)


def vectors(name):
    """Yields (group, test) from one pinned Wycheproof file."""
    path = ROOT / "build/vectors" / f"{name}.json"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(f"{WYCHEPROOF}{name}_test.json", timeout=60) as reply:
            path.write_bytes(reply.read())
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != VECTORS[name]:
        raise RuntimeError(f"{path} does not match its pinned digest")
    for group in json.loads(data)["testGroups"]:
        for test in group["tests"]:
            yield group, test


def run(calls):
    """Runs (op, field, ...) calls in one process and returns their results."""
    lines = []
    for op, *fields in calls:
        lines.append(" ".join([op, *(bytes(f).hex() or "-" for f in fields)]))
    done = subprocess.run([DRIVER], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=300)
    if done.returncode:
        raise RuntimeError(f"driver exited with {done.returncode}: {done.stderr}")
    out = done.stdout.split("\n")[:-1]
    assert len(out) == len(calls), (len(out), len(calls))
    return [FAIL if line == "fail" else bytes.fromhex(line) for line in out]


def number(n):
    return n.to_bytes(8, "big")


def h(text):
    return bytes.fromhex(text)


def openssl_verifies(key, message, signature):
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        return True
    except InvalidSignature:
        return False


ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
FIELD = 2**256 - 2**224 + 2**192 + 2**96 - 1


def p256_key(secret):
    key = ec.derive_private_key(secret, ec.SECP256R1())
    return key, key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def wide(n):
    return n.to_bytes(32, "big")


def tls12_prf(name, secret, label, seed, size):
    """RFC 5246, section 5, with Python's HMAC."""
    seed, a, out = label + seed, label + seed, b""
    while len(out) < size:
        a = hmac.digest(secret, a, name)
        out += hmac.digest(secret, a + seed, name)
    return out[:size]


class XChaCha20Poly1305:
    """libsodium's version, with the interface of the classes above."""

    def __init__(self, key):
        self.key = key

    def encrypt(self, nonce, data, aad):
        return sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(data, aad, nonce, self.key)


class Primitives(unittest.TestCase):
    def check(self, cases):
        """cases holds (label, call, wanted result)."""
        self.assertTrue(cases)
        for (label, _, want), got in zip(cases, run([call for _, call, _ in cases])):
            self.assertEqual(got, want, label)

    def test_hashes(self):
        self.check([
            (f"{name} of {n} bytes", (name, data), hashlib.new(name, data).digest())
            for n in [*range(260), 1000, 4096, 100001]
            for data in [rng.randbytes(n)]
            for name in ("md5", "sha1", "sha256", "sha384", "sha512")
        ])

    def test_hmac(self):
        cases = []
        for bits in (1, 256, 384, 512):
            for group, t in vectors(f"hmac_sha{bits}"):
                # The library always writes full tags, so compare the prefix.
                full = hmac.digest(h(t["key"]), h(t["msg"]), f"sha{bits}")
                matches = full[: group["tagSize"] // 8] == h(t["tag"])
                self.assertEqual(matches, t["result"] == "valid")
                cases.append((t, (f"hmac{bits}", h(t["key"]), h(t["msg"])), full))
            for n in (0, 1, 63, 64, 65, 127, 128, 129, 300):
                key, data = rng.randbytes(n), rng.randbytes(n)
                cases.append((n, (f"hmac{bits}", key, data), hmac.digest(key, data, f"sha{bits}")))
        self.check(cases)

    def test_hkdf(self):
        cases = []
        for bits in (256, 384, 512):
            for _, t in vectors(f"hkdf_sha{bits}"):
                want = h(t["okm"]) if t["result"] == "valid" else FAIL
                cases.append((t, (f"hkdf{bits}", h(t["salt"]), h(t["ikm"]), h(t["info"]), number(t["size"])), want))
            for n in (0, 1, 47, 48, 49, 255 * bits // 8):
                salt, ikm, info = rng.randbytes(n % 200), rng.randbytes(33), rng.randbytes(n % 90)
                algorithm = getattr(hashes, f"SHA{bits}")()
                want = HKDF(algorithm, n, salt, info).derive(ikm) if n else b""
                cases.append((n, (f"hkdf{bits}", salt, ikm, info, number(n)), want))
            cases.append(("too long", (f"hkdf{bits}", b"", b"k", b"", number(255 * bits // 8 + 1)), FAIL))
        self.check(cases)

    def test_pbkdf2(self):
        cases = []
        for bits in (256, 512):
            for _, t in vectors(f"pbkdf2_hmacsha{bits}"):
                self.assertEqual(t["result"], "valid")
                cases.append((t, (f"pbkdf{bits}", h(t["password"]), h(t["salt"]), number(t["iterationCount"]),
                                  number(t["dkLen"])), h(t["dk"])))
        for bits in (256, 384, 512):
            for rounds, size in ((1, 1), (2, 64), (3, 65), (1000, 200)):
                password, salt = rng.randbytes(rounds % 150), rng.randbytes(size % 40)
                cases.append((rounds, (f"pbkdf{bits}", password, salt, number(rounds), number(size)),
                              hashlib.pbkdf2_hmac(f"sha{bits}", password, salt, rounds, size)))
            cases.append(("no rounds", (f"pbkdf{bits}", b"p", b"s", number(0), number(8)), FAIL))
        self.check(cases)

    def test_blake2b(self):
        cases = []
        for n in [*range(260), 1000, 4096, 100001]:
            data = rng.randbytes(n)
            for size in (64, n % 64 + 1):
                cases.append((n, ("blake2b", data, number(size)), hashlib.blake2b(data, digest_size=size).digest()))
        self.check(cases)

    def test_argon2id(self):
        def call(password, salt, secret, context, memory, passes, lanes, size):
            costs = b"".join(map(number, (memory, passes, lanes, size)))
            return "argon2id", password, salt, secret, context, costs

        # RFC 9106, section 5.3.
        cases = [("RFC", call(b"\1" * 32, b"\2" * 16, b"\3" * 8, b"\4" * 12, 32, 3, 4, 32), h(
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"))]
        for memory, passes, lanes, size in (
            (8, 1, 1, 4), (8, 5, 1, 64), (9, 1, 1, 65), (15, 2, 1, 32), (16, 2, 2, 33), (64, 3, 4, 96),
            (100, 2, 3, 97), (333, 4, 7, 128), (512, 1, 1, 1024), (513, 2, 1, 63), (1024, 1, 1, 32),
            (2500, 2, 2, 32), (4096, 3, 1, 32), (8192, 1, 4, 200), (65536, 3, 4, 32),
        ):
            for extra in (0, rng.randrange(1, 200)):
                password, salt = rng.randbytes(memory % 150), rng.randbytes(8 + size % 30)
                secret, context = rng.randbytes(extra), rng.randbytes(extra // 2)
                want = Argon2id(salt=salt, length=size, iterations=passes, lanes=lanes, memory_cost=memory,
                                ad=context or None, secret=secret or None).derive(password)
                cases.append(((memory, passes, lanes, size),
                              call(password, salt, secret, context, memory, passes, lanes, size), want))
        salt = bytes(8)
        for label, *arguments in (
            ("short salt", salt[1:], 64, 1, 1, 32),
            ("short output", salt, 64, 1, 1, 3),
            ("little memory", salt, 31, 1, 4, 32),
            ("no memory", salt, 0, 1, 1, 32),
            ("no passes", salt, 64, 0, 1, 32),
            ("no lanes", salt, 64, 1, 0, 32),
            ("too many passes", salt, 64, 2**32, 1, 32),
            ("too many lanes", salt, 2**32 - 1, 1, 2**24, 32),
            ("too much memory", salt, 2**32, 1, 1, 32),
        ):
            cases.append((label, call(b"password", arguments[0], b"", b"", *arguments[1:]), FAIL))
        self.check(cases)

    def test_poly1305(self):
        cases = []
        # All-ones blocks and small r reach the final subtraction of p.
        for r in (b"\0" * 16, b"\1" + b"\0" * 15, b"\2" + b"\0" * 15, b"\xff" * 16):
            for s in (b"\0" * 16, b"\xff" * 16):
                for data in (b"", b"\xff" * 16, b"\xfb" + b"\xff" * 15, b"\xff" * 48, b"\xff" * 33):
                    cases.append((data, ("poly1305", r + s, data), Poly1305.generate_tag(r + s, data)))
        for n in range(200):
            key, data = rng.randbytes(32), rng.randbytes(n)
            cases.append((n, ("poly1305", key, data), Poly1305.generate_tag(key, data)))
        self.check(cases)

    def aead(self, op, name, reference, key_sizes, nonce_sizes):
        cases = []
        for group, t in vectors(name):
            key, iv, aad, msg, ct, tag = (h(t[k]) for k in ("key", "iv", "aad", "msg", "ct", "tag"))
            if group["ivSize"] // 8 not in nonce_sizes or group["tagSize"] != 128:
                continue
            valid = t["result"] == "valid"
            cases.append((t, (f"{op}-open", key, iv, aad, ct, tag), msg if valid else FAIL))
            if valid:
                cases.append((t, (f"{op}-seal", key, iv, aad, msg), ct + tag))
        self.assertGreater(len(cases), 300)
        for size in key_sizes:
            for n in [*range(130), 255, 256, 257, 5000]:
                key, iv = rng.randbytes(size), rng.randbytes(12 if op != "xchacha" else 24)
                aad, data = rng.randbytes(n * 7 % 50), rng.randbytes(n)
                sealed = reference(key).encrypt(iv, data, aad)
                cases.append((n, (f"{op}-seal", key, iv, aad, data), sealed))
                cases.append((n, (f"{op}-open", key, iv, aad, sealed[:-16], sealed[-16:]), data))
                bad = bytearray(sealed)
                bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
                cases.append((n, (f"{op}-open", key, iv, aad, bad[:-16], bad[-16:]), FAIL))
                cases.append((n, (f"{op}-open", key, iv, aad + b"x", sealed[:-16], sealed[-16:]), FAIL))
                cases.append((n, (f"{op}-open", key, iv, aad, sealed[:-16], sealed[-16:-1]), FAIL))
        self.check(cases)

    def test_chacha20_poly1305(self):
        self.aead("chacha", "chacha20_poly1305", ChaCha20Poly1305, [32], [12])

    def test_xchacha20_poly1305(self):
        self.aead("xchacha", "xchacha20_poly1305", XChaCha20Poly1305, [32], [24])

    def test_secret(self):
        key, context = rng.randbytes(32), b"api token"
        secrets = [rng.randbytes(n) for n in (0, 1, 15, 16, 63, 64, 65, 5000)] + [b"same"] * 20
        sealed = run([("secret-seal", key, context, secret) for secret in secrets])
        self.assertEqual(len({s[1:25] for s in sealed}), len(sealed), "a nonce was repeated")
        cases = []
        for secret, s in zip(secrets, sealed):
            self.assertEqual((s[0], len(s)), (1, len(secret) + 41))
            self.assertEqual(sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(s[25:], context, s[1:25], key), secret)
            cases.append(("open", ("secret-open", key, context, s), secret))
            cases.append(("other key", ("secret-open", rng.randbytes(32), context, s), FAIL))
            cases.append(("other context", ("secret-open", key, b"api tokem", s), FAIL))
        for at in range(len(sealed[3])):
            bad = bytearray(sealed[3])
            bad[at] ^= 1 << rng.randrange(8)
            cases.append((f"byte {at} changed", ("secret-open", key, context, bad), FAIL))
            cases.append((f"cut to {at} bytes", ("secret-open", key, context, sealed[3][:at]), FAIL))
        cases.append(("extended", ("secret-open", key, context, sealed[3] + b"\0"), FAIL))
        self.check(cases)

    def test_aes_gcm(self):
        # An empty nonce is not a valid GCM nonce, and the library aborts on it.
        self.aead("gcm", "aes_gcm", AESGCM, [16, 24, 32], range(1, 1000))

    def test_x25519(self):
        cases = []
        for _, t in vectors("x25519"):
            shared = h(t["shared"])
            want = shared if any(shared) else FAIL
            cases.append((t, ("x25519", h(t["private"]), h(t["public"])), want))
        for _ in range(200):
            secret, other = rng.randbytes(32), rng.randbytes(32)
            key = x25519.X25519PrivateKey.from_private_bytes(secret)
            peer = x25519.X25519PrivateKey.from_private_bytes(other).public_key()
            cases.append(("public", ("x25519-public", secret), key.public_key().public_bytes_raw()))
            cases.append(("shared", ("x25519", secret, peer.public_bytes_raw()), key.exchange(peer)))
        self.check(cases)

    def test_ed25519(self):
        cases = []
        for group, t in vectors("ed25519"):
            key, message, signature = h(group["publicKey"]["pk"]), h(t["msg"]), h(t["sig"])
            valid = t["result"] == "valid"
            if "MixedOrderPublicKey" in t["flags"]:
                # RFC 8032 lets these go either way. Agree with OpenSSL.
                valid = openssl_verifies(key, message, signature)
            # The other "acceptable" cases use small-order keys, which the
            # library refuses.
            cases.append((t, ("ed-verify", key, message, signature), b"" if valid else FAIL))
        for n in range(150):
            seed, message = rng.randbytes(32), rng.randbytes(n * 3)
            key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
            public, signature = key.public_key().public_bytes_raw(), key.sign(message)
            cases.append((n, ("ed-public", seed), public))
            cases.append((n, ("ed-sign", seed, message), signature))
            cases.append((n, ("ed-verify", public, message, signature), b""))
            bad = bytearray(signature)
            bad[rng.randrange(64)] ^= 1 << rng.randrange(8)
            cases.append((n, ("ed-verify", public, message, bad), FAIL))
            cases.append((n, ("ed-verify", public, message + b"x", signature), FAIL))
        p = 2**255 - 19
        good = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(32)).sign(b"")
        for label, key in (
            ("y = p", p.to_bytes(32, "little")),
            ("y = p + 1", (p + 1).to_bytes(32, "little")),
            ("x = 0 with its sign set", (1 | 1 << 255).to_bytes(32, "little")),
            ("not on the curve", (2).to_bytes(32, "little")),
            ("short key", bytes(31)),
        ):
            cases.append((label, ("ed-verify", key, b"", good), FAIL))
        self.check(cases)

    def test_tls12_prf(self):
        # OpenSSL's TLS1-PRF gives the same result for this one.
        cases = [("OpenSSL", (
            "prf256", h("9bbe436ba940f017b17652849a71db35"), b"test label",
            h("a0ba9f936cda311827a6f796ffd5198c"), number(100)), h(
            "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a"
            "6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab"
            "4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff701"
            "87347b66"))]
        for bits in (256, 384):
            for size in (0, 1, 12, 31, 32, 33, 48, 49, 96, 104, 300):
                secret, seed = rng.randbytes(size % 140), rng.randbytes(64)
                cases.append((size, (f"prf{bits}", secret, b"key expansion", seed, number(size)),
                              tls12_prf(f"sha{bits}", secret, b"key expansion", seed, size)))
        self.check(cases)

    def test_crc32(self):
        self.check([(n, ("crc32", data), zlib.crc32(data).to_bytes(4, "big"))
                    for n in range(300) for data in [rng.randbytes(n)]])

    def test_aes_counter_mode(self):
        cases = []
        for size in (16, 24, 32):
            for n in [*range(130), 1200]:
                # SRTP starts each packet's 16-bit block counter at zero.
                key, first, data = rng.randbytes(size), rng.randbytes(14) + b"\0\0", rng.randbytes(n)
                want = Cipher(algorithms.AES(key), modes.CTR(first)).encryptor().update(data)
                cases.append((n, ("aes-ctr", key, first, data), want))
        self.check(cases)

    def test_p256_exchange(self):
        cases = []
        for _, t in vectors("ecdh_secp256r1_ecpoint"):
            secret = int(t["private"], 16)
            # The one "acceptable" case uses a compressed point, which TLS
            # and this library do not allow.
            want = h(t["shared"]) if t["result"] == "valid" else FAIL
            if want is FAIL and t["result"] == "acceptable":
                self.assertIn("CompressedPoint", t["flags"])
            cases.append((t, ("p256-shared", wide(secret), h(t["public"])), want))
        edges = [1, 2, 3, 15, 16, 17, 2**255, ORDER // 2, ORDER - 2, ORDER - 1]
        for secret in edges + [rng.randrange(1, ORDER) for _ in range(150)]:
            key, public = p256_key(secret)
            other, peer = p256_key(rng.randrange(1, ORDER))
            cases.append((secret, ("p256-public", wide(secret)), public))
            cases.append((secret, ("p256-shared", wide(secret), peer), key.exchange(ec.ECDH(), other.public_key())))
        _, good = p256_key(5)
        for secret in (0, ORDER, ORDER + 1, 2**256 - 1):
            cases.append((secret, ("p256-public", wide(secret)), FAIL))
            cases.append((secret, ("p256-shared", wide(secret), good), FAIL))
            cases.append((secret, ("ecdsa-sign", wide(secret), bytes(32)), FAIL))
        # x = 5 is on the curve and still fits in 32 bytes after adding the prime.
        y = pow(5**3 - 15 + 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B, (FIELD + 1) // 4, FIELD)
        for label, peer, ok in (
            ("x = 5", b"\4" + wide(5) + wide(y), True),
            ("x = 5 + p", b"\4" + wide(5 + FIELD) + wide(y), False),
            ("zeros", bytes(65), False),
            ("x = y = 0", b"\4" + bytes(64), False),
            ("infinity", b"\0", False),
            ("empty", b"", False),
            ("short", good[:-1], False),
            ("long", good + b"\0", False),
            ("hybrid form", b"\6" + good[1:], False),
            ("other y", good[:-1] + bytes([good[-1] ^ 1]), False),
        ):
            want = wide(5) if ok else FAIL
            cases.append((label, ("p256-shared", wide(1), peer), want))
        self.check(cases)

    def test_ecdsa_p256(self):
        cases = []
        for group, t in vectors("ecdsa_secp256r1_sha256_p1363"):
            key, digest = h(group["publicKey"]["uncompressed"]), hashlib.sha256(h(t["msg"])).digest()
            self.assertIn(t["result"], ("valid", "invalid"))
            want = b"" if t["result"] == "valid" else FAIL
            cases.append((t, ("ecdsa-verify", key, digest, h(t["sig"])), want))
        # RFC 6979, appendix A.2.5.
        secret = h("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
        for message, signature in (
            (b"sample", "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
                        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"),
            (b"test", "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367"
                      "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"),
        ):
            cases.append((message, ("ecdsa-sign", secret, hashlib.sha256(message).digest()), h(signature)))
        algorithm = ec.ECDSA(Prehashed(hashes.SHA256()), deterministic_signing=True)
        for n in range(150):
            secret = rng.choice((1, ORDER - 1, rng.randrange(1, ORDER), rng.randrange(1, ORDER)))
            # Digests above the group order are reduced.
            digest = rng.choice((bytes(32), b"\xff" * 32, wide(ORDER), rng.randbytes(32), rng.randbytes(32)))
            key, public = p256_key(secret)
            signature = b"".join(map(wide, decode_dss_signature(key.sign(digest, algorithm))))
            cases.append((n, ("ecdsa-sign", wide(secret), digest), signature))
            cases.append((n, ("ecdsa-verify", public, digest, signature), b""))
            bad = bytearray(signature)
            bad[rng.randrange(64)] ^= 1 << rng.randrange(8)
            cases.append((n, ("ecdsa-verify", public, digest, bad), FAIL))
            cases.append((n, ("ecdsa-verify", public, rng.randbytes(32), signature), FAIL))
        self.check(cases)

    def test_ecdsa_der(self):
        cases, checks = [], []
        for group, t in vectors("ecdsa_secp256r1_sha256"):
            key, digest = h(group["publicKey"]["uncompressed"]), hashlib.sha256(h(t["msg"])).digest()
            checks.append((t, key, digest, h(t["sig"])))
        read = run([("der-read", der) for *_, der in checks])
        for (t, key, digest, _), signature in zip(checks, read):
            want = b"" if t["result"] == "valid" else FAIL
            if signature is FAIL:
                self.assertEqual(want, FAIL, t)
            else:
                cases.append((t, ("ecdsa-verify", key, digest, signature), want))
        for r in (0, 1, 127, 128, 255, 256, 2**255 - 1, 2**255, 2**256 - 1, *(rng.getrandbits(8 * n) for n in range(33))):
            s = rng.getrandbits(256)
            der = encode_dss_signature(r, s)
            cases.append((r, ("der-write", wide(r) + wide(s)), der))
            cases.append((r, ("der-read", der), wide(r) + wide(s)))
            for at in range(len(der)):
                cases.append((r, ("der-read", der[:at]), FAIL))
            cases.append((r, ("der-read", der + b"\0"), FAIL))
        self.check(cases)

    def test_equal(self):
        self.check([
            ("same", ("equal", b"abc", b"abc"), b""),
            ("empty", ("equal", b"", b""), b""),
            ("first byte", ("equal", b"abc", b"bbc"), FAIL),
            ("last byte", ("equal", b"abc", b"abd"), FAIL),
            ("length", ("equal", b"abc", b"ab"), FAIL),
        ])


if __name__ == "__main__":
    unittest.main()

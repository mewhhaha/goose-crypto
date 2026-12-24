# Contributing to goose-crypto

Every primitive is written from its public specification, in Goose alone.
The required path is `goosew` direct Wasm, then `wtime-aot`. C code, such as
OpenSSL, may only appear as a test reference.

## Rules for the code

- **Secrets never choose a branch, an index or a loop count.** Keys, nonces
  derived from keys, plaintext and unverified tags all count as secret. Use
  masks, as `field_swap` does, and compare with `equal`.
- Only `ed25519_verify`, `ecdsa_p256_verify`, the reading of public keys and
  DER signatures, and code that these alone call may take a time that depends
  on their input, because all of it is public. Argon2id is the one exception:
  its specification makes memory addresses depend on the password.
- Abort on lengths that are a mistake in the caller's code. Return false for
  anything an attacker can cause.
- Check a tag before touching the data it covers.
- A public function that takes a secret does its work in a `..._core` function
  and then calls `wipe_small_stack` or `wipe_stack`. Core functions call only
  other core functions, so that one call erases once. See `wipe.goose`.
  Growable arrays with secrets need a `wipe` of their own.
- State the bounds that field arithmetic relies on next to the function.

## Before a change lands

Run all of this at both `GOOSE_OPT=-O0` and `-O2`:

```sh
./build.sh tests/driver.goose tests/secrets.goose tests/erase.goose
./build.sh --clang tests/erase.goose
python3 tests/test.py
python3 tests/erase.py
python3 tests/timing.py
```

A new primitive needs published vectors, random comparisons with OpenSSL and
entries in `tests/secrets.goose` and `tests/erase.goose`. After a tool upgrade,
run `timing.py` and `erase.py` again even if no source changed, since a compiler
can turn a mask into a branch or drop a write. Measure speed changes with `tests/bench.py` and update the README.

## Limits

Do not switch another project to this library before the independent review
that [docs/review.md](docs/review.md) prepares. Never commit keys, other than fixed
test values.

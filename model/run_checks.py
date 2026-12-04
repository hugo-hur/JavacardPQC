#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen
"""Checks of the Python models. The models mirror the Java Card code step by
step; these checks say nothing about the Java code itself.

  python3 model/run_checks.py            # everything except the slow LMS key
  python3 model/run_checks.py --slow     # also the RFC 8554 key of height 10
"""
import hashlib
import os
import random
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from keccak import Keccak
from lms import D_INTR, D_LEAF, D_MESG, D_PBLC, Lms, WORK_LEN
import mlkem
from mlkem import (POLY_WORK_KEEP_LEN, POLY_WORK_LEN, Q, MlKem1024, add, center, compress,
                   decompress, mul, reduce, reduce_centered, sub)


def check_keccak():
    k = Keccak()

    def run(rate, suffix, msg, outlen):
        k.init(rate, suffix)
        i = 0
        for step in [7, 200, 1] * (len(msg) // 3 + 1):
            if i >= len(msg):
                break
            k.absorb(msg, i, min(step, len(msg) - i))
            i += step
        out = bytearray(outlen)
        a = outlen // 3
        k.squeeze(out, 0, a)
        k.squeeze(out, a, outlen - a)
        return bytes(out)

    n = 0
    for length in [0, 1, 55, 71, 72, 73, 135, 136, 137, 167, 168, 169, 200, 500, 1568]:
        m = os.urandom(length)
        assert run(136, 0x06, m, 32) == hashlib.sha3_256(m).digest()
        assert run(72, 0x06, m, 64) == hashlib.sha3_512(m).digest()
        assert run(168, 0x1F, m, 700) == hashlib.shake_128(m).digest(700)
        assert run(136, 0x1F, m, 300) == hashlib.shake_256(m).digest(300)
        n += 4
    print(f"keccak: {n} comparisons with hashlib passed")


def check_mlkem_arithmetic():
    for x in range(-32768, 32768):
        assert reduce(x) == x % Q
        r = reduce_centered(x)
        assert -(Q // 2) <= r <= Q // 2 and r % Q == x % Q
    for a in range(Q):
        assert center(a) % Q == a and -(Q // 2) <= center(a) <= Q // 2
        for b in (0, 1, 1664, 1665, 3328, random.randrange(Q)):
            assert add(a, b) == (a + b) % Q
            assert sub(a, b) == (a - b) % Q
    for a in range(Q):
        for b in (0, 1, 2, 15, 16, 17, 255, 256, 1664, 1665, 3303, 3328, random.randrange(Q)):
            assert mul(a, b) == a * b % Q
    for x in range(Q):
        for d in (1, 5, 11):
            assert compress(x, d) == ((x << d) + 1664) // Q % (1 << d)
    for d in (1, 5, 11):
        for y in range(1 << d):
            assert decompress(y, d) == (y * Q + (1 << (d - 1))) >> d
    print("ml-kem: reduce for every short, and mul, add, sub, compress and decompress,"
          " agree with plain arithmetic")


def check_mlkem_openssl(poly_work_len, trials=2):
    name = "keeping the vector" if poly_work_len >= POLY_WORK_KEEP_LEN else "small memory"
    if shutil.which("openssl") is None:
        print(f"ml-kem, {name}: SKIPPED, no openssl")
        return
    kem = MlKem1024(Keccak(), [0] * poly_work_len, bytearray(256))
    assert kem.keep == (poly_work_len >= POLY_WORK_KEEP_LEN)
    tmp = tempfile.mkdtemp()

    def run(*args):
        return subprocess.run(args, check=True, capture_output=True).stdout

    for trial in range(trials):
        dz = os.urandom(64)
        ek = bytearray(1568)
        dk = bytearray(3168)
        kem.key_gen(dz, 0, ek, 0, dk, 0)
        priv, pub = f"{tmp}/priv.pem", f"{tmp}/pub.pem"
        run("openssl", "genpkey", "-algorithm", "ML-KEM-1024", "-pkeyopt", "hexseed:" + dz.hex(), "-out", priv)
        run("openssl", "pkey", "-in", priv, "-pubout", "-out", pub)
        der = run("openssl", "pkey", "-in", priv, "-pubout", "-outform", "DER")
        assert der[-1568:] == bytes(ek), "encapsulation key"
        text = run("openssl", "pkey", "-in", priv, "-noout", "-text").decode()
        dk_hex = "".join(c for c in text.split("dk:")[1].split("ek:")[0] if c in "0123456789abcdef")
        assert bytes.fromhex(dk_hex) == bytes(dk), "decapsulation key"
        assert kem.check_encaps_key(ek, 0)
        run("openssl", "pkeyutl", "-encap", "-inkey", pub, "-pubin", "-out", f"{tmp}/ct", "-secret", f"{tmp}/ss")
        ct = open(f"{tmp}/ct", "rb").read()
        ss = open(f"{tmp}/ss", "rb").read()
        out = bytearray(32)
        kem.decaps(dk, 0, ct, 0, out, 0)
        assert bytes(out) == ss, "decaps of an OpenSSL ciphertext"
        m = os.urandom(32)
        ct2 = bytearray(1568)
        ss2 = bytearray(32)
        kem.encaps(ek, 0, m, 0, ct2, 0, ss2, 0)
        open(f"{tmp}/ct2", "wb").write(ct2)
        run("openssl", "pkeyutl", "-decap", "-inkey", priv, "-in", f"{tmp}/ct2", "-secret", f"{tmp}/ss3")
        assert open(f"{tmp}/ss3", "rb").read() == bytes(ss2), "OpenSSL decaps of our ciphertext"
        bad = bytearray(ct)
        bad[trial * 700 + 3] ^= 0x10
        open(f"{tmp}/bad", "wb").write(bad)
        run("openssl", "pkeyutl", "-decap", "-inkey", priv, "-in", f"{tmp}/bad", "-secret", f"{tmp}/ss4")
        kem.decaps(dk, 0, bad, 0, out, 0)
        assert bytes(out) == open(f"{tmp}/ss4", "rb").read() and bytes(out) != ss, "implicit rejection"
        assert not any(kem.w) and not any(kem.t) and not any(kem.kc.st), "work memory cleared"
    ek2 = bytearray(ek)
    ek2[0] = 0xFF
    ek2[1] |= 0x0F
    assert not kem.check_encaps_key(ek2, 0)
    shutil.rmtree(tmp)
    print(f"ml-kem, {name}: {trials} key pairs agree with OpenSSL (keys, encaps, decaps, rejection)")


def check_mlkem_modes():
    """Both sizes of work array give the same bytes; and what the larger one saves."""
    small = MlKem1024(Keccak(), [0] * POLY_WORK_LEN, bytearray(256))
    # One short less than needed must not switch the mode on.
    assert not MlKem1024(Keccak(), [0] * (POLY_WORK_KEEP_LEN - 1), bytearray(256)).keep
    # A work array full of rubbish, to show that nothing left in it is used.
    keep = MlKem1024(Keccak(), [random.randrange(Q) for _ in range(POLY_WORK_KEEP_LEN)], bytearray(256))
    assert keep.keep and not small.keep
    count = {"mul": 0, "permute": 0}
    plain_mul, plain_permute = mlkem.mul, Keccak.permute

    def counted_mul(a, b):
        count["mul"] += 1
        return plain_mul(a, b)

    def counted_permute(self):
        count["permute"] += 1
        plain_permute(self)

    def work(f, *args):
        count["mul"] = count["permute"] = 0
        mlkem.mul, Keccak.permute = counted_mul, counted_permute
        try:
            f(*args)
        finally:
            mlkem.mul, Keccak.permute = plain_mul, plain_permute
        return count["mul"], count["permute"]

    totals = {}
    trials = 3
    for trial in range(trials):
        dz, m = os.urandom(64), os.urandom(32)
        out = {}
        for kem in (small, keep):
            ek, dk = bytearray(1568), bytearray(3168)
            ct, ss, ss2, ss3 = bytearray(1568), bytearray(32), bytearray(32), bytearray(32)
            kem.key_gen(dz, 0, ek, 0, dk, 0)
            enc = work(kem.encaps, ek, 0, m, 0, ct, 0, ss, 0)
            dec = work(kem.decaps, dk, 0, ct, 0, ss2, 0)
            assert ss2 == ss
            bad = bytearray(ct)
            bad[trial * 500 + 9] ^= 0x04
            kem.decaps(dk, 0, bad, 0, ss3, 0)
            assert ss3 != ss
            out[kem.keep] = (bytes(ek), bytes(dk), bytes(ct), bytes(ss), bytes(ss3))
            t = totals.setdefault(kem.keep, [0, 0, 0, 0])
            for n, v in enumerate(enc + dec):
                t[n] += v
        assert out[False] == out[True], "the two modes disagree"
    print(f"ml-kem: both sizes of work array give the same keys, ciphertexts and secrets ({trials} trials)")
    for n, what in enumerate(("encaps multiplications", "encaps Keccak permutations",
                              "decaps multiplications", "decaps Keccak permutations")):
        a, b = totals[False][n] / trials, totals[True][n] / trials
        print(f"ml-kem:   {what}: {a:.0f} small, {b:.0f} keeping the vector ({100 * (a - b) / a:.0f}% less)")


def lms_verify(pub, msg, sig):
    """RFC 8554 Algorithm 6a, written separately from the signer."""
    H = lambda *parts: hashlib.sha256(b"".join(parts)).digest()
    u32 = lambda x: x.to_bytes(4, "big")
    u16 = lambda x: x.to_bytes(2, "big")
    lms_type, ots_type = int.from_bytes(pub[0:4], "big"), int.from_bytes(pub[4:8], "big")
    ident, root = pub[8:24], pub[24:56]
    h = {5: 5, 6: 10}[lms_type]
    w, p, ls = {3: (4, 67, 4), 4: (8, 34, 0)}[ots_type]
    if len(sig) != 12 + 32 * (p + 1) + 32 * h:
        return False
    q = int.from_bytes(sig[0:4], "big")
    if int.from_bytes(sig[4:8], "big") != ots_type or q >= (1 << h):
        return False
    c = sig[8:40]
    y = [sig[40 + 32 * i:72 + 32 * i] for i in range(p)]
    o = 40 + 32 * p
    if int.from_bytes(sig[o:o + 4], "big") != lms_type:
        return False
    path = [sig[o + 4 + 32 * i:o + 36 + 32 * i] for i in range(h)]
    digest = H(ident, u32(q), u16(D_MESG), c, msg)
    digits_per_byte = 8 // w
    coef = lambda s, i: (s[i // digits_per_byte] >> (8 - (w * (i % digits_per_byte) + w))) & ((1 << w) - 1)
    cksm = sum((1 << w) - 1 - coef(digest, i) for i in range(len(digest) * digits_per_byte)) << ls
    full = digest + u16(cksm)
    z = []
    for i in range(p):
        tmp = y[i]
        for j in range(coef(full, i), (1 << w) - 1):
            tmp = H(ident, u32(q), u16(i), bytes([j]), tmp)
        z.append(tmp)
    kc = H(ident, u32(q), u16(D_PBLC), *z)
    node = (1 << h) + q
    tmp = H(ident, u32(node), u16(D_LEAF), kc)
    for i in range(h):
        if node & 1:
            tmp = H(ident, u32(node >> 1), u16(D_INTR), path[i], tmp)
        else:
            tmp = H(ident, u32(node >> 1), u16(D_INTR), tmp, path[i])
        node >>= 1
    return tmp == root


def lms_key(height, w, seed, ident):
    lms = Lms(height, w, bytearray(WORK_LEN))
    tree = bytearray(lms.tree_length())
    for pair in range(1 << (height - 1)):
        lms.generate_pair(seed, 0, ident, 0, tree, 0, pair)
    lms.finish_tree(ident, 0, tree, 0)
    pub = bytearray(56)
    lms.public_key(ident, 0, tree, 0, pub, 0)
    return lms, tree, bytes(pub)


def check_lms():
    for w in (4, 8):
        seed, ident = os.urandom(32), os.urandom(16)
        lms, tree, pub = lms_key(5, w, seed, ident)
        sigs = set()
        for q in range(32):
            msg = os.urandom(q * 3)
            sig = bytearray(lms.signature_length())
            assert lms.sign(seed, 0, ident, 0, tree, 0, q, msg, 0, len(msg), sig, 0) == len(sig)
            sig = bytes(sig)
            assert lms_verify(pub, msg, sig), (w, q)
            assert not lms_verify(pub, msg + b"x", sig)
            for pos in (2, 20, 100, len(sig) - 40, len(sig) - 1):
                bad = bytearray(sig)
                bad[pos] ^= 1
                assert not lms_verify(pub, msg, bytes(bad)), (w, q, pos)
            sigs.add(sig)
        assert len(sigs) == 32
        print(f"lms: height 5, W{w}: all 32 signatures verify, changed ones do not")


def check_lms_rfc8554():
    # RFC 8554 Appendix F, Test Case 2, top level tree: LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4
    seed = bytes.fromhex("558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439")
    ident = bytes.fromhex("d08fabd4a2091ff0a8cb4ed834e74534")
    root = bytes.fromhex("32a58885cd9ba0431235466bff9651c6c92124404d45fa53cf161c28f1ad5a8e")
    lms, tree, pub = lms_key(10, 4, seed, ident)
    assert pub == bytes.fromhex("0000000600000003") + ident + root, "RFC 8554 Test Case 2 public key"
    print("lms: height 10, W4: the public key equals RFC 8554 Test Case 2")
    for q in (0, 1, 2, 511, 512, 1022, 1023):
        msg = b"message number %d" % q
        sig = bytearray(lms.signature_length())
        lms.sign(seed, 0, ident, 0, tree, 0, q, msg, 0, len(msg), sig, 0)
        assert len(sig) == 2508 and lms_verify(pub, msg, bytes(sig)), q
    print("lms: height 10, W4: signatures of 2508 bytes verify")


if __name__ == "__main__":
    check_keccak()
    check_mlkem_arithmetic()
    check_mlkem_openssl(POLY_WORK_LEN)
    check_mlkem_openssl(POLY_WORK_KEEP_LEN)
    check_mlkem_modes()
    check_lms()
    if "--slow" in sys.argv:
        check_lms_rfc8554()
    else:
        print("lms: RFC 8554 key of height 10 not run (use --slow)")
    print("all model checks passed")

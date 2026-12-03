#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen
"""Writes test values from the checked models, for the Java code to reproduce.

  python3 model/make_vectors.py [--slow] > build/vectors.txt

One case per line: a kind, then fields separated by spaces. Bytes are hex; an
empty byte string is "-". The inputs come from a fixed seed, so the file is
the same on every run. --slow adds the RFC 8554 key of height 10.
"""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from keccak import Keccak
from lms import Lms, WORK_LEN
from mlkem import POLY_WORK_LEN, MlKem1024

rng = random.Random(20261203)


def rand(n):
    return bytes(rng.randrange(256) for _ in range(n))


def hx(b):
    return bytes(b).hex() if len(b) else "-"


def keccak_cases():
    k = Keccak()
    for length in [0, 1, 55, 71, 72, 73, 135, 136, 137, 167, 168, 169, 200, 500, 1568]:
        msg = rand(length)
        for rate, suffix, outlen in [(136, 0x06, 32), (72, 0x06, 64), (168, 0x1F, 700), (136, 0x1F, 300)]:
            k.init(rate, suffix)
            k.absorb(msg, 0, len(msg))
            out = bytearray(outlen)
            k.squeeze(out, 0, outlen)
            print("keccak", rate, suffix, hx(msg), outlen, hx(out))


def mlkem_cases(trials=3):
    kem = MlKem1024(Keccak(), [0] * POLY_WORK_LEN, bytearray(256))
    for trial in range(trials):
        dz, m = rand(64), rand(32)
        ek, dk = bytearray(1568), bytearray(3168)
        ct, ss, ss2, bad_ss = bytearray(1568), bytearray(32), bytearray(32), bytearray(32)
        kem.key_gen(dz, 0, ek, 0, dk, 0)
        kem.encaps(ek, 0, m, 0, ct, 0, ss, 0)
        kem.decaps(dk, 0, ct, 0, ss2, 0)
        assert ss2 == ss
        bad = bytearray(ct)
        bad[rng.randrange(1568)] ^= 1 << rng.randrange(8)
        kem.decaps(dk, 0, bad, 0, bad_ss, 0)
        assert bad_ss != ss
        print("mlkem", hx(dz), hx(m), hx(ek), hx(dk), hx(ct), hx(ss), hx(bad), hx(bad_ss))


def lms_cases(height, w, seed, ident, numbers):
    lms = Lms(height, w, bytearray(WORK_LEN))
    tree = bytearray(lms.tree_length())
    for pair in range(1 << (height - 1)):
        lms.generate_pair(seed, 0, ident, 0, tree, 0, pair)
    lms.finish_tree(ident, 0, tree, 0)
    pub = bytearray(56)
    lms.public_key(ident, 0, tree, 0, pub, 0)
    print("lmskey", height, w, hx(seed), hx(ident), hx(pub))
    for q in numbers:
        msg = rand(q * 3 % 200)
        sig = bytearray(lms.signature_length())
        lms.sign(seed, 0, ident, 0, tree, 0, q, msg, 0, len(msg), sig, 0)
        print("lmssig", height, w, hx(seed), hx(ident), q, hx(msg), hx(sig))


if __name__ == "__main__":
    keccak_cases()
    mlkem_cases()
    for w in (4, 8):
        lms_cases(5, w, rand(32), rand(16), range(32))
    if "--slow" in sys.argv:
        # RFC 8554 Appendix F, Test Case 2, top level tree
        lms_cases(10, 4,
                  bytes.fromhex("558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439"),
                  bytes.fromhex("d08fabd4a2091ff0a8cb4ed834e74534"),
                  (0, 1, 2, 511, 512, 1022, 1023))

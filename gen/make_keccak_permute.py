#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen
"""Writes the body of permute() in src/com/kestosystems/javacard/pqc/Keccak.java,
in place: Keccak-f[1600] on 32-bit int local variables. The rest of the file
is left as it is; permute() must stay the last method of the class.

Each 64-bit lane is two ints, low and high half. The 24 rounds are a loop;
the body of a round is written out lane by lane, so the state never leaves
local variables between loading it from the work array and storing it back.
A permutation unrolled this way, and not a loop over lanes, is what the card
runs fast: no array indexing and no index arithmetic inside a round.

    python3 gen/make_keccak_permute.py      (from the repository root)

The output is checked by test/run_jvm_checks.sh and test/run_sim_checks.sh.
"""
FILE = "src/com/kestosystems/javacard/pqc/Keccak.java"


def lo(i):
    return "a%dl" % i


def hi(i):
    return "a%dh" % i


def rot(dl, dh, sl, sh, r):
    """Lines setting (dl, dh) to the 64-bit (sl, sh) rotated left by r."""
    r %= 64
    if r == 0:
        return ["%s = %s;" % (dl, sl), "%s = %s;" % (dh, sh)]
    if r == 32:
        return ["%s = %s;" % (dl, sh), "%s = %s;" % (dh, sl)]
    if r > 32:
        sl, sh, r = sh, sl, r - 32
    return ["%s = (%s << %d) | (%s >>> %d);" % (dl, sl, r, sh, 32 - r),
            "%s = (%s << %d) | (%s >>> %d);" % (dh, sh, r, sl, 32 - r)]


def permute():
    piln, rotc = [], []
    x, y = 1, 0
    for t in range(24):
        x, y = y, (2 * x + 3 * y) % 5
        piln.append(x + 5 * y)
        rotc.append(((t + 1) * (t + 2) // 2) % 64)

    b = []
    b.append("/**")
    b.append(" * Keccak-f[1600] on the first 200 bytes of the work array, on 32-bit")
    b.append(" * local variables. Written by gen/make_keccak_permute.py; do not edit by hand.")
    b.append(" */")
    b.append("private void permute() {")
    b.append("    byte[] s = st;")
    b.append("    int[] k = rc;")
    for i in range(25):
        o = 8 * i
        for name, base in ((lo(i), o), (hi(i), o + 4)):
            b.append("    int %s = (s[%d] & 0xFF) | ((s[%d] & 0xFF) << 8) | ((s[%d] & 0xFF) << 16) | (s[%d] << 24);"
                     % (name, base, base + 1, base + 2, base + 3))
    b.append("    int c0l, c0h, c1l, c1h, c2l, c2h, c3l, c3h, c4l, c4h, dl, dh, tl, th, ul, uh;")
    b.append("    for (short rnd = 0; rnd < (short) 48; rnd += (short) 2) {")
    body = []
    # theta
    for xx in range(5):
        for half, f in (("l", lo), ("h", hi)):
            body.append("c%d%s = %s;" % (xx, half, " ^ ".join(f(xx + 5 * yy) for yy in range(5))))
    for xx in range(5):
        p, n = (xx + 4) % 5, (xx + 1) % 5
        body.append("dl = c%dl ^ ((c%dl << 1) | (c%dh >>> 31));" % (p, n, n))
        body.append("dh = c%dh ^ ((c%dh << 1) | (c%dl >>> 31));" % (p, n, n))
        for yy in range(5):
            i = xx + 5 * yy
            body.append("%s ^= dl;" % lo(i))
            body.append("%s ^= dh;" % hi(i))
    # rho and pi, in place along the single cycle of pi
    body.append("tl = %s;" % lo(1))
    body.append("th = %s;" % hi(1))
    for t in range(24):
        j = piln[t]
        body.append("ul = %s;" % lo(j))
        body.append("uh = %s;" % hi(j))
        body.extend(rot(lo(j), hi(j), "tl", "th", rotc[t]))
        body.append("tl = ul;")
        body.append("th = uh;")
    # chi, row by row
    for yy in range(5):
        for xx in range(5):
            body.append("c%dl = %s;" % (xx, lo(xx + 5 * yy)))
            body.append("c%dh = %s;" % (xx, hi(xx + 5 * yy)))
        for xx in range(5):
            i = xx + 5 * yy
            n1, n2 = (xx + 1) % 5, (xx + 2) % 5
            body.append("%s = c%dl ^ (~c%dl & c%dl);" % (lo(i), xx, n1, n2))
            body.append("%s = c%dh ^ (~c%dh & c%dh);" % (hi(i), xx, n1, n2))
    # iota
    body.append("%s ^= k[rnd];" % lo(0))
    body.append("%s ^= k[(short) (rnd + 1)];" % hi(0))
    b.extend("        " + l for l in body)
    b.append("    }")
    for i in range(25):
        o = 8 * i
        for name, base in ((lo(i), o), (hi(i), o + 4)):
            for byte in range(4):
                shift = " >> %d" % (8 * byte) if byte else ""
                b.append("    s[%d] = (byte) (%s%s);" % (base + byte, name, shift))
    b.append("}")
    return "\n".join("    " + l if l else l for l in b) + "\n"


def main():
    src = open(FILE).read()
    start = src.index("    /**\n     * Keccak-f[1600] on the first 200 bytes of the work array")
    end = src.rindex("}")
    open(FILE, "w").write(src[:start] + permute() + src[end:])


if __name__ == "__main__":
    main()

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen

"""Model of src/.../MlKem1024.java (FIPS 203, ML-KEM-1024).

Same steps, same buffers, and every intermediate value is checked to fit a
signed 16-bit short, because the card code has no 32-bit integers.
Checked against OpenSSL by run_checks.py.
"""
from keccak import Keccak

Q = 3329
HALF_Q = 1664
K = 4
EK_LEN = 1568
DK_LEN = 3168
CT_LEN = 1568
SS_LEN = 32
# polynomial slots in the work array of shorts
PA, PB, PC = 0, 256, 512
PY = 768                    # four more, only in a work array of POLY_WORK_KEEP_LEN
POLY_WORK_LEN = 768
POLY_WORK_KEEP_LEN = 1792
# layout of the 256-byte scratch array
T_K, T_R, T_M, T_KBAR, T_BUF = 0, 32, 64, 96, 128


def s(x):
    """A value that the card holds in a short."""
    assert -32768 <= x <= 32767, x
    return x


def center(a):
    """a in [0, Q) as the same value modulo Q in [-HALF_Q, HALF_Q]."""
    return s(a - (Q & s(s(HALF_Q - a) >> 15)))


def fold(x):
    """Any short as the same value modulo Q in [-1534, 5629]: 4096 = 767 mod Q."""
    x = s(s(s(x >> 12) * 767) + (x & 0xFFF))
    return s(s(s(x >> 12) * 767) + (x & 0xFFF))


def reduce(x):
    """Any short mod Q, in [0, Q), with masks instead of branches."""
    x = fold(x)
    x = s(x + (Q & s(x >> 15)))
    x = s(x - Q)
    return s(x + (Q & s(x >> 15)))


def reduce_centered(x):
    """Any short mod Q, in [-HALF_Q, HALF_Q]."""
    x = fold(x)
    x = s(x - (Q & s(s(HALF_Q - x) >> 15)))
    return s(x - (Q & s(s(HALF_Q - x) >> 15)))


def mul(a, b):
    """a * b mod Q for a, b in [0, Q), with 16-bit intermediates only."""
    a = center(a)
    r = reduce_centered(s(a * (b >> 8)))
    r = reduce_centered(s(r << 4))
    r = reduce_centered(s(r + s(a * ((b >> 4) & 15))))
    r = reduce_centered(s(r << 4))
    return reduce(s(r + s(a * (b & 15))))


def add(a, b):
    r = s(s(a + b) - Q)
    return s(r + (Q & s(r >> 15)))


def sub(a, b):
    r = s(a - b)
    return s(r + (Q & s(r >> 15)))


def compress(x, d):
    r = x
    res = 0
    for _ in range(d):
        r = s(r << 1)
        ge = ~s(s(r - Q) >> 15)                     # -1 (all ones) if r >= Q, else 0
        r = s(r - (Q & ge))
        res = s(s(res << 1) | (ge & 1))
    res = s(res + (s(s(HALF_Q - r) >> 15) & 1))
    return res & ((1 << d) - 1)


def decompress(y, d):
    a = s(13 * y)
    if d <= 8:
        return s(s(a << (8 - d)) + s(s(y + (1 << (d - 1))) >> d))
    e = d - 8
    return s(s(a >> e) + s(s(s(s(a & ((1 << e) - 1)) << 8) + y + (1 << (d - 1))) >> d))


class MlKem1024:
    def __init__(self, keccak, w, t):
        self.kc = keccak
        self.w = w          # 768 shorts: three polynomials; 1792: seven
        assert len(w) >= POLY_WORK_LEN
        self.keep = len(w) >= POLY_WORK_KEEP_LEN    # room to keep the vector of an encryption
        self.t = t          # 256 bytes
        self.zetas = [0] * 128
        self.gammas = [0] * 128
        cur = 1
        for e in range(256):
            w[e] = cur
            cur = mul(cur, 17)
        for i in range(128):
            r = 0
            for b in range(7):
                r = (r << 1) | ((i >> b) & 1)
            self.zetas[i] = w[r]
            self.gammas[i] = w[2 * r + 1]

    # ---- polynomials -------------------------------------------------------
    def zero(self, p):
        for n in range(256):
            self.w[p + n] = 0

    def add_poly(self, p, q):
        w = self.w
        for n in range(256):
            w[p + n] = add(w[p + n], w[q + n])

    def ntt(self, p):
        w = self.w
        i = 1
        length = 128
        while length >= 2:
            start = 0
            while start < 256:
                zeta = self.zetas[i]
                i += 1
                for j in range(p + start, p + start + length):
                    t = mul(zeta, w[j + length])
                    w[j + length] = sub(w[j], t)
                    w[j] = add(w[j], t)
                start += 2 * length
            length >>= 1

    def inv_ntt(self, p):
        w = self.w
        i = 127
        length = 2
        while length <= 128:
            start = 0
            while start < 256:
                zeta = self.zetas[i]
                i -= 1
                for j in range(p + start, p + start + length):
                    t = w[j]
                    w[j] = add(t, w[j + length])
                    w[j + length] = mul(zeta, sub(w[j + length], t))
                start += 2 * length
            length <<= 1
        for n in range(256):
            w[p + n] = mul(w[p + n], 3303)

    def base_mul_acc(self, c, a, b):
        """c += a * b, all three in the NTT domain."""
        w = self.w
        for i in range(128):
            a0 = w[a + 2 * i]
            a1 = w[a + 2 * i + 1]
            b0 = w[b + 2 * i]
            b1 = w[b + 2 * i + 1]
            x = add(mul(a0, b0), mul(mul(a1, b1), self.gammas[i]))
            w[c + 2 * i] = add(w[c + 2 * i], x)
            x = add(mul(a0, b1), mul(a1, b0))
            w[c + 2 * i + 1] = add(w[c + 2 * i + 1], x)

    # ---- sampling ----------------------------------------------------------
    def sample_ntt(self, p, rho, rho_off, b1, b2):
        kc, t, w = self.kc, self.t, self.w
        kc.init(Keccak.SHAKE128_RATE, Keccak.SUFFIX_SHAKE)
        kc.absorb(rho, rho_off, 32)
        kc.absorb_byte(b1)
        kc.absorb_byte(b2)
        n = 0
        while n < 256:
            kc.squeeze(t, T_BUF, 126)               # 42 groups of three bytes
            o = T_BUF
            while o < T_BUF + 126 and n < 256:
                d1 = s(t[o] | ((t[o + 1] & 0x0F) << 8))
                d2 = s((t[o + 1] >> 4) | (t[o + 2] << 4))
                if d1 < Q:
                    w[p + n] = d1
                    n += 1
                if d2 < Q and n < 256:
                    w[p + n] = d2
                    n += 1
                o += 3

    def cbd2(self, p, seed, seed_off, nonce):
        kc, t, w = self.kc, self.t, self.w
        kc.init(Keccak.SHAKE256_RATE, Keccak.SUFFIX_SHAKE)
        kc.absorb(seed, seed_off, 32)
        kc.absorb_byte(nonce)
        kc.squeeze(t, T_BUF, 128)
        for i in range(128):
            v = t[T_BUF + i]
            x = (v & 1) + ((v >> 1) & 1)
            y = ((v >> 2) & 1) + ((v >> 3) & 1)
            w[p + 2 * i] = sub(x, y)
            x = ((v >> 4) & 1) + ((v >> 5) & 1)
            y = ((v >> 6) & 1) + ((v >> 7) & 1)
            w[p + 2 * i + 1] = sub(x, y)

    # ---- byte encoding -----------------------------------------------------
    def pack(self, p, d, out, off, compare):
        """Write (or, if compare, check against) 32*d bytes. Returns 0 if equal."""
        w = self.w
        acc = 0
        bits = 0
        diff = 0
        pos = off
        for n in range(256):
            v = w[p + n]
            if d != 12:
                v = compress(v, d)
            acc = acc | ((v << bits) & 0xFF)
            v = v >> (8 - bits)
            bits += d
            while bits >= 8:
                if compare:
                    diff |= (acc ^ out[pos]) & 0xFF
                else:
                    out[pos] = acc
                pos += 1
                bits -= 8
                acc = v & 0xFF
                v = v >> 8
        return diff

    def unpack(self, p, d, inp, off):
        """Read 32*d bytes. Returns 0 if every 12-bit value is below Q (d = 12)."""
        w = self.w
        mask = (1 << d) - 1
        acc = 0
        have = 0
        pos = off
        bad = 0
        nx = 0
        for n in range(256):
            if have >= d:
                v = acc & mask
                acc = acc >> d
                have -= d
            else:
                v = acc
                got = have
                while got < d:
                    nx = inp[pos]
                    pos += 1
                    v = (v | (nx << got)) & 0xFFFF
                    got += 8
                v = v & mask
                have = got - d
                acc = nx >> (8 - have)
            if d != 12:
                v = decompress(v, d)
            else:
                bad |= s(s(Q - 1 - v) >> 15) & 1
            w[p + n] = v
        return bad

    # ---- hashes ------------------------------------------------------------
    def hash_h(self, buf, off, length, out, out_off):
        kc = self.kc
        kc.init(Keccak.SHA3_256_RATE, Keccak.SUFFIX_SHA3)
        kc.absorb(buf, off, length)
        kc.squeeze(out, out_off, 32)

    # ---- ML-KEM ------------------------------------------------------------
    def wipe(self):
        """Clear the work arrays and the Keccak state, as the card code does after each call."""
        for i in range(POLY_WORK_KEEP_LEN if self.keep else POLY_WORK_LEN):
            self.w[i] = 0
        for i in range(len(self.t)):
            self.t[i] = 0
        self.kc.wipe()

    def key_gen(self, dz, dz_off, ek, ek_off, dk, dk_off):
        kc, t = self.kc, self.t
        kc.init(Keccak.SHA3_512_RATE, Keccak.SUFFIX_SHA3)
        kc.absorb(dz, dz_off, 32)
        kc.absorb_byte(K)
        kc.squeeze(t, T_K, 64)                      # rho at T_K, sigma at T_R
        for j in range(K):
            self.cbd2(PA, t, T_R, j)
            self.ntt(PA)
            self.pack(PA, 12, dk, dk_off + 384 * j, False)
        for i in range(K):
            self.zero(PC)
            for j in range(K):
                self.sample_ntt(PA, t, T_K, j, i)
                self.unpack(PB, 12, dk, dk_off + 384 * j)
                self.base_mul_acc(PC, PA, PB)
            self.cbd2(PA, t, T_R, K + i)
            self.ntt(PA)
            self.add_poly(PC, PA)
            self.pack(PC, 12, ek, ek_off + 384 * i, False)
        for i in range(32):
            ek[ek_off + 1536 + i] = t[T_K + i]
        for i in range(EK_LEN):
            dk[dk_off + 1536 + i] = ek[ek_off + i]
        self.hash_h(ek, ek_off, EK_LEN, dk, dk_off + 3104)
        for i in range(32):
            dk[dk_off + 3136 + i] = dz[dz_off + 32 + i]
        self.wipe()

    def check_encaps_key(self, ek, ek_off):
        bad = 0
        for j in range(K):
            bad |= self.unpack(PA, 12, ek, ek_off + 384 * j)
        return bad == 0

    def vector(self, j):
        """Where polynomial j of the encryption vector is, in the NTT domain.
        Kept from the start of encrypt, or else built now in PB."""
        if self.keep:
            return PY + 256 * j
        self.cbd2(PB, self.t, T_R, j)
        self.ntt(PB)
        return PB

    def encrypt(self, ek, ek_off, m, m_off, ct, ct_off, compare):
        """K-PKE.Encrypt with the randomness at t[T_R]. Returns 0 if written or equal."""
        t, w = self.t, self.w
        diff = 0
        if self.keep:
            for j in range(K):
                self.cbd2(PY + 256 * j, t, T_R, j)
                self.ntt(PY + 256 * j)
        for i in range(K):
            self.zero(PC)
            for j in range(K):
                self.sample_ntt(PA, ek, ek_off + 1536, i, j)
                self.base_mul_acc(PC, PA, self.vector(j))
            self.inv_ntt(PC)
            self.cbd2(PA, t, T_R, K + i)
            self.add_poly(PC, PA)
            diff |= self.pack(PC, 11, ct, ct_off + 352 * i, compare)
        self.zero(PC)
        for j in range(K):
            self.unpack(PA, 12, ek, ek_off + 384 * j)
            self.base_mul_acc(PC, PA, self.vector(j))
        self.inv_ntt(PC)
        self.cbd2(PA, t, T_R, 2 * K)
        self.add_poly(PC, PA)
        for n in range(256):
            bit = (m[m_off + (n >> 3)] >> (n & 7)) & 1
            w[PC + n] = add(w[PC + n], 1665 & -bit)
        diff |= self.pack(PC, 5, ct, ct_off + 1408, compare)
        return diff

    def encaps(self, ek, ek_off, m, m_off, ct, ct_off, ss, ss_off):
        kc, t = self.kc, self.t
        self.hash_h(ek, ek_off, EK_LEN, t, T_M)
        kc.init(Keccak.SHA3_512_RATE, Keccak.SUFFIX_SHA3)
        kc.absorb(m, m_off, 32)
        kc.absorb(t, T_M, 32)
        kc.squeeze(t, T_K, 64)                      # K at T_K, r at T_R
        self.encrypt(ek, ek_off, m, m_off, ct, ct_off, False)
        for i in range(32):
            ss[ss_off + i] = t[T_K + i]
        self.wipe()

    def decaps(self, dk, dk_off, ct, ct_off, ss, ss_off):
        kc, t, w = self.kc, self.t, self.w
        self.zero(PC)
        for j in range(K):
            self.unpack(PA, 11, ct, ct_off + 352 * j)
            self.ntt(PA)
            self.unpack(PB, 12, dk, dk_off + 384 * j)
            self.base_mul_acc(PC, PA, PB)
        self.inv_ntt(PC)
        self.unpack(PA, 5, ct, ct_off + 1408)
        for i in range(32):
            t[T_M + i] = 0
        for n in range(256):
            t[T_M + (n >> 3)] |= compress(sub(w[PA + n], w[PC + n]), 1) << (n & 7)
        kc.init(Keccak.SHA3_512_RATE, Keccak.SUFFIX_SHA3)
        kc.absorb(t, T_M, 32)
        kc.absorb(dk, dk_off + 3104, 32)
        kc.squeeze(t, T_K, 64)                      # K' at T_K, r' at T_R
        kc.init(Keccak.SHAKE256_RATE, Keccak.SUFFIX_SHAKE)
        kc.absorb(dk, dk_off + 3136, 32)
        kc.absorb(ct, ct_off, CT_LEN)
        kc.squeeze(t, T_KBAR, 32)
        diff = self.encrypt(dk, dk_off + 1536, t, T_M, ct, ct_off, True)
        mask = (s(-diff) >> 15) & 0xFF              # 0 if equal, 0xFF if not
        for i in range(32):
            ss[ss_off + i] = (t[T_K + i] & (mask ^ 0xFF)) | (t[T_KBAR + i] & mask)
        self.wipe()

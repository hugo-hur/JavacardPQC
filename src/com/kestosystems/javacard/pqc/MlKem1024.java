// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * ML-KEM-1024 (FIPS 203) for Java Card: key generation, encapsulation and
 * decapsulation, in their "internal" forms. The caller supplies the random
 * bytes (d, z and m), for example from javacard.security.RandomData.
 *
 * STATUS: compiles, and on a PC it gives the same keys, ciphertexts and
 * secrets as model/mlkem.py, which agrees with OpenSSL
 * (test/run_jvm_checks.sh). The Java Card converter accepts it for a 3.0.5
 * card without 32-bit integers (ant cap). It runs in the jCardSim simulator
 * (test/run_sim_checks.sh). Never run on a card.
 *
 * SIDE CHANNELS. No branch, loop count, division or remainder depends on a
 * secret value: the arithmetic modulo Q chooses with masks, the bits of the
 * message are taken and set without branches, and the ciphertext check and
 * implicit rejection do not branch on the result. Rejection sampling branches
 * only on the public matrix seed. Work arrays and the Keccak state are cleared
 * at the end of each call. NOT DONE: masking or shuffling against power and
 * electromagnetic analysis, so the values themselves still show in a trace.
 * Whether the card's interpreter takes equal time for every value of one
 * bytecode is not known, and no timing has been measured on a card.
 *
 * Only byte and short are used, so the code needs no 32-bit integer support.
 * Working memory is three polynomials (768 shorts) and 256 bytes, plus the
 * Keccak work array. Vectors that do not fit are kept in the caller's key and
 * ciphertext buffers in their packed form, or are computed again when needed.
 * That costs time; speed on a card is not measured.
 *
 * With a short work array of POLY_WORK_KEEP_LEN (1792 shorts, 2048 bytes more)
 * the vector of an encryption is built once and kept, instead of being built
 * again for each of its five uses. Counted in the model, an encapsulation then
 * does 39% fewer multiplications and 19% fewer Keccak permutations, and a
 * decapsulation 33% and 19% fewer. The results are the same bytes.
 */
package com.kestosystems.javacard.pqc;

import javacard.framework.Util;

public final class MlKem1024 {

    public static final short EK_LEN = 1568;        // encapsulation (public) key
    public static final short DK_LEN = 3168;        // decapsulation (private) key
    public static final short CT_LEN = 1568;        // ciphertext
    public static final short SS_LEN = 32;          // shared secret
    public static final short SEED_LEN = 64;        // d || z for key generation
    public static final short MSG_LEN = 32;         // m for encapsulation

    /** Smallest length of the short work array the caller hands in. It should be transient. */
    public static final short POLY_WORK_LEN = 768;
    /**
     * A short work array of at least this length makes encapsulation and
     * decapsulation keep the vector of an encryption instead of building it
     * again for every use: faster, for 1024 more shorts.
     */
    public static final short POLY_WORK_KEEP_LEN = 1792;
    /** Length of the byte work array the caller hands in. It should be transient. */
    public static final short BYTE_WORK_LEN = 256;

    private static final short Q = 3329;
    private static final short HALF_Q = 1664;
    private static final short K = 4;

    // The three polynomials in the short work array.
    private static final short PA = 0;
    private static final short PB = 256;
    private static final short PC = 512;
    // Four more, for the vector of an encryption. Only with POLY_WORK_KEEP_LEN.
    private static final short PY = 768;

    // Layout of the byte work array.
    private static final short T_K = 0;         // shared secret candidate, or rho
    private static final short T_R = 32;        // encryption randomness, or sigma
    private static final short T_M = 64;        // decrypted message, or H(ek)
    private static final short T_KBAR = 96;     // secret given out for a bad ciphertext
    private static final short T_BUF = 128;     // 128 bytes of hash output

    private final Keccak kc;
    private final short[] w;
    private final byte[] t;
    private final short[] zetas;
    private final short[] gammas;
    /** Set once, from the length of the short work array. */
    private final boolean keep;

    /**
     * Call at installation only: this allocates two tables of 128 shorts.
     *
     * @param keccak   used by this object while one of its methods runs
     * @param polyWork POLY_WORK_LEN shorts, or POLY_WORK_KEEP_LEN to trade
     *                 memory for speed. A length in between gives the slow way.
     * @param byteWork BYTE_WORK_LEN bytes
     */
    public MlKem1024(Keccak keccak, short[] polyWork, byte[] byteWork) {
        kc = keccak;
        w = polyWork;
        t = byteWork;
        keep = (short) polyWork.length >= POLY_WORK_KEEP_LEN;
        zetas = new short[128];
        gammas = new short[128];

        // Powers of 17, the 256th root of unity, then the two tables in
        // bit-reversed order (FIPS 203 section 4.3).
        short cur = 1;
        for (short e = 0; e < 256; e++) {
            polyWork[e] = cur;
            cur = mul(cur, (short) 17);
        }
        for (short i = 0; i < 128; i++) {
            short r = 0;
            for (short b = 0; b < 7; b++) {
                r = (short) ((short) (r << 1) | (short) ((short) (i >> b) & 1));
            }
            zetas[i] = polyWork[r];
            gammas[i] = polyWork[(short) ((short) (2 * r) + 1)];
        }
    }

    // ---- arithmetic modulo Q -------------------------------------------------
    //
    // No branch and no division depends on a value here: a choice is made with
    // a mask, (short) (x >> 15), which is all ones for a negative x and zero
    // otherwise. The values are secret during key generation and decapsulation.
    // Whether the card's interpreter takes the same time for every value of
    // one bytecode, for example a multiplication, is not known.

    /** a in [0, Q) as the same value modulo Q in [-HALF_Q, HALF_Q]. */
    private static short center(short a) {
        return (short) (a - (short) (Q & (short) ((short) (HALF_Q - a) >> 15)));
    }

    /**
     * Any short x as the same value modulo Q in [-1534, 5629], from
     * 4096 = 767 mod Q, applied twice: first into [-6136, 9464].
     */
    private static short fold(short x) {
        x = (short) ((short) ((short) (x >> 12) * 767) + (short) (x & 0xFFF));
        return (short) ((short) ((short) (x >> 12) * 767) + (short) (x & 0xFFF));
    }

    /** Any short x mod Q, in [0, Q). */
    private static short reduce(short x) {
        x = fold(x);
        x = (short) (x + (short) (Q & (short) (x >> 15)));      // [0, 5629]
        x = (short) (x - Q);
        return (short) (x + (short) (Q & (short) (x >> 15)));
    }

    /** Any short x mod Q, in [-HALF_Q, HALF_Q]. */
    private static short reduceCentered(short x) {
        x = fold(x);
        x = (short) (x - (short) (Q & (short) ((short) (HALF_Q - x) >> 15)));  // [-1664, 2300]
        return (short) (x - (short) (Q & (short) ((short) (HALF_Q - x) >> 15)));
    }

    /**
     * a * b mod Q for a and b in [0, Q). b is taken four bits at a time, so no
     * intermediate value leaves 16 bits: |a| <= 1664 after centring, and each
     * sum stays within 1664 * 16 = 26624.
     */
    private static short mul(short a, short b) {
        a = center(a);
        short r = reduceCentered((short) (a * (short) (b >> 8)));     // b >> 8 <= 13
        r = reduceCentered((short) (r << 4));
        r = reduceCentered((short) (r + (short) (a * (short) ((short) (b >> 4) & 15))));
        r = reduceCentered((short) (r << 4));
        return reduce((short) (r + (short) (a * (short) (b & 15))));
    }

    /** a + b mod Q for a and b in [0, Q). */
    private static short add(short a, short b) {
        short r = (short) ((short) (a + b) - Q);
        return (short) (r + (short) (Q & (short) (r >> 15)));
    }

    /** a - b mod Q for a and b in [0, Q). */
    private static short sub(short a, short b) {
        short r = (short) (a - b);
        return (short) (r + (short) (Q & (short) (r >> 15)));
    }

    /**
     * Compress_d of FIPS 203: round(x * 2^d / Q) mod 2^d, by long division,
     * for x in [0, Q). The loop runs d times whatever x is.
     */
    private static short compress(short x, short d) {
        short r = x;
        short res = 0;
        for (short i = 0; i < d; i++) {
            r = (short) (r << 1);
            short ge = (short) ~(short) ((short) (r - Q) >> 15);       // all ones if r >= Q
            r = (short) (r - (short) (Q & ge));
            res = (short) ((short) (res << 1) | (short) (ge & 1));
        }
        res = (short) (res + (short) ((short) ((short) (HALF_Q - r) >> 15) & 1));  // r > HALF_Q
        return (short) (res & (short) ((short) (1 << d) - 1));
    }

    /** Decompress_d of FIPS 203: round(y * Q / 2^d), using Q = 13 * 256 + 1. */
    private static short decompress(short y, short d) {
        short a = (short) (13 * y);
        short half = (short) (1 << (short) (d - 1));
        if (d <= 8) {
            return (short) ((short) (a << (short) (8 - d)) + (short) ((short) (y + half) >> d));
        }
        short e = (short) (d - 8);
        short low = (short) ((short) (a & (short) ((short) (1 << e) - 1)) << 8);
        low = (short) ((short) (low + y) + half);
        return (short) ((short) (a >> e) + (short) (low >> d));
    }

    // ---- polynomials -----------------------------------------------------------

    private void zero(short p) {
        short[] f = w;
        short end = (short) (p + 256);
        for (; p < end; p++) {
            f[p] = 0;
        }
    }

    /** Polynomial p += polynomial q. */
    private void addPoly(short p, short q) {
        short[] f = w;
        for (short n = 0; n < 256; n++) {
            f[(short) (p + n)] = add(f[(short) (p + n)], f[(short) (q + n)]);
        }
    }

    /** FIPS 203 Algorithm 9. */
    private void ntt(short p) {
        short[] f = w;
        short[] z = zetas;
        short i = 1;
        for (short len = 128; len >= 2; len = (short) (len >> 1)) {
            for (short start = 0; start < 256; start = (short) (start + (short) (2 * len))) {
                short zeta = z[i];
                i++;
                short end = (short) ((short) (p + start) + len);
                for (short j = (short) (p + start); j < end; j++) {
                    short jl = (short) (j + len);
                    short tv = mul(zeta, f[jl]);
                    f[jl] = sub(f[j], tv);
                    f[j] = add(f[j], tv);
                }
            }
        }
    }

    /** FIPS 203 Algorithm 10. */
    private void invNtt(short p) {
        short[] f = w;
        short[] z = zetas;
        short i = 127;
        for (short len = 2; len <= 128; len = (short) (len << 1)) {
            for (short start = 0; start < 256; start = (short) (start + (short) (2 * len))) {
                short zeta = z[i];
                i--;
                short end = (short) ((short) (p + start) + len);
                for (short j = (short) (p + start); j < end; j++) {
                    short jl = (short) (j + len);
                    short tv = f[j];
                    f[j] = add(tv, f[jl]);
                    f[jl] = mul(zeta, sub(f[jl], tv));
                }
            }
        }
        short end = (short) (p + 256);
        for (; p < end; p++) {
            f[p] = mul(f[p], (short) 3303);
        }
    }

    /** Polynomial c += a * b, all three in the NTT domain (FIPS 203 Algorithms 11 and 12). */
    private void baseMulAcc(short c, short a, short b) {
        short[] f = w;
        short[] g = gammas;
        for (short i = 0; i < 128; i++) {
            short o = (short) (2 * i);
            short a0 = f[(short) (a + o)];
            short a1 = f[(short) ((short) (a + o) + 1)];
            short b0 = f[(short) (b + o)];
            short b1 = f[(short) ((short) (b + o) + 1)];
            short x = add(mul(a0, b0), mul(mul(a1, b1), g[i]));
            f[(short) (c + o)] = add(f[(short) (c + o)], x);
            x = add(mul(a0, b1), mul(a1, b0));
            o = (short) ((short) (c + o) + 1);
            f[o] = add(f[o], x);
        }
    }

    // ---- sampling --------------------------------------------------------------

    /** FIPS 203 Algorithm 7: a uniform polynomial from SHAKE128(rho || b1 || b2). */
    private void sampleNtt(short p, byte[] rho, short rhoOff, byte b1, byte b2) {
        short[] f = w;
        byte[] tb = t;
        kc.init(Keccak.RATE_SHAKE128, Keccak.SUFFIX_SHAKE);
        kc.absorb(rho, rhoOff, (short) 32);
        kc.absorbByte(b1);
        kc.absorbByte(b2);
        short n = 0;
        while (n < 256) {
            kc.squeeze(tb, T_BUF, (short) 126);         // 42 groups of three bytes
            for (short o = T_BUF; o < (short) (T_BUF + 126) && n < 256; o = (short) (o + 3)) {
                short mid = (short) (tb[(short) (o + 1)] & 0xFF);
                short d1 = (short) ((short) (tb[o] & 0xFF) | (short) ((short) (mid & 0x0F) << 8));
                short d2 = (short) ((short) (mid >> 4)
                        | (short) ((short) (tb[(short) (o + 2)] & 0xFF) << 4));
                if (d1 < Q) {
                    f[(short) (p + n)] = d1;
                    n++;
                }
                if (d2 < Q && n < 256) {
                    f[(short) (p + n)] = d2;
                    n++;
                }
            }
        }
    }

    /** FIPS 203 Algorithm 8 with eta = 2, on SHAKE256(seed || nonce). */
    private void cbd2(short p, byte[] seed, short seedOff, byte nonce) {
        short[] f = w;
        byte[] tb = t;
        kc.init(Keccak.RATE_SHAKE256, Keccak.SUFFIX_SHAKE);
        kc.absorb(seed, seedOff, (short) 32);
        kc.absorbByte(nonce);
        kc.squeeze(tb, T_BUF, (short) 128);
        for (short i = 0; i < 128; i++) {
            short v = (short) (tb[(short) (T_BUF + i)] & 0xFF);
            short x = (short) ((short) (v & 1) + (short) ((short) (v >> 1) & 1));
            short y = (short) ((short) ((short) (v >> 2) & 1) + (short) ((short) (v >> 3) & 1));
            short o = (short) (p + (short) (2 * i));
            f[o] = sub(x, y);
            x = (short) ((short) ((short) (v >> 4) & 1) + (short) ((short) (v >> 5) & 1));
            y = (short) ((short) ((short) (v >> 6) & 1) + (short) ((short) (v >> 7) & 1));
            f[(short) (o + 1)] = sub(x, y);
        }
    }

    // ---- byte encoding ---------------------------------------------------------

    /**
     * ByteEncode_d of polynomial p, after Compress_d unless d is 12: 32 * d bytes.
     * With compare set, nothing is written; the bytes are compared with what is
     * at out[off] instead. Returns 0 if written, or if everything was equal.
     */
    private short pack(short p, short d, byte[] out, short off, boolean compare) {
        short[] f = w;
        short acc = 0;
        short bits = 0;
        short diff = 0;
        for (short n = 0; n < 256; n++) {
            short v = f[(short) (p + n)];
            if (d != 12) {
                v = compress(v, d);
            }
            acc = (short) (acc | (short) ((short) (v << bits) & 0xFF));
            v = (short) (v >> (short) (8 - bits));
            bits = (short) (bits + d);
            while (bits >= 8) {
                if (compare) {
                    diff = (short) (diff | (short) ((short) (acc ^ out[off]) & 0xFF));
                } else {
                    out[off] = (byte) acc;
                }
                off++;
                bits = (short) (bits - 8);
                acc = (short) (v & 0xFF);
                v = (short) (v >> 8);
            }
        }
        return diff;
    }

    /**
     * ByteDecode_d into polynomial p, followed by Decompress_d unless d is 12.
     * Returns 0, or 1 if d is 12 and a value was not below Q.
     */
    private short unpack(short p, short d, byte[] in, short off) {
        short[] f = w;
        short mask = (short) ((short) (1 << d) - 1);
        short acc = 0;
        short have = 0;
        short bad = 0;
        short nx = 0;
        for (short n = 0; n < 256; n++) {
            short v;
            if (have >= d) {
                v = (short) (acc & mask);
                acc = (short) (acc >> d);
                have = (short) (have - d);
            } else {
                v = acc;
                short got = have;
                while (got < d) {
                    nx = (short) (in[off] & 0xFF);
                    off++;
                    v = (short) (v | (short) (nx << got));
                    got = (short) (got + 8);
                }
                v = (short) (v & mask);
                have = (short) (got - d);
                acc = (short) (nx >> (short) (8 - have));
            }
            if (d != 12) {
                v = decompress(v, d);           // ciphertexts only: public values
            } else {
                bad = (short) (bad | (short) ((short) ((short) ((short) (Q - 1) - v) >> 15) & 1));
            }
            f[(short) (p + n)] = v;
        }
        return bad;
    }

    // ---- hashes ----------------------------------------------------------------

    /** H of FIPS 203: SHA3-256. */
    private void hashH(byte[] in, short off, short len, byte[] out, short outOff) {
        kc.init(Keccak.RATE_SHA3_256, Keccak.SUFFIX_SHA3);
        kc.absorb(in, off, len);
        kc.squeeze(out, outOff, (short) 32);
    }

    /**
     * Clears the work arrays and the Keccak state. After key generation,
     * encapsulation or decapsulation they hold values derived from the key,
     * the message or the shared secret. If a call is cut off, for example by
     * a card tear, they are not cleared here: transient arrays are cleared by
     * the card when the applet is deselected or the card is reset.
     */
    private void wipe() {
        short[] f = w;
        short len = keep ? POLY_WORK_KEEP_LEN : POLY_WORK_LEN;
        for (short i = 0; i < len; i++) {
            f[i] = 0;
        }
        Util.arrayFillNonAtomic(t, (short) 0, BYTE_WORK_LEN, (byte) 0);
        kc.wipe();
    }

    // ---- ML-KEM ----------------------------------------------------------------

    /**
     * ML-KEM.KeyGen_internal (FIPS 203 Algorithm 16).
     *
     * @param dz SEED_LEN random bytes: d, then z. Keep them as secret as the key.
     * @param ek receives EK_LEN bytes
     * @param dk receives DK_LEN bytes
     */
    public void keyGen(byte[] dz, short dzOff, byte[] ek, short ekOff, byte[] dk, short dkOff) {
        byte[] tb = t;
        kc.init(Keccak.RATE_SHA3_512, Keccak.SUFFIX_SHA3);
        kc.absorb(dz, dzOff, (short) 32);
        kc.absorbByte((byte) K);
        kc.squeeze(tb, T_K, (short) 64);                // rho at T_K, sigma at T_R
        short i;
        short j;
        for (j = 0; j < K; j++) {
            cbd2(PA, tb, T_R, (byte) j);
            ntt(PA);
            pack(PA, (short) 12, dk, (short) (dkOff + (short) (384 * j)), false);
        }
        for (i = 0; i < K; i++) {
            zero(PC);
            for (j = 0; j < K; j++) {
                sampleNtt(PA, tb, T_K, (byte) j, (byte) i);
                unpack(PB, (short) 12, dk, (short) (dkOff + (short) (384 * j)));
                baseMulAcc(PC, PA, PB);
            }
            cbd2(PA, tb, T_R, (byte) (short) (K + i));
            ntt(PA);
            addPoly(PC, PA);
            pack(PC, (short) 12, ek, (short) (ekOff + (short) (384 * i)), false);
        }
        Util.arrayCopyNonAtomic(tb, T_K, ek, (short) (ekOff + 1536), (short) 32);
        Util.arrayCopyNonAtomic(ek, ekOff, dk, (short) (dkOff + 1536), EK_LEN);
        hashH(ek, ekOff, EK_LEN, dk, (short) (dkOff + 3104));
        Util.arrayCopyNonAtomic(dz, (short) (dzOff + 32), dk, (short) (dkOff + 3136), (short) 32);
        wipe();
    }

    /**
     * The modulus check of FIPS 203 section 7.2 on an encapsulation key that
     * came from outside. Returns false for a key that must not be used.
     */
    public boolean checkEncapsKey(byte[] ek, short ekOff) {
        short bad = 0;
        for (short j = 0; j < K; j++) {
            bad = (short) (bad | unpack(PA, (short) 12, ek, (short) (ekOff + (short) (384 * j))));
        }
        return bad == 0;
    }

    /**
     * Where polynomial j of the vector of an encryption is, in the NTT domain:
     * kept since the start of encrypt, or else built now in PB.
     */
    private short vector(short j) {
        if (keep) {
            return (short) (PY + (short) (256 * j));
        }
        cbd2(PB, t, T_R, (byte) j);
        ntt(PB);
        return PB;
    }

    /**
     * K-PKE.Encrypt (FIPS 203 Algorithm 14) with the randomness at t[T_R].
     * With compare set, the result is compared with ct and nothing is written.
     * Returns 0 if written, or if everything was equal.
     */
    private short encrypt(byte[] ek, short ekOff, byte[] m, short mOff, byte[] ct, short ctOff,
            boolean compare) {
        short[] f = w;
        byte[] tb = t;
        short diff = 0;
        short i;
        short j;
        if (keep) {
            for (j = 0; j < K; j++) {
                short y = (short) (PY + (short) (256 * j));
                cbd2(y, tb, T_R, (byte) j);
                ntt(y);
            }
        }
        for (i = 0; i < K; i++) {
            zero(PC);
            for (j = 0; j < K; j++) {
                sampleNtt(PA, ek, (short) (ekOff + 1536), (byte) i, (byte) j);
                baseMulAcc(PC, PA, vector(j));
            }
            invNtt(PC);
            cbd2(PA, tb, T_R, (byte) (short) (K + i));
            addPoly(PC, PA);
            diff = (short) (diff
                    | pack(PC, (short) 11, ct, (short) (ctOff + (short) (352 * i)), compare));
        }
        zero(PC);
        for (j = 0; j < K; j++) {
            unpack(PA, (short) 12, ek, (short) (ekOff + (short) (384 * j)));
            baseMulAcc(PC, PA, vector(j));
        }
        invNtt(PC);
        cbd2(PA, tb, T_R, (byte) (short) (2 * K));
        addPoly(PC, PA);
        for (short n = 0; n < 256; n++) {
            short bit = (short) ((short) ((short) (m[(short) (mOff + (short) (n >> 3))] & 0xFF)
                    >> (short) (n & 7)) & 1);
            f[(short) (PC + n)] = add(f[(short) (PC + n)], (short) (1665 & (short) -bit));
        }
        diff = (short) (diff | pack(PC, (short) 5, ct, (short) (ctOff + 1408), compare));
        return diff;
    }

    /**
     * ML-KEM.Encaps_internal (FIPS 203 Algorithm 17). Call checkEncapsKey first
     * for a key that came from outside.
     *
     * @param m  MSG_LEN random bytes
     * @param ct receives CT_LEN bytes
     * @param ss receives SS_LEN bytes
     */
    public void encaps(byte[] ek, short ekOff, byte[] m, short mOff, byte[] ct, short ctOff,
            byte[] ss, short ssOff) {
        byte[] tb = t;
        hashH(ek, ekOff, EK_LEN, tb, T_M);
        kc.init(Keccak.RATE_SHA3_512, Keccak.SUFFIX_SHA3);
        kc.absorb(m, mOff, (short) 32);
        kc.absorb(tb, T_M, (short) 32);
        kc.squeeze(tb, T_K, (short) 64);                // K at T_K, r at T_R
        encrypt(ek, ekOff, m, mOff, ct, ctOff, false);
        Util.arrayCopyNonAtomic(tb, T_K, ss, ssOff, (short) 32);
        wipe();
    }

    /**
     * ML-KEM.Decaps_internal (FIPS 203 Algorithm 18). A ciphertext that was not
     * made for this key gives a secret that is useless to its sender; no error
     * is reported.
     *
     * @param ct CT_LEN bytes
     * @param ss receives SS_LEN bytes
     */
    public void decaps(byte[] dk, short dkOff, byte[] ct, short ctOff, byte[] ss, short ssOff) {
        short[] f = w;
        byte[] tb = t;
        short n;
        // K-PKE.Decrypt (Algorithm 15)
        zero(PC);
        for (short j = 0; j < K; j++) {
            unpack(PA, (short) 11, ct, (short) (ctOff + (short) (352 * j)));
            ntt(PA);
            unpack(PB, (short) 12, dk, (short) (dkOff + (short) (384 * j)));
            baseMulAcc(PC, PA, PB);
        }
        invNtt(PC);
        unpack(PA, (short) 5, ct, (short) (ctOff + 1408));
        Util.arrayFillNonAtomic(tb, T_M, (short) 32, (byte) 0);
        for (n = 0; n < 256; n++) {
            short x = sub(f[(short) (PA + n)], f[(short) (PC + n)]);
            short o = (short) (T_M + (short) (n >> 3));
            tb[o] = (byte) (tb[o] | (short) (compress(x, (short) 1) << (short) (n & 7)));
        }
        // (K', r') = G(m' || H(ek))
        kc.init(Keccak.RATE_SHA3_512, Keccak.SUFFIX_SHA3);
        kc.absorb(tb, T_M, (short) 32);
        kc.absorb(dk, (short) (dkOff + 3104), (short) 32);
        kc.squeeze(tb, T_K, (short) 64);
        // Kbar = J(z || c)
        kc.init(Keccak.RATE_SHAKE256, Keccak.SUFFIX_SHAKE);
        kc.absorb(dk, (short) (dkOff + 3136), (short) 32);
        kc.absorb(ct, ctOff, CT_LEN);
        kc.squeeze(tb, T_KBAR, (short) 32);
        // Encrypt m' again and compare with the ciphertext that came in.
        short diff = encrypt(dk, (short) (dkOff + 1536), tb, T_M, ct, ctOff, true);
        short mask = (short) ((short) -diff >> 15);     // 0 if equal, all ones if not
        for (n = 0; n < 32; n++) {
            ss[(short) (ssOff + n)] = (byte) ((short) (tb[(short) (T_K + n)] & (short) ~mask)
                    | (short) (tb[(short) (T_KBAR + n)] & mask));
        }
        wipe();
    }
}

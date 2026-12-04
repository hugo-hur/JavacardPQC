// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * Keccak (FIPS 202): SHA3-256, SHA3-512, SHAKE128 and SHAKE256 for Java Card.
 *
 * STATUS: compiles, and on a PC it gives the same output as model/keccak.py,
 * which agrees with a reference implementation (test/run_jvm_checks.sh).
 * The Java Card converter accepts it for a 3.0.5 card without 32-bit integers
 * (ant cap). It runs in the jCardSim simulator (test/run_sim_checks.sh).
 * Never run on a card.
 *
 * Only byte and short are used, so the code needs no 32-bit integer support.
 * A 64-bit lane is eight bytes, least significant byte first, which is also
 * the order in which message bytes enter the state.
 */
package com.kestosystems.javacard.pqc;

import javacard.framework.Util;

public final class Keccak {

    public static final short RATE_SHA3_256 = 136;
    public static final short RATE_SHA3_512 = 72;
    public static final short RATE_SHAKE128 = 168;
    public static final short RATE_SHAKE256 = 136;
    public static final byte SUFFIX_SHA3 = (byte) 0x06;
    public static final byte SUFFIX_SHAKE = (byte) 0x1F;

    /** Length of the work array the caller hands in. It should be transient. */
    public static final short WORK_LEN = 252;

    // Layout of the work array: the state, then scratch, then four counters.
    private static final short BC = 200;        // 40 bytes: five lanes
    private static final short LANE = 240;      // 8 bytes: one lane
    private static final short POS = 248;       // next byte of the rate part
    private static final short RATE = 249;
    private static final short SUFFIX = 250;
    private static final short SQUEEZING = 251;

    // Layout of the table of constants.
    private static final short PILN = 192;      // after the 24 round constants
    private static final short ROTC = 216;
    private static final short TAB_LEN = 240;

    private final byte[] st;
    private final byte[] tab;

    /**
     * Call at installation only: this allocates the table of constants.
     *
     * @param work WORK_LEN bytes, used by this object alone
     */
    public Keccak(byte[] work) {
        st = work;
        tab = new byte[TAB_LEN];

        // Round constants, from the LFSR of FIPS 202 section 3.2.5.
        short lfsr = 1;
        for (short rnd = 0; rnd < 24; rnd++) {
            for (short j = 0; j < 7; j++) {
                short bitpos = (short) ((short) (1 << j) - 1);
                if ((short) (lfsr & 1) != 0) {
                    short o = (short) ((short) (rnd * 8) + (short) (bitpos >> 3));
                    tab[o] = (byte) (tab[o] ^ (short) (1 << (short) (bitpos & 7)));
                }
                if ((short) (lfsr & 0x80) != 0) {
                    lfsr = (short) ((short) ((short) (lfsr << 1) ^ 0x71) & 0xFF);
                } else {
                    lfsr = (short) (lfsr << 1);
                }
            }
        }
        // Lane order and rotation amounts of the rho and pi steps.
        short x = 1;
        short y = 0;
        for (short t = 0; t < 24; t++) {
            short ny = (short) ((short) ((short) (2 * x) + (short) (3 * y)) % 5);
            x = y;
            y = ny;
            tab[(short) (PILN + t)] = (byte) (short) (x + (short) (5 * y));
            short tri = (short) ((short) ((short) (t + 1) * (short) (t + 2)) / 2);
            tab[(short) (ROTC + t)] = (byte) (short) (tri % 64);
        }
    }

    /** Starts a new hash. */
    public void init(short rate, byte suffix) {
        Util.arrayFillNonAtomic(st, (short) 0, (short) 200, (byte) 0);
        st[POS] = (byte) 0;
        st[RATE] = (byte) rate;
        st[SUFFIX] = suffix;
        st[SQUEEZING] = (byte) 0;
    }

    /**
     * Clears the whole work array: state, scratch and counters. Call init
     * before the next use.
     */
    public void wipe() {
        Util.arrayFillNonAtomic(st, (short) 0, WORK_LEN, (byte) 0);
    }

    /** Takes in more input. Not allowed after the first squeeze. */
    public void absorb(byte[] in, short off, short len) {
        byte[] s = st;
        short pos = (short) (s[POS] & 0xFF);
        short rate = (short) (s[RATE] & 0xFF);
        short end = (short) (off + len);
        for (; off < end; off++) {
            s[pos] = (byte) (s[pos] ^ in[off]);
            pos++;
            if (pos == rate) {
                permute();
                pos = 0;
            }
        }
        s[POS] = (byte) pos;
    }

    /** Takes in one byte. */
    public void absorbByte(byte b) {
        byte[] s = st;
        short pos = (short) (s[POS] & 0xFF);
        s[pos] = (byte) (s[pos] ^ b);
        pos++;
        if (pos == (short) (s[RATE] & 0xFF)) {
            permute();
            pos = 0;
        }
        s[POS] = (byte) pos;
    }

    /** Gives out the next len bytes of output. May be called again for more. */
    public void squeeze(byte[] out, short off, short len) {
        byte[] s = st;
        short pos = (short) (s[POS] & 0xFF);
        short rate = (short) (s[RATE] & 0xFF);
        if (s[SQUEEZING] == (byte) 0) {
            s[pos] = (byte) (s[pos] ^ s[SUFFIX]);
            short last = (short) (rate - 1);
            s[last] = (byte) (s[last] ^ (byte) 0x80);
            permute();
            pos = 0;
            s[SQUEEZING] = (byte) 1;
        }
        short end = (short) (off + len);
        for (; off < end; off++) {
            if (pos == rate) {
                permute();
                pos = 0;
            }
            out[off] = s[pos];
            pos++;
        }
        s[POS] = (byte) pos;
    }

    /** Keccak-f[1600] on the first 200 bytes of the work array. */
    private void permute() {
        byte[] s = st;
        byte[] tb = tab;
        short i;
        short x;
        short b;
        short o;
        short p1;
        short p2;
        short v1;
        short v2;
        for (short rnd = 0; rnd < 24; rnd++) {
            // theta
            for (i = 0; i < 40; i++) {
                s[(short) (BC + i)] = (byte) (s[i] ^ s[(short) (40 + i)] ^ s[(short) (80 + i)]
                        ^ s[(short) (120 + i)] ^ s[(short) (160 + i)]);
            }
            for (x = 0; x < 5; x++) {
                p1 = (short) (BC + (short) (8 * (short) ((short) (x + 4) % 5)));
                p2 = (short) (BC + (short) (8 * (short) ((short) (x + 1) % 5)));
                for (b = 0; b < 8; b++) {
                    v1 = (short) (s[(short) (p2 + b)] & 0xFF);
                    v2 = (short) (s[(short) (p2 + (short) ((short) (b + 7) & 7))] & 0xFF);
                    byte d = (byte) (s[(short) (p1 + b)] ^ (short) (v1 << 1) ^ (short) (v2 >> 7));
                    o = (short) ((short) (8 * x) + b);
                    for (i = 0; i < 5; i++) {
                        s[o] = (byte) (s[o] ^ d);
                        o += (short) 40;
                    }
                }
            }
            // rho and pi
            Util.arrayCopyNonAtomic(s, (short) 8, s, LANE, (short) 8);
            for (i = 0; i < 24; i++) {
                o = (short) (tb[(short) (PILN + i)] * 8);
                p1 = (short) (tb[(short) (ROTC + i)] >> 3);        // whole bytes
                p2 = (short) (tb[(short) (ROTC + i)] & 7);         // remaining bits
                x = (short) (8 - p2);
                Util.arrayCopyNonAtomic(s, o, s, BC, (short) 8);
                for (b = 0; b < 8; b++) {
                    v1 = (short) (s[(short) (LANE + b)] & 0xFF);
                    v2 = (short) (s[(short) (LANE + (short) ((short) (b + 7) & 7))] & 0xFF);
                    s[(short) (o + (short) ((short) (b + p1) & 7))] =
                            (byte) ((short) (v1 << p2) | (short) (v2 >> x));
                }
                Util.arrayCopyNonAtomic(s, BC, s, LANE, (short) 8);
            }
            // chi
            for (short row = 0; row < 200; row += (short) 40) {
                Util.arrayCopyNonAtomic(s, row, s, BC, (short) 40);
                for (x = 0; x < 5; x++) {
                    p1 = (short) (BC + (short) (8 * (short) ((short) (x + 1) % 5)));
                    p2 = (short) (BC + (short) (8 * (short) ((short) (x + 2) % 5)));
                    o = (short) (8 * x);
                    for (b = 0; b < 8; b++) {
                        s[(short) ((short) (row + o) + b)] = (byte) (s[(short) ((short) (BC + o) + b)]
                                ^ ((byte) ~s[(short) (p1 + b)] & s[(short) (p2 + b)]));
                    }
                }
            }
            // iota
            o = (short) (rnd * 8);
            for (b = 0; b < 8; b++) {
                s[b] = (byte) (s[b] ^ tb[(short) (o + b)]);
            }
        }
    }
}

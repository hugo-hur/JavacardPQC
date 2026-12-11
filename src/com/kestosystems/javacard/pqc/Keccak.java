// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * Keccak (FIPS 202): SHA3-256, SHA3-512, SHAKE128 and SHAKE256 for Java Card.
 *
 * STATUS: on a PC it gives the same output as model/keccak.py, which agrees
 * with a reference implementation (test/run_jvm_checks.sh), and the same in
 * the jCardSim simulator (test/run_sim_checks.sh). On an NXP J3R180 its
 * output was correct and one permutation took 0.24 s (2026-12-11).
 *
 * Needs a card with the optional 32-bit int type. The state is 200 bytes in
 * the caller's work array, a 64-bit lane being eight bytes, least significant
 * byte first, which is also the order in which message bytes enter the state.
 * permute() loads it into 50 int local variables, two per lane, runs the 24
 * rounds there and stores it back: Java Card 3.0.5 has no transient int
 * arrays. The body of permute() is written by gen/make_keccak_permute.py;
 * change that script, not the method.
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
    private final int[] rc;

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
        rc = new int[48];
        for (short r = 0; r < 48; r++) {
            short o = (short) (r * 4);
            rc[r] = (tab[o] & 0xFF) | ((tab[(short) (o + 1)] & 0xFF) << 8)
                    | ((tab[(short) (o + 2)] & 0xFF) << 16) | (tab[(short) (o + 3)] << 24);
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

    /**
     * Keccak-f[1600] on the first 200 bytes of the work array, on 32-bit
     * local variables. Written by gen/make_keccak_permute.py; do not edit by hand.
     */
    private void permute() {
        byte[] s = st;
        int[] k = rc;
        int a0l = (s[0] & 0xFF) | ((s[1] & 0xFF) << 8) | ((s[2] & 0xFF) << 16) | (s[3] << 24);
        int a0h = (s[4] & 0xFF) | ((s[5] & 0xFF) << 8) | ((s[6] & 0xFF) << 16) | (s[7] << 24);
        int a1l = (s[8] & 0xFF) | ((s[9] & 0xFF) << 8) | ((s[10] & 0xFF) << 16) | (s[11] << 24);
        int a1h = (s[12] & 0xFF) | ((s[13] & 0xFF) << 8) | ((s[14] & 0xFF) << 16) | (s[15] << 24);
        int a2l = (s[16] & 0xFF) | ((s[17] & 0xFF) << 8) | ((s[18] & 0xFF) << 16) | (s[19] << 24);
        int a2h = (s[20] & 0xFF) | ((s[21] & 0xFF) << 8) | ((s[22] & 0xFF) << 16) | (s[23] << 24);
        int a3l = (s[24] & 0xFF) | ((s[25] & 0xFF) << 8) | ((s[26] & 0xFF) << 16) | (s[27] << 24);
        int a3h = (s[28] & 0xFF) | ((s[29] & 0xFF) << 8) | ((s[30] & 0xFF) << 16) | (s[31] << 24);
        int a4l = (s[32] & 0xFF) | ((s[33] & 0xFF) << 8) | ((s[34] & 0xFF) << 16) | (s[35] << 24);
        int a4h = (s[36] & 0xFF) | ((s[37] & 0xFF) << 8) | ((s[38] & 0xFF) << 16) | (s[39] << 24);
        int a5l = (s[40] & 0xFF) | ((s[41] & 0xFF) << 8) | ((s[42] & 0xFF) << 16) | (s[43] << 24);
        int a5h = (s[44] & 0xFF) | ((s[45] & 0xFF) << 8) | ((s[46] & 0xFF) << 16) | (s[47] << 24);
        int a6l = (s[48] & 0xFF) | ((s[49] & 0xFF) << 8) | ((s[50] & 0xFF) << 16) | (s[51] << 24);
        int a6h = (s[52] & 0xFF) | ((s[53] & 0xFF) << 8) | ((s[54] & 0xFF) << 16) | (s[55] << 24);
        int a7l = (s[56] & 0xFF) | ((s[57] & 0xFF) << 8) | ((s[58] & 0xFF) << 16) | (s[59] << 24);
        int a7h = (s[60] & 0xFF) | ((s[61] & 0xFF) << 8) | ((s[62] & 0xFF) << 16) | (s[63] << 24);
        int a8l = (s[64] & 0xFF) | ((s[65] & 0xFF) << 8) | ((s[66] & 0xFF) << 16) | (s[67] << 24);
        int a8h = (s[68] & 0xFF) | ((s[69] & 0xFF) << 8) | ((s[70] & 0xFF) << 16) | (s[71] << 24);
        int a9l = (s[72] & 0xFF) | ((s[73] & 0xFF) << 8) | ((s[74] & 0xFF) << 16) | (s[75] << 24);
        int a9h = (s[76] & 0xFF) | ((s[77] & 0xFF) << 8) | ((s[78] & 0xFF) << 16) | (s[79] << 24);
        int a10l = (s[80] & 0xFF) | ((s[81] & 0xFF) << 8) | ((s[82] & 0xFF) << 16) | (s[83] << 24);
        int a10h = (s[84] & 0xFF) | ((s[85] & 0xFF) << 8) | ((s[86] & 0xFF) << 16) | (s[87] << 24);
        int a11l = (s[88] & 0xFF) | ((s[89] & 0xFF) << 8) | ((s[90] & 0xFF) << 16) | (s[91] << 24);
        int a11h = (s[92] & 0xFF) | ((s[93] & 0xFF) << 8) | ((s[94] & 0xFF) << 16) | (s[95] << 24);
        int a12l = (s[96] & 0xFF) | ((s[97] & 0xFF) << 8) | ((s[98] & 0xFF) << 16) | (s[99] << 24);
        int a12h = (s[100] & 0xFF) | ((s[101] & 0xFF) << 8) | ((s[102] & 0xFF) << 16) | (s[103] << 24);
        int a13l = (s[104] & 0xFF) | ((s[105] & 0xFF) << 8) | ((s[106] & 0xFF) << 16) | (s[107] << 24);
        int a13h = (s[108] & 0xFF) | ((s[109] & 0xFF) << 8) | ((s[110] & 0xFF) << 16) | (s[111] << 24);
        int a14l = (s[112] & 0xFF) | ((s[113] & 0xFF) << 8) | ((s[114] & 0xFF) << 16) | (s[115] << 24);
        int a14h = (s[116] & 0xFF) | ((s[117] & 0xFF) << 8) | ((s[118] & 0xFF) << 16) | (s[119] << 24);
        int a15l = (s[120] & 0xFF) | ((s[121] & 0xFF) << 8) | ((s[122] & 0xFF) << 16) | (s[123] << 24);
        int a15h = (s[124] & 0xFF) | ((s[125] & 0xFF) << 8) | ((s[126] & 0xFF) << 16) | (s[127] << 24);
        int a16l = (s[128] & 0xFF) | ((s[129] & 0xFF) << 8) | ((s[130] & 0xFF) << 16) | (s[131] << 24);
        int a16h = (s[132] & 0xFF) | ((s[133] & 0xFF) << 8) | ((s[134] & 0xFF) << 16) | (s[135] << 24);
        int a17l = (s[136] & 0xFF) | ((s[137] & 0xFF) << 8) | ((s[138] & 0xFF) << 16) | (s[139] << 24);
        int a17h = (s[140] & 0xFF) | ((s[141] & 0xFF) << 8) | ((s[142] & 0xFF) << 16) | (s[143] << 24);
        int a18l = (s[144] & 0xFF) | ((s[145] & 0xFF) << 8) | ((s[146] & 0xFF) << 16) | (s[147] << 24);
        int a18h = (s[148] & 0xFF) | ((s[149] & 0xFF) << 8) | ((s[150] & 0xFF) << 16) | (s[151] << 24);
        int a19l = (s[152] & 0xFF) | ((s[153] & 0xFF) << 8) | ((s[154] & 0xFF) << 16) | (s[155] << 24);
        int a19h = (s[156] & 0xFF) | ((s[157] & 0xFF) << 8) | ((s[158] & 0xFF) << 16) | (s[159] << 24);
        int a20l = (s[160] & 0xFF) | ((s[161] & 0xFF) << 8) | ((s[162] & 0xFF) << 16) | (s[163] << 24);
        int a20h = (s[164] & 0xFF) | ((s[165] & 0xFF) << 8) | ((s[166] & 0xFF) << 16) | (s[167] << 24);
        int a21l = (s[168] & 0xFF) | ((s[169] & 0xFF) << 8) | ((s[170] & 0xFF) << 16) | (s[171] << 24);
        int a21h = (s[172] & 0xFF) | ((s[173] & 0xFF) << 8) | ((s[174] & 0xFF) << 16) | (s[175] << 24);
        int a22l = (s[176] & 0xFF) | ((s[177] & 0xFF) << 8) | ((s[178] & 0xFF) << 16) | (s[179] << 24);
        int a22h = (s[180] & 0xFF) | ((s[181] & 0xFF) << 8) | ((s[182] & 0xFF) << 16) | (s[183] << 24);
        int a23l = (s[184] & 0xFF) | ((s[185] & 0xFF) << 8) | ((s[186] & 0xFF) << 16) | (s[187] << 24);
        int a23h = (s[188] & 0xFF) | ((s[189] & 0xFF) << 8) | ((s[190] & 0xFF) << 16) | (s[191] << 24);
        int a24l = (s[192] & 0xFF) | ((s[193] & 0xFF) << 8) | ((s[194] & 0xFF) << 16) | (s[195] << 24);
        int a24h = (s[196] & 0xFF) | ((s[197] & 0xFF) << 8) | ((s[198] & 0xFF) << 16) | (s[199] << 24);
        int c0l, c0h, c1l, c1h, c2l, c2h, c3l, c3h, c4l, c4h, dl, dh, tl, th, ul, uh;
        for (short rnd = 0; rnd < (short) 48; rnd += (short) 2) {
            c0l = a0l ^ a5l ^ a10l ^ a15l ^ a20l;
            c0h = a0h ^ a5h ^ a10h ^ a15h ^ a20h;
            c1l = a1l ^ a6l ^ a11l ^ a16l ^ a21l;
            c1h = a1h ^ a6h ^ a11h ^ a16h ^ a21h;
            c2l = a2l ^ a7l ^ a12l ^ a17l ^ a22l;
            c2h = a2h ^ a7h ^ a12h ^ a17h ^ a22h;
            c3l = a3l ^ a8l ^ a13l ^ a18l ^ a23l;
            c3h = a3h ^ a8h ^ a13h ^ a18h ^ a23h;
            c4l = a4l ^ a9l ^ a14l ^ a19l ^ a24l;
            c4h = a4h ^ a9h ^ a14h ^ a19h ^ a24h;
            dl = c4l ^ ((c1l << 1) | (c1h >>> 31));
            dh = c4h ^ ((c1h << 1) | (c1l >>> 31));
            a0l ^= dl;
            a0h ^= dh;
            a5l ^= dl;
            a5h ^= dh;
            a10l ^= dl;
            a10h ^= dh;
            a15l ^= dl;
            a15h ^= dh;
            a20l ^= dl;
            a20h ^= dh;
            dl = c0l ^ ((c2l << 1) | (c2h >>> 31));
            dh = c0h ^ ((c2h << 1) | (c2l >>> 31));
            a1l ^= dl;
            a1h ^= dh;
            a6l ^= dl;
            a6h ^= dh;
            a11l ^= dl;
            a11h ^= dh;
            a16l ^= dl;
            a16h ^= dh;
            a21l ^= dl;
            a21h ^= dh;
            dl = c1l ^ ((c3l << 1) | (c3h >>> 31));
            dh = c1h ^ ((c3h << 1) | (c3l >>> 31));
            a2l ^= dl;
            a2h ^= dh;
            a7l ^= dl;
            a7h ^= dh;
            a12l ^= dl;
            a12h ^= dh;
            a17l ^= dl;
            a17h ^= dh;
            a22l ^= dl;
            a22h ^= dh;
            dl = c2l ^ ((c4l << 1) | (c4h >>> 31));
            dh = c2h ^ ((c4h << 1) | (c4l >>> 31));
            a3l ^= dl;
            a3h ^= dh;
            a8l ^= dl;
            a8h ^= dh;
            a13l ^= dl;
            a13h ^= dh;
            a18l ^= dl;
            a18h ^= dh;
            a23l ^= dl;
            a23h ^= dh;
            dl = c3l ^ ((c0l << 1) | (c0h >>> 31));
            dh = c3h ^ ((c0h << 1) | (c0l >>> 31));
            a4l ^= dl;
            a4h ^= dh;
            a9l ^= dl;
            a9h ^= dh;
            a14l ^= dl;
            a14h ^= dh;
            a19l ^= dl;
            a19h ^= dh;
            a24l ^= dl;
            a24h ^= dh;
            tl = a1l;
            th = a1h;
            ul = a10l;
            uh = a10h;
            a10l = (tl << 1) | (th >>> 31);
            a10h = (th << 1) | (tl >>> 31);
            tl = ul;
            th = uh;
            ul = a7l;
            uh = a7h;
            a7l = (tl << 3) | (th >>> 29);
            a7h = (th << 3) | (tl >>> 29);
            tl = ul;
            th = uh;
            ul = a11l;
            uh = a11h;
            a11l = (tl << 6) | (th >>> 26);
            a11h = (th << 6) | (tl >>> 26);
            tl = ul;
            th = uh;
            ul = a17l;
            uh = a17h;
            a17l = (tl << 10) | (th >>> 22);
            a17h = (th << 10) | (tl >>> 22);
            tl = ul;
            th = uh;
            ul = a18l;
            uh = a18h;
            a18l = (tl << 15) | (th >>> 17);
            a18h = (th << 15) | (tl >>> 17);
            tl = ul;
            th = uh;
            ul = a3l;
            uh = a3h;
            a3l = (tl << 21) | (th >>> 11);
            a3h = (th << 21) | (tl >>> 11);
            tl = ul;
            th = uh;
            ul = a5l;
            uh = a5h;
            a5l = (tl << 28) | (th >>> 4);
            a5h = (th << 28) | (tl >>> 4);
            tl = ul;
            th = uh;
            ul = a16l;
            uh = a16h;
            a16l = (th << 4) | (tl >>> 28);
            a16h = (tl << 4) | (th >>> 28);
            tl = ul;
            th = uh;
            ul = a8l;
            uh = a8h;
            a8l = (th << 13) | (tl >>> 19);
            a8h = (tl << 13) | (th >>> 19);
            tl = ul;
            th = uh;
            ul = a21l;
            uh = a21h;
            a21l = (th << 23) | (tl >>> 9);
            a21h = (tl << 23) | (th >>> 9);
            tl = ul;
            th = uh;
            ul = a24l;
            uh = a24h;
            a24l = (tl << 2) | (th >>> 30);
            a24h = (th << 2) | (tl >>> 30);
            tl = ul;
            th = uh;
            ul = a4l;
            uh = a4h;
            a4l = (tl << 14) | (th >>> 18);
            a4h = (th << 14) | (tl >>> 18);
            tl = ul;
            th = uh;
            ul = a15l;
            uh = a15h;
            a15l = (tl << 27) | (th >>> 5);
            a15h = (th << 27) | (tl >>> 5);
            tl = ul;
            th = uh;
            ul = a23l;
            uh = a23h;
            a23l = (th << 9) | (tl >>> 23);
            a23h = (tl << 9) | (th >>> 23);
            tl = ul;
            th = uh;
            ul = a19l;
            uh = a19h;
            a19l = (th << 24) | (tl >>> 8);
            a19h = (tl << 24) | (th >>> 8);
            tl = ul;
            th = uh;
            ul = a13l;
            uh = a13h;
            a13l = (tl << 8) | (th >>> 24);
            a13h = (th << 8) | (tl >>> 24);
            tl = ul;
            th = uh;
            ul = a12l;
            uh = a12h;
            a12l = (tl << 25) | (th >>> 7);
            a12h = (th << 25) | (tl >>> 7);
            tl = ul;
            th = uh;
            ul = a2l;
            uh = a2h;
            a2l = (th << 11) | (tl >>> 21);
            a2h = (tl << 11) | (th >>> 21);
            tl = ul;
            th = uh;
            ul = a20l;
            uh = a20h;
            a20l = (th << 30) | (tl >>> 2);
            a20h = (tl << 30) | (th >>> 2);
            tl = ul;
            th = uh;
            ul = a14l;
            uh = a14h;
            a14l = (tl << 18) | (th >>> 14);
            a14h = (th << 18) | (tl >>> 14);
            tl = ul;
            th = uh;
            ul = a22l;
            uh = a22h;
            a22l = (th << 7) | (tl >>> 25);
            a22h = (tl << 7) | (th >>> 25);
            tl = ul;
            th = uh;
            ul = a9l;
            uh = a9h;
            a9l = (th << 29) | (tl >>> 3);
            a9h = (tl << 29) | (th >>> 3);
            tl = ul;
            th = uh;
            ul = a6l;
            uh = a6h;
            a6l = (tl << 20) | (th >>> 12);
            a6h = (th << 20) | (tl >>> 12);
            tl = ul;
            th = uh;
            ul = a1l;
            uh = a1h;
            a1l = (th << 12) | (tl >>> 20);
            a1h = (tl << 12) | (th >>> 20);
            tl = ul;
            th = uh;
            c0l = a0l;
            c0h = a0h;
            c1l = a1l;
            c1h = a1h;
            c2l = a2l;
            c2h = a2h;
            c3l = a3l;
            c3h = a3h;
            c4l = a4l;
            c4h = a4h;
            a0l = c0l ^ (~c1l & c2l);
            a0h = c0h ^ (~c1h & c2h);
            a1l = c1l ^ (~c2l & c3l);
            a1h = c1h ^ (~c2h & c3h);
            a2l = c2l ^ (~c3l & c4l);
            a2h = c2h ^ (~c3h & c4h);
            a3l = c3l ^ (~c4l & c0l);
            a3h = c3h ^ (~c4h & c0h);
            a4l = c4l ^ (~c0l & c1l);
            a4h = c4h ^ (~c0h & c1h);
            c0l = a5l;
            c0h = a5h;
            c1l = a6l;
            c1h = a6h;
            c2l = a7l;
            c2h = a7h;
            c3l = a8l;
            c3h = a8h;
            c4l = a9l;
            c4h = a9h;
            a5l = c0l ^ (~c1l & c2l);
            a5h = c0h ^ (~c1h & c2h);
            a6l = c1l ^ (~c2l & c3l);
            a6h = c1h ^ (~c2h & c3h);
            a7l = c2l ^ (~c3l & c4l);
            a7h = c2h ^ (~c3h & c4h);
            a8l = c3l ^ (~c4l & c0l);
            a8h = c3h ^ (~c4h & c0h);
            a9l = c4l ^ (~c0l & c1l);
            a9h = c4h ^ (~c0h & c1h);
            c0l = a10l;
            c0h = a10h;
            c1l = a11l;
            c1h = a11h;
            c2l = a12l;
            c2h = a12h;
            c3l = a13l;
            c3h = a13h;
            c4l = a14l;
            c4h = a14h;
            a10l = c0l ^ (~c1l & c2l);
            a10h = c0h ^ (~c1h & c2h);
            a11l = c1l ^ (~c2l & c3l);
            a11h = c1h ^ (~c2h & c3h);
            a12l = c2l ^ (~c3l & c4l);
            a12h = c2h ^ (~c3h & c4h);
            a13l = c3l ^ (~c4l & c0l);
            a13h = c3h ^ (~c4h & c0h);
            a14l = c4l ^ (~c0l & c1l);
            a14h = c4h ^ (~c0h & c1h);
            c0l = a15l;
            c0h = a15h;
            c1l = a16l;
            c1h = a16h;
            c2l = a17l;
            c2h = a17h;
            c3l = a18l;
            c3h = a18h;
            c4l = a19l;
            c4h = a19h;
            a15l = c0l ^ (~c1l & c2l);
            a15h = c0h ^ (~c1h & c2h);
            a16l = c1l ^ (~c2l & c3l);
            a16h = c1h ^ (~c2h & c3h);
            a17l = c2l ^ (~c3l & c4l);
            a17h = c2h ^ (~c3h & c4h);
            a18l = c3l ^ (~c4l & c0l);
            a18h = c3h ^ (~c4h & c0h);
            a19l = c4l ^ (~c0l & c1l);
            a19h = c4h ^ (~c0h & c1h);
            c0l = a20l;
            c0h = a20h;
            c1l = a21l;
            c1h = a21h;
            c2l = a22l;
            c2h = a22h;
            c3l = a23l;
            c3h = a23h;
            c4l = a24l;
            c4h = a24h;
            a20l = c0l ^ (~c1l & c2l);
            a20h = c0h ^ (~c1h & c2h);
            a21l = c1l ^ (~c2l & c3l);
            a21h = c1h ^ (~c2h & c3h);
            a22l = c2l ^ (~c3l & c4l);
            a22h = c2h ^ (~c3h & c4h);
            a23l = c3l ^ (~c4l & c0l);
            a23h = c3h ^ (~c4h & c0h);
            a24l = c4l ^ (~c0l & c1l);
            a24h = c4h ^ (~c0h & c1h);
            a0l ^= k[rnd];
            a0h ^= k[(short) (rnd + 1)];
        }
        s[0] = (byte) (a0l);
        s[1] = (byte) (a0l >> 8);
        s[2] = (byte) (a0l >> 16);
        s[3] = (byte) (a0l >> 24);
        s[4] = (byte) (a0h);
        s[5] = (byte) (a0h >> 8);
        s[6] = (byte) (a0h >> 16);
        s[7] = (byte) (a0h >> 24);
        s[8] = (byte) (a1l);
        s[9] = (byte) (a1l >> 8);
        s[10] = (byte) (a1l >> 16);
        s[11] = (byte) (a1l >> 24);
        s[12] = (byte) (a1h);
        s[13] = (byte) (a1h >> 8);
        s[14] = (byte) (a1h >> 16);
        s[15] = (byte) (a1h >> 24);
        s[16] = (byte) (a2l);
        s[17] = (byte) (a2l >> 8);
        s[18] = (byte) (a2l >> 16);
        s[19] = (byte) (a2l >> 24);
        s[20] = (byte) (a2h);
        s[21] = (byte) (a2h >> 8);
        s[22] = (byte) (a2h >> 16);
        s[23] = (byte) (a2h >> 24);
        s[24] = (byte) (a3l);
        s[25] = (byte) (a3l >> 8);
        s[26] = (byte) (a3l >> 16);
        s[27] = (byte) (a3l >> 24);
        s[28] = (byte) (a3h);
        s[29] = (byte) (a3h >> 8);
        s[30] = (byte) (a3h >> 16);
        s[31] = (byte) (a3h >> 24);
        s[32] = (byte) (a4l);
        s[33] = (byte) (a4l >> 8);
        s[34] = (byte) (a4l >> 16);
        s[35] = (byte) (a4l >> 24);
        s[36] = (byte) (a4h);
        s[37] = (byte) (a4h >> 8);
        s[38] = (byte) (a4h >> 16);
        s[39] = (byte) (a4h >> 24);
        s[40] = (byte) (a5l);
        s[41] = (byte) (a5l >> 8);
        s[42] = (byte) (a5l >> 16);
        s[43] = (byte) (a5l >> 24);
        s[44] = (byte) (a5h);
        s[45] = (byte) (a5h >> 8);
        s[46] = (byte) (a5h >> 16);
        s[47] = (byte) (a5h >> 24);
        s[48] = (byte) (a6l);
        s[49] = (byte) (a6l >> 8);
        s[50] = (byte) (a6l >> 16);
        s[51] = (byte) (a6l >> 24);
        s[52] = (byte) (a6h);
        s[53] = (byte) (a6h >> 8);
        s[54] = (byte) (a6h >> 16);
        s[55] = (byte) (a6h >> 24);
        s[56] = (byte) (a7l);
        s[57] = (byte) (a7l >> 8);
        s[58] = (byte) (a7l >> 16);
        s[59] = (byte) (a7l >> 24);
        s[60] = (byte) (a7h);
        s[61] = (byte) (a7h >> 8);
        s[62] = (byte) (a7h >> 16);
        s[63] = (byte) (a7h >> 24);
        s[64] = (byte) (a8l);
        s[65] = (byte) (a8l >> 8);
        s[66] = (byte) (a8l >> 16);
        s[67] = (byte) (a8l >> 24);
        s[68] = (byte) (a8h);
        s[69] = (byte) (a8h >> 8);
        s[70] = (byte) (a8h >> 16);
        s[71] = (byte) (a8h >> 24);
        s[72] = (byte) (a9l);
        s[73] = (byte) (a9l >> 8);
        s[74] = (byte) (a9l >> 16);
        s[75] = (byte) (a9l >> 24);
        s[76] = (byte) (a9h);
        s[77] = (byte) (a9h >> 8);
        s[78] = (byte) (a9h >> 16);
        s[79] = (byte) (a9h >> 24);
        s[80] = (byte) (a10l);
        s[81] = (byte) (a10l >> 8);
        s[82] = (byte) (a10l >> 16);
        s[83] = (byte) (a10l >> 24);
        s[84] = (byte) (a10h);
        s[85] = (byte) (a10h >> 8);
        s[86] = (byte) (a10h >> 16);
        s[87] = (byte) (a10h >> 24);
        s[88] = (byte) (a11l);
        s[89] = (byte) (a11l >> 8);
        s[90] = (byte) (a11l >> 16);
        s[91] = (byte) (a11l >> 24);
        s[92] = (byte) (a11h);
        s[93] = (byte) (a11h >> 8);
        s[94] = (byte) (a11h >> 16);
        s[95] = (byte) (a11h >> 24);
        s[96] = (byte) (a12l);
        s[97] = (byte) (a12l >> 8);
        s[98] = (byte) (a12l >> 16);
        s[99] = (byte) (a12l >> 24);
        s[100] = (byte) (a12h);
        s[101] = (byte) (a12h >> 8);
        s[102] = (byte) (a12h >> 16);
        s[103] = (byte) (a12h >> 24);
        s[104] = (byte) (a13l);
        s[105] = (byte) (a13l >> 8);
        s[106] = (byte) (a13l >> 16);
        s[107] = (byte) (a13l >> 24);
        s[108] = (byte) (a13h);
        s[109] = (byte) (a13h >> 8);
        s[110] = (byte) (a13h >> 16);
        s[111] = (byte) (a13h >> 24);
        s[112] = (byte) (a14l);
        s[113] = (byte) (a14l >> 8);
        s[114] = (byte) (a14l >> 16);
        s[115] = (byte) (a14l >> 24);
        s[116] = (byte) (a14h);
        s[117] = (byte) (a14h >> 8);
        s[118] = (byte) (a14h >> 16);
        s[119] = (byte) (a14h >> 24);
        s[120] = (byte) (a15l);
        s[121] = (byte) (a15l >> 8);
        s[122] = (byte) (a15l >> 16);
        s[123] = (byte) (a15l >> 24);
        s[124] = (byte) (a15h);
        s[125] = (byte) (a15h >> 8);
        s[126] = (byte) (a15h >> 16);
        s[127] = (byte) (a15h >> 24);
        s[128] = (byte) (a16l);
        s[129] = (byte) (a16l >> 8);
        s[130] = (byte) (a16l >> 16);
        s[131] = (byte) (a16l >> 24);
        s[132] = (byte) (a16h);
        s[133] = (byte) (a16h >> 8);
        s[134] = (byte) (a16h >> 16);
        s[135] = (byte) (a16h >> 24);
        s[136] = (byte) (a17l);
        s[137] = (byte) (a17l >> 8);
        s[138] = (byte) (a17l >> 16);
        s[139] = (byte) (a17l >> 24);
        s[140] = (byte) (a17h);
        s[141] = (byte) (a17h >> 8);
        s[142] = (byte) (a17h >> 16);
        s[143] = (byte) (a17h >> 24);
        s[144] = (byte) (a18l);
        s[145] = (byte) (a18l >> 8);
        s[146] = (byte) (a18l >> 16);
        s[147] = (byte) (a18l >> 24);
        s[148] = (byte) (a18h);
        s[149] = (byte) (a18h >> 8);
        s[150] = (byte) (a18h >> 16);
        s[151] = (byte) (a18h >> 24);
        s[152] = (byte) (a19l);
        s[153] = (byte) (a19l >> 8);
        s[154] = (byte) (a19l >> 16);
        s[155] = (byte) (a19l >> 24);
        s[156] = (byte) (a19h);
        s[157] = (byte) (a19h >> 8);
        s[158] = (byte) (a19h >> 16);
        s[159] = (byte) (a19h >> 24);
        s[160] = (byte) (a20l);
        s[161] = (byte) (a20l >> 8);
        s[162] = (byte) (a20l >> 16);
        s[163] = (byte) (a20l >> 24);
        s[164] = (byte) (a20h);
        s[165] = (byte) (a20h >> 8);
        s[166] = (byte) (a20h >> 16);
        s[167] = (byte) (a20h >> 24);
        s[168] = (byte) (a21l);
        s[169] = (byte) (a21l >> 8);
        s[170] = (byte) (a21l >> 16);
        s[171] = (byte) (a21l >> 24);
        s[172] = (byte) (a21h);
        s[173] = (byte) (a21h >> 8);
        s[174] = (byte) (a21h >> 16);
        s[175] = (byte) (a21h >> 24);
        s[176] = (byte) (a22l);
        s[177] = (byte) (a22l >> 8);
        s[178] = (byte) (a22l >> 16);
        s[179] = (byte) (a22l >> 24);
        s[180] = (byte) (a22h);
        s[181] = (byte) (a22h >> 8);
        s[182] = (byte) (a22h >> 16);
        s[183] = (byte) (a22h >> 24);
        s[184] = (byte) (a23l);
        s[185] = (byte) (a23l >> 8);
        s[186] = (byte) (a23l >> 16);
        s[187] = (byte) (a23l >> 24);
        s[188] = (byte) (a23h);
        s[189] = (byte) (a23h >> 8);
        s[190] = (byte) (a23h >> 16);
        s[191] = (byte) (a23h >> 24);
        s[192] = (byte) (a24l);
        s[193] = (byte) (a24l >> 8);
        s[194] = (byte) (a24l >> 16);
        s[195] = (byte) (a24l >> 24);
        s[196] = (byte) (a24h);
        s[197] = (byte) (a24h >> 8);
        s[198] = (byte) (a24h >> 16);
        s[199] = (byte) (a24h >> 24);
    }
}

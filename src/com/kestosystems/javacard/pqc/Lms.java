// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * LMS signatures (RFC 8554, NIST SP 800-208) for Java Card: key generation and
 * signing with one tree, on the card's own SHA-256. Verification is not here;
 * it runs off the card.
 *
 * STATUS: compiles, and on a PC it gives the same keys and signatures as
 * model/lms.py (test/run_jvm_checks.sh), whose public key equals RFC 8554 Test
 * Case 2 and whose signatures pass a separate verifier. On the PC the SHA-256
 * is the PC's, not a card's. It runs in the jCardSim simulator
 * (test/run_sim_checks.sh). On an NXP J3R180 (height 5, W4, 2026-12-11) the
 * public key equalled the model's and signatures verified; a key step took
 * 5.84 s and a signature 4.8 s, nearly all of it the card's SHA-256 calls
 * (about 2.7 ms each). This class needs no int; the library as a whole does.
 *
 * THE CALLER OWNS THE SIGNATURE NUMBER. A number q that signs two different
 * messages gives the private key away. This class keeps no counter and starts
 * no transaction: the caller records the next number, together with its own
 * state, before a signature leaves the card.
 *
 * Private key: a 32-byte seed and a 16-byte identifier I, both random and kept
 * by the caller. The one-time keys are derived from the seed as in RFC 8554
 * Appendix A. The randomizer C of a signature is derived from the seed too
 * (with index 0xFFFD), so signing the same message with the same number twice
 * gives the same signature.
 *
 * Stored tree: only the nodes above the leaves, node r at 32 * (r - 1). For a
 * tree of height 10 that is 32736 bytes, which fits one Java Card array. The
 * leaf next to the signing leaf is computed again for every signature, which
 * makes signing about three times as much work as it would be with the leaves
 * stored.
 */
package com.kestosystems.javacard.pqc;

import javacard.framework.Util;
import javacard.security.CryptoException;
import javacard.security.MessageDigest;

public final class Lms {

    public static final byte HEIGHT_5 = (byte) 5;       // LMS_SHA256_M32_H5: 32 signatures
    public static final byte HEIGHT_10 = (byte) 10;     // LMS_SHA256_M32_H10: 1024 signatures
    public static final byte W4 = (byte) 4;             // LMOTS_SHA256_N32_W4
    public static final byte W8 = (byte) 8;             // LMOTS_SHA256_N32_W8

    public static final short SEED_LEN = 32;
    public static final short ID_LEN = 16;
    public static final short PUBLIC_KEY_LEN = 56;
    /** Length of the work array the caller hands in. It should be transient. */
    public static final short WORK_LEN = 121;

    private static final short D_PBLC = (short) 0x8080;
    private static final short D_MESG = (short) 0x8181;
    private static final short D_LEAF = (short) 0x8282;
    private static final short D_INTR = (short) 0x8383;
    private static final short I_RANDOMIZER = (short) 0xFFFD;

    // Layout of the work array. The first HB_LEN bytes are one hash input:
    // I || u32str(q) || u16str(i) || u8str(j) || 32 bytes.
    private static final short W_I = 0;
    private static final short W_Q = 16;
    private static final short W_IDX = 20;
    private static final short W_J = 22;
    private static final short W_TMP = 23;
    private static final short HB_LEN = 55;
    private static final short W_MSG = 55;      // message hash Q, or a leaf
    private static final short W_CKSM = 87;     // checksum, directly after Q
    private static final short W_K = 89;        // one-time public key

    private final MessageDigest md1;
    private final MessageDigest md2;
    private final byte[] wk;
    private final short h;
    private final short w;
    private final short p;      // number of chains
    private final short u;      // digits of the message hash
    private final short ls;     // left shift of the checksum
    private final byte lmsType;
    private final byte otsType;

    /**
     * Call at installation only: this allocates two SHA-256 objects.
     *
     * @param height     HEIGHT_5 or HEIGHT_10
     * @param winternitz W4 or W8
     * @param work       WORK_LEN bytes, used by this object alone
     */
    public Lms(byte height, byte winternitz, byte[] work) {
        if ((height != HEIGHT_5 && height != HEIGHT_10) || (winternitz != W4 && winternitz != W8)) {
            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        }
        md1 = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        md2 = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        wk = work;
        h = height;
        w = winternitz;
        lmsType = (height == HEIGHT_5) ? (byte) 5 : (byte) 6;
        if (winternitz == W4) {
            otsType = (byte) 3;
            p = 67;
            u = 64;
            ls = 4;
        } else {
            otsType = (byte) 4;
            p = 34;
            u = 32;
            ls = 0;
        }
    }

    /** Bytes of the stored tree: 992 for height 5, 32736 for height 10. */
    public short treeLength() {
        return (short) (32 * (short) ((short) (1 << h) - 1));
    }

    /** Bytes of a signature: 2508 for height 10 with W4. */
    public short signatureLength() {
        return (short) ((short) (12 + (short) (32 * (short) (p + 1))) + (short) (32 * h));
    }

    /** Number of signatures the key can make. */
    public short capacity() {
        return (short) (1 << h);
    }

    // ---- pieces ----------------------------------------------------------------

    /** Sets I, a 32-bit number and a 16-bit index at the start of the work array. */
    private void header(byte[] id, short idOff, short number, short idx) {
        byte[] b = wk;
        Util.arrayCopyNonAtomic(id, idOff, b, W_I, ID_LEN);
        b[W_Q] = (byte) 0;
        b[(short) (W_Q + 1)] = (byte) 0;
        Util.setShort(b, (short) (W_Q + 2), number);
        Util.setShort(b, W_IDX, idx);
    }

    /** work[W_TMP..] = H(I || q || idx || 0xff || SEED). I and q are in place. */
    private void secret(byte[] seed, short seedOff, short idx) {
        byte[] b = wk;
        Util.setShort(b, W_IDX, idx);
        b[W_J] = (byte) 0xFF;
        Util.arrayCopyNonAtomic(seed, seedOff, b, W_TMP, SEED_LEN);
        md1.doFinal(b, (short) 0, HB_LEN, b, W_TMP);
    }

    /** Steps start to end - 1 of the hash chain on work[W_TMP..]. */
    private void chain(short start, short end) {
        byte[] b = wk;
        for (short j = start; j < end; j++) {
            b[W_J] = (byte) j;
            md1.doFinal(b, (short) 0, HB_LEN, b, W_TMP);
        }
    }

    /** Digit i of the message hash followed by its checksum. */
    private short coef(short i) {
        byte[] b = wk;
        if (w == 8) {
            return (short) (b[(short) (W_MSG + i)] & 0xFF);
        }
        short v = (short) (b[(short) (W_MSG + (short) (i >> 1))] & 0xFF);
        if ((short) (i & 1) != 0) {
            return (short) (v & 0x0F);
        }
        return (short) (v >> 4);
    }

    /** Leaf q of the tree: the hash of the one-time public key number q. */
    private void leaf(byte[] seed, short seedOff, byte[] id, short idOff, short q, byte[] out,
            short outOff) {
        byte[] b = wk;
        header(id, idOff, q, D_PBLC);
        md2.update(b, (short) 0, W_J);
        short steps = (short) ((short) (1 << w) - 1);
        for (short i = 0; i < p; i++) {
            secret(seed, seedOff, i);
            chain((short) 0, steps);
            md2.update(b, W_TMP, (short) 32);
        }
        md2.doFinal(b, (short) 0, (short) 0, b, W_K);
        header(id, idOff, (short) ((short) (1 << h) + q), D_LEAF);
        md1.update(b, (short) 0, W_J);
        md1.doFinal(b, W_K, (short) 32, out, outOff);
    }

    /**
     * Every public operation starts from empty digests. A call that threw
     * between an update and its doFinal (bad offsets, a torn command) would
     * otherwise leave input in a digest and change the next call's result.
     */
    private void resetDigests() {
        md1.reset();
        md2.reset();
    }

    // ---- key generation ----------------------------------------------------------

    /**
     * One step of key generation: computes the node above leaves 2 * pair and
     * 2 * pair + 1 and stores it. Call it for every pair from 0 to
     * capacity() / 2 - 1, in any order and over as many commands as needed,
     * then call finishTree. One step is about 2 * p * 2^w hash calls.
     */
    public void generatePair(byte[] seed, short seedOff, byte[] id, short idOff, byte[] tree,
            short treeOff, short pair) {
        resetDigests();
        byte[] b = wk;
        short half = (short) (1 << (short) (h - 1));
        if (pair < 0 || pair >= half) {
            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        }
        short r = (short) (half + pair);
        short slot = (short) (treeOff + (short) (32 * (short) (r - 1)));
        leaf(seed, seedOff, id, idOff, (short) (2 * pair), tree, slot);
        leaf(seed, seedOff, id, idOff, (short) ((short) (2 * pair) + 1), b, W_MSG);
        header(id, idOff, r, D_INTR);
        md1.update(b, (short) 0, W_J);
        md1.update(tree, slot, (short) 32);
        md1.doFinal(b, W_MSG, (short) 32, tree, slot);
    }

    /** After every pair: computes the rest of the tree, up to the root. */
    public void finishTree(byte[] id, short idOff, byte[] tree, short treeOff) {
        resetDigests();
        byte[] b = wk;
        for (short r = (short) ((short) (1 << (short) (h - 1)) - 1); r >= 1; r--) {
            header(id, idOff, r, D_INTR);
            md1.update(b, (short) 0, W_J);
            md1.doFinal(tree, (short) (treeOff + (short) (32 * (short) ((short) (2 * r) - 1))),
                    (short) 64, tree, (short) (treeOff + (short) (32 * (short) (r - 1))));
        }
    }

    /**
     * Writes the public key of a finished tree: u32str(LMS type) ||
     * u32str(LM-OTS type) || I || root. Returns its length, PUBLIC_KEY_LEN.
     */
    public short publicKey(byte[] id, short idOff, byte[] tree, short treeOff, byte[] out,
            short off) {
        Util.arrayFillNonAtomic(out, off, (short) 8, (byte) 0);
        out[(short) (off + 3)] = lmsType;
        out[(short) (off + 7)] = otsType;
        Util.arrayCopyNonAtomic(id, idOff, out, (short) (off + 8), ID_LEN);
        Util.arrayCopyNonAtomic(tree, treeOff, out, (short) (off + 24), (short) 32);
        return PUBLIC_KEY_LEN;
    }

    // ---- signing -----------------------------------------------------------------

    /**
     * Signs msg with signature number q (RFC 8554 Algorithm 5 and section
     * 5.4.1). The signature is u32str(q) || LM-OTS signature || u32str(LMS
     * type) || path. Returns its length, signatureLength().
     *
     * Never call this with a q that has signed a different message.
     */
    public short sign(byte[] seed, short seedOff, byte[] id, short idOff, byte[] tree,
            short treeOff, short q, byte[] msg, short msgOff, short msgLen, byte[] sig,
            short off) {
        resetDigests();
        byte[] b = wk;
        short i;
        if (q < 0 || q >= (short) (1 << h)) {
            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        }
        Util.arrayFillNonAtomic(sig, off, (short) 8, (byte) 0);
        Util.setShort(sig, (short) (off + 2), q);
        sig[(short) (off + 7)] = otsType;

        // The randomizer C, derived from the seed.
        header(id, idOff, q, (short) 0);
        secret(seed, seedOff, I_RANDOMIZER);
        Util.arrayCopyNonAtomic(b, W_TMP, sig, (short) (off + 8), (short) 32);

        // Q = H(I || q || D_MESG || C || message), then its checksum.
        Util.setShort(b, W_IDX, D_MESG);
        md1.update(b, (short) 0, W_J);
        md1.update(sig, (short) (off + 8), (short) 32);
        md1.doFinal(msg, msgOff, msgLen, b, W_MSG);
        short total = 0;
        short top = (short) ((short) (1 << w) - 1);
        for (i = 0; i < u; i++) {
            total = (short) (total + (short) (top - coef(i)));
        }
        Util.setShort(b, W_CKSM, (short) (total << ls));

        // One hash chain per digit.
        short o = (short) (off + 40);
        for (i = 0; i < p; i++) {
            short a = coef(i);
            secret(seed, seedOff, i);
            chain((short) 0, a);
            Util.arrayCopyNonAtomic(b, W_TMP, sig, o, (short) 32);
            o = (short) (o + 32);
        }
        sig[o] = (byte) 0;
        sig[(short) (o + 1)] = (byte) 0;
        sig[(short) (o + 2)] = (byte) 0;
        sig[(short) (o + 3)] = lmsType;
        o = (short) (o + 4);

        // The path: the neighbouring leaf is computed, the rest is read from the tree.
        leaf(seed, seedOff, id, idOff, (short) (q ^ 1), sig, o);
        o = (short) (o + 32);
        short r = (short) ((short) ((short) (1 << h) + q) >> 1);
        while (r > 1) {
            Util.arrayCopyNonAtomic(tree,
                    (short) (treeOff + (short) (32 * (short) ((short) (r ^ 1) - 1))), sig, o,
                    (short) 32);
            o = (short) (o + 32);
            r = (short) (r >> 1);
        }
        return (short) (o - off);
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * One HSS signing key (RFC 8554, one level: an LMS tree of height 5 or 10),
 * made inside the card and never given out, in the HSS form PKCS#11 calls
 * CKM_HSS: public key u32(1) || LMS key, signature u32(0) || LMS signature.
 * The card counts its signatures and commits the count before a signature
 * can leave the card. One of three token applets, one per algorithm
 * (EcToken, MlKemToken, HssToken); a card carries the ones it needs, and the
 * PKCS#11 module in token/pkcs11 shows them as one token.
 *
 * PIN: the card's GlobalPlatform PIN, shared by every applet on the card (see
 * CardPin).
 *
 * Memory: the LMS work array is transient (cleared on deselect); if it does
 * not fit, installation fails rather than put hash-chain values in persistent
 * memory. The signature is built in a persistent buffer: it is public once it
 * leaves, and one cut off before the count is committed cannot be read out.
 *
 * STATUS: runs in the jCardSim simulator with a stand-in for the GlobalPlatform
 * API (token/sim/gp).
 *
 * Install parameters (applet data): LMS height (5 or 10), Winternitz width (4
 * or 8), PIN length (0 to use the card's PIN as it is, else 1 to 32 to set it,
 * which a card that has a PIN refuses), PIN.
 *
 * Commands, class 0x80:
 *   10 INFO                  -> u8 version 1, u8 flags (1 key made, 2 PIN verified),
 *                               u8 PIN tries left, u8 LMS height, u8 Winternitz width,
 *                               u16 next signature, u16 signatures in all
 *   20 VERIFY PIN  PIN
 *   22 LOGOUT
 *   26 WRITE       P1P2 = offset, a piece of the input buffer (offset 0 starts again)
 *   30 HSS GENERATE STEP     -> u16 pairs done, u16 pairs in all (after PIN; once)
 *   32 HSS PUBLIC KEY        -> 60 bytes
 *   34 HSS SIGN              the input buffer is the message
 *                            -> u16 length; READ gives the signature (after PIN)
 *   B0 READ        P1P2 = offset, Le
 *
 * Refusals: 6982 PIN needed, 6983 PIN blocked, 63Cx wrong PIN (x tries left),
 * 6985 no card PIN set (or, installing, one set already), 69A0 no key yet,
 * 69A1 key exists already, 69A3 signatures used up, 6700 a wrong length.
 */
package com.kestosystems.javacard.hsstoken;

import com.kestosystems.javacard.pqc.Lms;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.RandomData;
import org.globalplatform.CVM;

public final class HssToken extends Applet {

    static final byte INS_INFO = (byte) 0x10;
    static final byte INS_VERIFY_PIN = (byte) 0x20;
    static final byte INS_LOGOUT = (byte) 0x22;
    static final byte INS_WRITE = (byte) 0x26;
    static final byte INS_HSS_GENERATE_STEP = (byte) 0x30;
    static final byte INS_HSS_PUBLIC_KEY = (byte) 0x32;
    static final byte INS_HSS_SIGN = (byte) 0x34;
    static final byte INS_READ = (byte) 0xB0;

    static final short SW_NO_KEY = (short) 0x69A0;
    static final short SW_KEY_EXISTS = (short) 0x69A1;
    static final short SW_USED_UP = (short) 0x69A3;

    /** Largest message to sign. */
    private static final short IN_MAX = 2048;
    private static final short CHUNK = 240;

    private final CVM cvm;
    private final RandomData rng;
    private final Lms lms;
    private final byte height;
    private final byte width;
    private final byte[] seed = new byte[Lms.SEED_LEN];
    private final byte[] id = new byte[Lms.ID_LEN];
    private final byte[] tree;
    private final byte[] hssPub = new byte[(short) (4 + Lms.PUBLIC_KEY_LEN)];
    private short pairsDone;
    private boolean hssReady;
    private short next;
    // The input buffer: the message to sign, written in pieces.
    private final byte[] in = new byte[IN_MAX];
    private short inLen;
    // The last signature, for READ. Persistent: see the top of the file.
    private final byte[] out;
    private short outLen;
    /** [0] 1 while out holds a signature READ may give out; cleared on deselect and reset. */
    private final boolean[] outReady;

    private HssToken(byte height, byte width, byte[] pinBytes, short pinOff, byte pinLen) {
        cvm = CardPin.get(pinBytes, pinOff, pinLen);
        // Transient or nothing: a SystemException here fails the installation.
        lms = new Lms(height, width, JCSystem.makeTransientByteArray(Lms.WORK_LEN,
                JCSystem.CLEAR_ON_DESELECT));
        this.height = height;
        this.width = width;
        tree = new byte[lms.treeLength()];
        rng = RandomData.getInstance(RandomData.ALG_KEYGENERATION);
        out = new byte[(short) (4 + lms.signatureLength())];
        outReady = JCSystem.makeTransientBooleanArray((short) 1, JCSystem.CLEAR_ON_DESELECT);
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        short aidOff = (short) (bOffset + 1);
        byte aidLen = bArray[bOffset];
        short o = (short) (aidOff + aidLen);
        o = (short) ((short) (o + 1) + (short) (bArray[o] & 0xFF));     // skip the control information
        short dataLen = (short) (bArray[o] & 0xFF);
        o++;
        if (dataLen < 3 || dataLen != (short) (3 + (short) (bArray[(short) (o + 2)] & 0xFF))) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        new HssToken(bArray[o], bArray[(short) (o + 1)], bArray, (short) (o + 3), bArray[(short) (o + 2)])
                .register(bArray, aidOff, aidLen);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buf = apdu.getBuffer();
        if (buf[ISO7816.OFFSET_CLA] == 0 && buf[ISO7816.OFFSET_INS] == ISO7816.INS_SELECT) {
            // A SELECT for an applet the card does not have comes to the selected one.
            ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
        }
        if (buf[ISO7816.OFFSET_CLA] != (byte) 0x80) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }
        short len = apdu.setIncomingAndReceive();
        short p = Util.getShort(buf, ISO7816.OFFSET_P1);
        short d = ISO7816.OFFSET_CDATA;
        short n = 0;
        switch (buf[ISO7816.OFFSET_INS]) {
            case INS_INFO:
                CardPin.info(cvm, hssReady, buf);
                buf[3] = height;
                buf[4] = width;
                Util.setShort(buf, (short) 5, next);
                Util.setShort(buf, (short) 7, lms.capacity());
                n = 9;
                break;
            case INS_VERIFY_PIN:
                CardPin.verify(cvm, buf, d, len);
                break;
            case INS_LOGOUT:
                cvm.resetState();
                break;
            case INS_WRITE:
                write(buf, d, len, p);
                break;
            case INS_HSS_GENERATE_STEP:
                n = hssGenerateStep(buf);
                break;
            case INS_HSS_PUBLIC_KEY:
                need(hssReady);
                n = Util.arrayCopyNonAtomic(hssPub, (short) 0, buf, (short) 0, (short) hssPub.length);
                break;
            case INS_HSS_SIGN:
                outReady[0] = false;
                n = hssSign(buf);
                outReady[0] = true;
                break;
            case INS_READ:
                n = read(buf, p);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        if (n > 0) {
            apdu.setOutgoingAndSend((short) 0, n);
        }
    }

    private static void need(boolean present) {
        if (!present) {
            ISOException.throwIt(SW_NO_KEY);
        }
    }

    private void write(byte[] buf, short d, short len, short offset) {
        if (offset == 0) {
            inLen = 0;
        }
        if (offset != inLen) {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        if ((short) (IN_MAX - inLen) < len) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        Util.arrayCopyNonAtomic(buf, d, in, inLen, len);
        inLen = (short) (inLen + len);
    }

    /** Gives out the last signature, a piece at a time. */
    private short read(byte[] buf, short off) {
        if (!outReady[0]) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if (off < 0 || off > outLen) {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        short n = (short) (outLen - off);
        if (n > CHUNK) {
            n = CHUNK;
        }
        // Le (P3 of this case-2 command, 0 = 256) caps the piece: a reader that
        // leaves the card's T=1 IFSD at 32 makes every further block wait out
        // the character waiting time, so a host may ask for 30 bytes at a time.
        short ne = (short) (buf[ISO7816.OFFSET_LC] & 0xFF);
        if (ne != 0 && n > ne) {
            n = ne;
        }
        Util.arrayCopyNonAtomic(out, off, buf, (short) 0, n);
        return n;
    }

    // ---- HSS ---------------------------------------------------------------------

    private short hssGenerateStep(byte[] buf) {
        CardPin.require(cvm);
        if (hssReady) {
            ISOException.throwIt(SW_KEY_EXISTS);
        }
        short pairs = (short) (lms.capacity() / 2);
        if (pairsDone == 0) {
            rng.nextBytes(seed, (short) 0, Lms.SEED_LEN);
            rng.nextBytes(id, (short) 0, Lms.ID_LEN);
        }
        lms.generatePair(seed, (short) 0, id, (short) 0, tree, (short) 0, pairsDone);
        pairsDone++;
        if (pairsDone == pairs) {
            lms.finishTree(id, (short) 0, tree, (short) 0);
            Util.arrayFillNonAtomic(hssPub, (short) 0, (short) 3, (byte) 0);
            hssPub[3] = 1;                                  // one level
            lms.publicKey(id, (short) 0, tree, (short) 0, hssPub, (short) 4);
            hssReady = true;
        }
        Util.setShort(buf, (short) 0, pairsDone);
        Util.setShort(buf, (short) 2, pairs);
        return 4;
    }

    /**
     * Signs the input buffer with the next number. The number is committed
     * before the signature can leave the card; a command cut off before that
     * gives nothing out.
     */
    private short hssSign(byte[] buf) {
        CardPin.require(cvm);
        need(hssReady);
        if (next >= lms.capacity()) {
            ISOException.throwIt(SW_USED_UP);
        }
        Util.arrayFillNonAtomic(out, (short) 0, (short) 4, (byte) 0);     // Nspk = 0
        short sigLen = lms.sign(seed, (short) 0, id, (short) 0, tree, (short) 0, next, in, (short) 0,
                inLen, out, (short) 4);
        JCSystem.beginTransaction();
        next++;
        JCSystem.commitTransaction();
        outLen = (short) (4 + sigLen);
        Util.setShort(buf, (short) 0, outLen);
        return 2;
    }
}

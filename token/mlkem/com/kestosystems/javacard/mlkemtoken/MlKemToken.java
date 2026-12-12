// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * One ML-KEM-1024 key pair (FIPS 203), made inside the card and never given
 * out, for decapsulation with a lifetime limit. One of three token applets,
 * one per algorithm (EcToken, MlKemToken, HssToken); a card carries the ones
 * it needs, and the PKCS#11 module in token/pkcs11 shows them as one token.
 *
 * PIN: the card's GlobalPlatform PIN, shared by every applet on the card (see
 * CardPin).
 *
 * Memory: every work array is transient (cleared on deselect); if one does
 * not fit, installation fails rather than put working values in persistent
 * memory. The byte work array is made last, as large as fits, up to
 * MlKem1024.BYTE_WORK_KEEP_LEN; INFO tells how many polynomials it keeps.
 *
 * STATUS: runs in the jCardSim simulator with a stand-in for the GlobalPlatform
 * API (token/sim/gp).
 *
 * Install parameters (applet data): u16 lifetime limit of decapsulations,
 * PIN length (0 to use the card's PIN as it is, else 1 to 32 to set it, which
 * a card that has a PIN refuses), PIN.
 *
 * Commands, class 0x80:
 *   10 INFO                  -> u8 version 1, u8 flags (1 key made, 2 PIN verified),
 *                               u8 PIN tries left, u16 decapsulations left,
 *                               u8 polynomials kept
 *   20 VERIFY PIN  PIN
 *   22 LOGOUT
 *   26 WRITE       P1P2 = offset, a piece of the input buffer (offset 0 starts again)
 *   40 ML-KEM GENERATE       (after PIN; once)
 *   42 ML-KEM PUBLIC KEY     -> u16 length; READ gives the 1568-byte key
 *   44 ML-KEM DECAPSULATE    the input buffer is the 1568-byte ciphertext
 *                            -> 32 bytes (after PIN)
 *   B0 READ        P1P2 = offset, Le: the public key
 *
 * Refusals: 6982 PIN needed, 6983 PIN blocked, 63Cx wrong PIN (x tries left),
 * 6985 no card PIN set (or, installing, one set already), 69A0 no key yet,
 * 69A1 key exists already, 69A3 decapsulations used up, 6700 a wrong length.
 */
package com.kestosystems.javacard.mlkemtoken;

import com.kestosystems.javacard.pqc.Keccak;
import com.kestosystems.javacard.pqc.MlKem1024;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacard.security.RandomData;
import org.globalplatform.CVM;

public final class MlKemToken extends Applet {

    static final byte INS_INFO = (byte) 0x10;
    static final byte INS_VERIFY_PIN = (byte) 0x20;
    static final byte INS_LOGOUT = (byte) 0x22;
    static final byte INS_WRITE = (byte) 0x26;
    static final byte INS_MLKEM_GENERATE = (byte) 0x40;
    static final byte INS_MLKEM_PUBLIC_KEY = (byte) 0x42;
    static final byte INS_MLKEM_DECAPSULATE = (byte) 0x44;
    static final byte INS_READ = (byte) 0xB0;

    static final short SW_NO_KEY = (short) 0x69A0;
    static final short SW_KEY_EXISTS = (short) 0x69A1;
    static final short SW_USED_UP = (short) 0x69A3;

    private static final short CHUNK = 240;

    private final CVM cvm;
    private final RandomData rng;
    private final MlKem1024 kem;
    private final byte[] ek = new byte[MlKem1024.EK_LEN];
    private final byte[] dk = new byte[MlKem1024.DK_LEN];
    private boolean kemReady;
    private short unwrapsLeft;
    // The input buffer: a ciphertext, written in pieces. Not secret.
    private final byte[] in = new byte[MlKem1024.CT_LEN];
    private short inLen;

    private MlKemToken(short unwrapLimit, byte[] pinBytes, short pinOff, byte pinLen) {
        if (unwrapLimit < 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        cvm = CardPin.get(pinBytes, pinOff, pinLen);
        rng = RandomData.getInstance(RandomData.ALG_KEYGENERATION);
        unwrapsLeft = unwrapLimit;
        // Transient or nothing: a SystemException here fails the installation.
        Keccak keccak = new Keccak(JCSystem.makeTransientByteArray(Keccak.WORK_LEN,
                JCSystem.CLEAR_ON_DESELECT));
        short[] polyWork = JCSystem.makeTransientShortArray(MlKem1024.POLY_WORK_LEN,
                JCSystem.CLEAR_ON_DESELECT);
        kem = new MlKem1024(keccak, polyWork, largestByteWork());
    }

    /**
     * The ML-KEM byte work array, as large as the transient memory left holds:
     * BYTE_WORK_KEEP_LEN, or 384 bytes less for each polynomial that does not
     * fit, down to BYTE_WORK_LEN. Made last, after every other array.
     */
    private static byte[] largestByteWork() {
        short len = MlKem1024.BYTE_WORK_KEEP_LEN;
        while (true) {
            try {
                return JCSystem.makeTransientByteArray(len, JCSystem.CLEAR_ON_DESELECT);
            } catch (SystemException e) {
                if (e.getReason() != SystemException.NO_TRANSIENT_SPACE
                        || len <= MlKem1024.BYTE_WORK_LEN) {
                    throw e;
                }
                len = (short) (len - MlKem1024.BYTE_WORK_PER_KEPT);
            }
        }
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
        new MlKemToken(Util.getShort(bArray, o), bArray, (short) (o + 3), bArray[(short) (o + 2)])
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
                CardPin.info(cvm, kemReady, buf);
                Util.setShort(buf, (short) 3, unwrapsLeft);
                buf[5] = (byte) kem.kept();
                n = 6;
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
            case INS_MLKEM_GENERATE:
                mlkemGenerate(buf);
                break;
            case INS_MLKEM_PUBLIC_KEY:
                need(kemReady);
                Util.setShort(buf, (short) 0, MlKem1024.EK_LEN);
                n = 2;
                break;
            case INS_MLKEM_DECAPSULATE:
                n = mlkemDecapsulate(buf);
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
        if ((short) (MlKem1024.CT_LEN - inLen) < len) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        Util.arrayCopyNonAtomic(buf, d, in, inLen, len);
        inLen = (short) (inLen + len);
    }

    /** Gives out the ML-KEM public key, a piece at a time. */
    private short read(byte[] buf, short off) {
        need(kemReady);
        if (off < 0 || off > MlKem1024.EK_LEN) {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        short n = (short) (MlKem1024.EK_LEN - off);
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
        Util.arrayCopyNonAtomic(ek, off, buf, (short) 0, n);
        return n;
    }

    // ---- ML-KEM ------------------------------------------------------------------

    /** d and z are drawn into the APDU buffer, which is RAM, and wiped after. */
    private void mlkemGenerate(byte[] buf) {
        CardPin.require(cvm);
        if (kemReady) {
            ISOException.throwIt(SW_KEY_EXISTS);
        }
        rng.nextBytes(buf, (short) 0, MlKem1024.SEED_LEN);
        kem.keyGen(buf, (short) 0, ek, (short) 0, dk, (short) 0);
        Util.arrayFillNonAtomic(buf, (short) 0, MlKem1024.SEED_LEN, (byte) 0);
        kemReady = true;
    }

    /** One decapsulation is spent before it runs, as the limit is about attempts. */
    private short mlkemDecapsulate(byte[] buf) {
        CardPin.require(cvm);
        need(kemReady);
        if (inLen != MlKem1024.CT_LEN) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        if (unwrapsLeft <= 0) {
            ISOException.throwIt(SW_USED_UP);
        }
        JCSystem.beginTransaction();
        unwrapsLeft--;
        JCSystem.commitTransaction();
        kem.decaps(dk, (short) 0, in, (short) 0, buf, (short) 0);
        return MlKem1024.SS_LEN;
    }
}

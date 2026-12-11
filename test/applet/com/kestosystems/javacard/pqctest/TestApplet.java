// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * A test applet around the library: every function of SHA-3, LMS and
 * ML-KEM-1024 can be run through a card command, in a simulator or on a card.
 * It is for testing and measuring only. It reads out private keys on request
 * and protects nothing; never install it on a card that holds anything real.
 *
 * Install parameters (applet data, all optional):
 *   byte 0   ML-KEM: how many polynomials of the encryption vector to keep,
 *            0 to 4; the byte work array is 256 bytes plus 384 for each
 *   byte 1   LMS tree height: 5 or 10, or 0 for no LMS (its commands are then
 *            refused, and its working memory is not taken)
 *   byte 2   LMS Winternitz width: 4 or 8
 *   byte 3   memory of the ML-KEM work arrays: 0 cleared on deselect, 1 cleared on reset
 * Defaults: 0, 5, 8, 0.
 *
 * Commands, class byte 0x80. Offsets and numbers are in P1 P2, high byte first.
 *   10  hash start      P1: 0 SHA3-256, 1 SHA3-512, 2 SHAKE128, 3 SHAKE256; data is absorbed
 *   11  hash more       data is absorbed
 *   12  hash output     P1: number of bytes; may be called again for more
 *   20  LMS set key     data: seed (32) then identifier (16)
 *   21  LMS make pairs  data: first pair (2), number of pairs (2)
 *   22  LMS finish      answers the public key (56)
 *   23  LMS sign        P1 P2: signature number, data: message.
 *                       Answers the signature length (2) and its SHA-256 (32),
 *                       hashed by the card's own SHA-256; read it with 40.
 *   30  KEM key pair    data: d then z (64). Answers SHA3-256 of the public key.
 *   31  KEM encapsulate data: m (32). Answers the shared secret (32); read the ciphertext with 40.
 *   32  KEM decapsulate answers the shared secret (32) for the ciphertext in the buffer
 *   33  KEM check key   answers 1 if the public key passes the modulus check, else 0
 *   40  read            P1 P2: offset, data: buffer (0 signature or ciphertext,
 *                       1 KEM public key, 2 KEM private key), number of bytes
 *   41  write           P1 P2: offset into the signature or ciphertext buffer, data
 *   42  write key       P1 P2: offset into the KEM public key, data
 *   50  memory          answers three shorts: free persistent memory, free
 *                       transient memory cleared on reset, and cleared on
 *                       deselect (each at most 32767; JCSystem.getAvailableMemory)
 *
 * Working memory is transient: 204 bytes for Keccak, 121 for LMS (unless
 * installed without), and for ML-KEM 1536 bytes of polynomials and 256 to 1792
 * bytes of byte work array. Keys, the LMS tree and the signature or ciphertext
 * buffer are persistent.
 */
package com.kestosystems.javacard.pqctest;

import com.kestosystems.javacard.pqc.Keccak;
import com.kestosystems.javacard.pqc.Lms;
import com.kestosystems.javacard.pqc.MlKem1024;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.MessageDigest;

public final class TestApplet extends Applet {

    private static final byte INS_HASH_START = (byte) 0x10;
    private static final byte INS_HASH_MORE = (byte) 0x11;
    private static final byte INS_HASH_OUTPUT = (byte) 0x12;
    private static final byte INS_LMS_SET_KEY = (byte) 0x20;
    private static final byte INS_LMS_PAIRS = (byte) 0x21;
    private static final byte INS_LMS_FINISH = (byte) 0x22;
    private static final byte INS_LMS_SIGN = (byte) 0x23;
    private static final byte INS_KEM_KEYGEN = (byte) 0x30;
    private static final byte INS_KEM_ENCAPS = (byte) 0x31;
    private static final byte INS_KEM_DECAPS = (byte) 0x32;
    private static final byte INS_KEM_CHECK = (byte) 0x33;
    private static final byte INS_READ = (byte) 0x40;
    private static final byte INS_WRITE = (byte) 0x41;
    private static final byte INS_WRITE_KEY = (byte) 0x42;
    private static final byte INS_MEMORY = (byte) 0x50;

    private final Keccak keccak;
    private final Lms lms;          // null if installed without LMS
    private final MlKem1024 kem;
    private final MessageDigest sha256;

    private final byte[] seed;      // LMS private key: seed and identifier
    private final byte[] id;
    private final byte[] tree;
    private final byte[] ek;
    private final byte[] dk;
    private final byte[] big;       // the last signature, or a ciphertext

    private TestApplet(byte kemKeep, byte lmsHeight, byte lmsWidth, byte kemReset) {
        keccak = new Keccak(JCSystem.makeTransientByteArray(Keccak.WORK_LEN, JCSystem.CLEAR_ON_DESELECT));
        short bigLen = MlKem1024.CT_LEN;
        if (lmsHeight != 0) {
            lms = new Lms(lmsHeight, lmsWidth,
                    JCSystem.makeTransientByteArray(Lms.WORK_LEN, JCSystem.CLEAR_ON_DESELECT));
            tree = new byte[lms.treeLength()];
            if (bigLen < lms.signatureLength()) {
                bigLen = lms.signatureLength();
            }
        } else {
            lms = null;
            tree = null;
        }
        byte kemMem = (kemReset != 0) ? JCSystem.CLEAR_ON_RESET : JCSystem.CLEAR_ON_DESELECT;
        short byteLen = (short) (MlKem1024.BYTE_WORK_LEN + (short) (384 * kemKeep));
        kem = new MlKem1024(keccak, JCSystem.makeTransientShortArray(MlKem1024.POLY_WORK_LEN, kemMem),
                JCSystem.makeTransientByteArray(byteLen, kemMem));
        sha256 = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);

        seed = new byte[Lms.SEED_LEN];
        id = new byte[Lms.ID_LEN];
        ek = new byte[MlKem1024.EK_LEN];
        dk = new byte[MlKem1024.DK_LEN];
        big = new byte[bigLen];
    }

    /**
     * bArray holds, each with a length byte in front: the instance AID, the
     * control information, and the applet data described at the top.
     */
    public static void install(byte[] bArray, short bOffset, byte bLength) {
        short aidOff = (short) (bOffset + 1);
        byte aidLen = bArray[bOffset];
        short o = (short) (aidOff + aidLen);
        o = (short) ((short) (o + 1) + (short) (bArray[o] & 0xFF));     // skip the control information
        short dataLen = (short) (bArray[o] & 0xFF);
        o++;
        byte kemKeep = (dataLen > 0) ? bArray[o] : (byte) 0;
        byte lmsHeight = (dataLen > 1) ? bArray[(short) (o + 1)] : Lms.HEIGHT_5;
        byte lmsWidth = (dataLen > 2) ? bArray[(short) (o + 2)] : Lms.W8;
        byte kemReset = (dataLen > 3) ? bArray[(short) (o + 3)] : (byte) 0;
        new TestApplet(kemKeep, lmsHeight, lmsWidth, kemReset).register(bArray, aidOff, aidLen);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buf = apdu.getBuffer();
        short len = apdu.setIncomingAndReceive();
        short p = Util.getShort(buf, ISO7816.OFFSET_P1);
        short out = 0;
        byte ins = buf[ISO7816.OFFSET_INS];
        if (lms == null && ins >= INS_LMS_SET_KEY && ins <= INS_LMS_SIGN) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        switch (ins) {
            case INS_HASH_START:
                hashStart(buf[ISO7816.OFFSET_P1]);
                keccak.absorb(buf, ISO7816.OFFSET_CDATA, len);
                break;
            case INS_HASH_MORE:
                keccak.absorb(buf, ISO7816.OFFSET_CDATA, len);
                break;
            case INS_HASH_OUTPUT:
                out = (short) (buf[ISO7816.OFFSET_P1] & 0xFF);
                keccak.squeeze(buf, (short) 0, out);
                break;

            case INS_LMS_SET_KEY:
                if (len != (short) (Lms.SEED_LEN + Lms.ID_LEN)) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_CDATA, seed, (short) 0, Lms.SEED_LEN);
                Util.arrayCopyNonAtomic(buf, (short) (ISO7816.OFFSET_CDATA + Lms.SEED_LEN), id, (short) 0,
                        Lms.ID_LEN);
                break;
            case INS_LMS_PAIRS: {
                if (len != 4) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                short pair = Util.getShort(buf, ISO7816.OFFSET_CDATA);
                short end = (short) (pair + Util.getShort(buf, (short) (ISO7816.OFFSET_CDATA + 2)));
                for (; pair < end; pair++) {
                    lms.generatePair(seed, (short) 0, id, (short) 0, tree, (short) 0, pair);
                }
                break;
            }
            case INS_LMS_FINISH:
                lms.finishTree(id, (short) 0, tree, (short) 0);
                out = lms.publicKey(id, (short) 0, tree, (short) 0, buf, (short) 0);
                break;
            case INS_LMS_SIGN: {
                // The message is read from the command buffer while the signature
                // is written to its own buffer; the answer overwrites the command.
                short n = lms.sign(seed, (short) 0, id, (short) 0, tree, (short) 0, p, buf,
                        ISO7816.OFFSET_CDATA, len, big, (short) 0);
                Util.setShort(buf, (short) 0, n);
                sha256.doFinal(big, (short) 0, n, buf, (short) 2);
                out = 34;
                break;
            }

            case INS_KEM_KEYGEN:
                if (len != MlKem1024.SEED_LEN) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                // d and z are read from the command buffer; nothing writes it
                // before keyGen is done with them.
                kem.keyGen(buf, ISO7816.OFFSET_CDATA, ek, (short) 0, dk, (short) 0);
                keccak.init(Keccak.RATE_SHA3_256, Keccak.SUFFIX_SHA3);
                keccak.absorb(ek, (short) 0, MlKem1024.EK_LEN);
                keccak.squeeze(buf, (short) 0, (short) 32);
                out = 32;
                break;
            case INS_KEM_ENCAPS:
                if (len != MlKem1024.MSG_LEN) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                // m is read from the command buffer; the secret is written over
                // its start only at the end, when m is no longer used.
                kem.encaps(ek, (short) 0, buf, ISO7816.OFFSET_CDATA, big, (short) 0, buf, (short) 0);
                out = MlKem1024.SS_LEN;
                break;
            case INS_KEM_DECAPS:
                kem.decaps(dk, (short) 0, big, (short) 0, buf, (short) 0);
                out = MlKem1024.SS_LEN;
                break;
            case INS_KEM_CHECK:
                buf[0] = kem.checkEncapsKey(ek, (short) 0) ? (byte) 1 : (byte) 0;
                out = 1;
                break;

            case INS_READ: {
                if (len != 2) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                byte which = buf[ISO7816.OFFSET_CDATA];
                byte[] src = (which == 0) ? big : (which == 1) ? ek : dk;
                out = (short) (buf[(short) (ISO7816.OFFSET_CDATA + 1)] & 0xFF);
                if (which < 0 || which > 2 || p < 0 || (short) (p + out) > (short) src.length) {
                    ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
                }
                Util.arrayCopyNonAtomic(src, p, buf, (short) 0, out);
                break;
            }
            case INS_WRITE:
                if (p < 0 || (short) (p + len) > (short) big.length) {
                    ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
                }
                Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_CDATA, big, p, len);
                break;
            case INS_WRITE_KEY:
                if (p < 0 || (short) (p + len) > MlKem1024.EK_LEN) {
                    ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
                }
                Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_CDATA, ek, p, len);
                break;

            case INS_MEMORY:
                Util.setShort(buf, (short) 0, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_PERSISTENT));
                Util.setShort(buf, (short) 2,
                        JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_RESET));
                Util.setShort(buf, (short) 4,
                        JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT));
                out = 6;
                break;

            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        apdu.setOutgoingAndSend((short) 0, out);
    }

    private void hashStart(byte which) {
        switch (which) {
            case 0:
                keccak.init(Keccak.RATE_SHA3_256, Keccak.SUFFIX_SHA3);
                break;
            case 1:
                keccak.init(Keccak.RATE_SHA3_512, Keccak.SUFFIX_SHA3);
                break;
            case 2:
                keccak.init(Keccak.RATE_SHAKE128, Keccak.SUFFIX_SHAKE);
                break;
            case 3:
                keccak.init(Keccak.RATE_SHAKE256, Keccak.SUFFIX_SHAKE);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
    }
}

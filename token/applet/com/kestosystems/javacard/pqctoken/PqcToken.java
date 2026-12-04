// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * A generic token applet over the library: one key of each kind, made inside
 * the card and never given out.
 *
 *   HSS (RFC 8554, one level) signing key: LMS from the library, given out
 *     in the HSS form u32(1) || LMS key and u32(0) || LMS signature, which is
 *     what PKCS#11 calls CKM_HSS. The card counts its signatures itself.
 *   ML-KEM-1024 key pair (FIPS 203): decapsulation, with a lifetime limit.
 *   P-384 key pair: the card's own elliptic-curve key agreement (X coordinate).
 *
 * The PC side is the PKCS#11 module in token/pkcs11, which turns the
 * standard calls into these commands. Nothing here knows about any one use of
 * the keys.
 *
 * STATUS: runs in the jCardSim simulator (token/test). Never converted to a
 * CAP file, never run on a card.
 *
 * Install parameters (applet data): LMS height (5 or 10), Winternitz width
 * (4 or 8), u16 lifetime limit of ML-KEM decapsulations, PIN length (1 to
 * 32), PIN.
 *
 * Commands, class 0x80:
 *   10 INFO                  -> u8 version 1, u8 flags (1 HSS key, 2 ML-KEM key,
 *                               4 P-384 key, 8 PIN verified), u8 PIN tries left,
 *                               u8 LMS height, u8 Winternitz width,
 *                               u16 next signature, u16 signatures in all,
 *                               u16 decapsulations left
 *   20 VERIFY PIN  PIN
 *   22 LOGOUT
 *   26 WRITE       P1P2 = offset, a piece of the input buffer (offset 0 starts again)
 *   30 HSS GENERATE STEP     -> u16 pairs done, u16 pairs in all (after PIN; once)
 *   32 HSS PUBLIC KEY        -> 60 bytes
 *   34 HSS SIGN              the input buffer is the message
 *                            -> u16 length; READ gives the signature (after PIN)
 *   40 ML-KEM GENERATE       (after PIN; once)
 *   42 ML-KEM PUBLIC KEY     -> u16 length; READ gives the 1568-byte key
 *   44 ML-KEM DECAPSULATE    the input buffer is the 1568-byte ciphertext
 *                            -> 32 bytes (after PIN)
 *   50 EC GENERATE           (after PIN; once)
 *   52 EC PUBLIC KEY         -> 97 bytes, uncompressed point
 *   54 ECDH        point     97 bytes -> 48 bytes, X coordinate (after PIN)
 *   B0 READ        P1P2 = offset, Le
 *
 * Refusals: 6982 PIN needed, 6983 PIN blocked, 63Cx wrong PIN (x tries
 * left), 69A0 no such key yet, 69A1 key exists already, 69A3 signatures or
 * decapsulations used up, 6A80 bad data (a point not on the curve, a wrong
 * length).
 */
package com.kestosystems.javacard.pqctoken;

import com.kestosystems.javacard.pqc.Keccak;
import com.kestosystems.javacard.pqc.Lms;
import com.kestosystems.javacard.pqc.MlKem1024;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacard.security.CryptoException;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyAgreement;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import javacard.security.RandomData;

public final class PqcToken extends Applet {

    static final byte INS_INFO = (byte) 0x10;
    static final byte INS_VERIFY_PIN = (byte) 0x20;
    static final byte INS_LOGOUT = (byte) 0x22;
    static final byte INS_WRITE = (byte) 0x26;
    static final byte INS_HSS_GENERATE_STEP = (byte) 0x30;
    static final byte INS_HSS_PUBLIC_KEY = (byte) 0x32;
    static final byte INS_HSS_SIGN = (byte) 0x34;
    static final byte INS_MLKEM_GENERATE = (byte) 0x40;
    static final byte INS_MLKEM_PUBLIC_KEY = (byte) 0x42;
    static final byte INS_MLKEM_DECAPSULATE = (byte) 0x44;
    static final byte INS_EC_GENERATE = (byte) 0x50;
    static final byte INS_EC_PUBLIC_KEY = (byte) 0x52;
    static final byte INS_ECDH = (byte) 0x54;
    static final byte INS_READ = (byte) 0xB0;

    static final short SW_NO_KEY = (short) 0x69A0;
    static final short SW_KEY_EXISTS = (short) 0x69A1;
    static final short SW_USED_UP = (short) 0x69A3;
    static final short SW_WRONG_PIN = (short) 0x63C0;

    private static final byte PIN_TRIES = 3;
    private static final byte PIN_MAX = 32;
    /** Largest input: a message to sign, or a ciphertext. */
    private static final short IN_MAX = 2048;
    private static final short CHUNK = 240;
    private static final short EC_POINT_LEN = 97;

    // P-384 (secp384r1), from the openssl command's explicit parameters.
    private static final byte[] P384_P = {
        (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff,
        (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff,
        (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff,
        (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xfe,
        (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff};
    private static final byte[] P384_A = {
        (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff,
        (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff,
        (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff,
        (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xfe,
        (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xfc};
    private static final byte[] P384_B = {
        (byte) 0xb3, 0x31, 0x2f, (byte) 0xa7, (byte) 0xe2, 0x3e, (byte) 0xe7, (byte) 0xe4,
        (byte) 0x98, (byte) 0x8e, 0x05, 0x6b, (byte) 0xe3, (byte) 0xf8, 0x2d, 0x19,
        0x18, 0x1d, (byte) 0x9c, 0x6e, (byte) 0xfe, (byte) 0x81, 0x41, 0x12,
        0x03, 0x14, 0x08, (byte) 0x8f, 0x50, 0x13, (byte) 0x87, 0x5a,
        (byte) 0xc6, 0x56, 0x39, (byte) 0x8d, (byte) 0x8a, 0x2e, (byte) 0xd1, (byte) 0x9d,
        0x2a, (byte) 0x85, (byte) 0xc8, (byte) 0xed, (byte) 0xd3, (byte) 0xec, 0x2a, (byte) 0xef};
    private static final byte[] P384_G = {
        0x04,
        (byte) 0xaa, (byte) 0x87, (byte) 0xca, 0x22, (byte) 0xbe, (byte) 0x8b, 0x05, 0x37,
        (byte) 0x8e, (byte) 0xb1, (byte) 0xc7, 0x1e, (byte) 0xf3, 0x20, (byte) 0xad, 0x74,
        0x6e, 0x1d, 0x3b, 0x62, (byte) 0x8b, (byte) 0xa7, (byte) 0x9b, (byte) 0x98,
        0x59, (byte) 0xf7, 0x41, (byte) 0xe0, (byte) 0x82, 0x54, 0x2a, 0x38,
        0x55, 0x02, (byte) 0xf2, 0x5d, (byte) 0xbf, 0x55, 0x29, 0x6c,
        0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, (byte) 0xb7,
        0x36, 0x17, (byte) 0xde, 0x4a, (byte) 0x96, 0x26, 0x2c, 0x6f,
        0x5d, (byte) 0x9e, (byte) 0x98, (byte) 0xbf, (byte) 0x92, (byte) 0x92, (byte) 0xdc, 0x29,
        (byte) 0xf8, (byte) 0xf4, 0x1d, (byte) 0xbd, 0x28, (byte) 0x9a, 0x14, 0x7c,
        (byte) 0xe9, (byte) 0xda, 0x31, 0x13, (byte) 0xb5, (byte) 0xf0, (byte) 0xb8, (byte) 0xc0,
        0x0a, 0x60, (byte) 0xb1, (byte) 0xce, 0x1d, 0x7e, (byte) 0x81, (byte) 0x9d,
        0x7a, 0x43, 0x1d, 0x7c, (byte) 0x90, (byte) 0xea, 0x0e, 0x5f};
    private static final byte[] P384_N = {
        (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff,
        (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff,
        (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff,
        (byte) 0xc7, 0x63, 0x4d, (byte) 0x81, (byte) 0xf4, 0x37, 0x2d, (byte) 0xdf,
        0x58, 0x1a, 0x0d, (byte) 0xb2, 0x48, (byte) 0xb0, (byte) 0xa7, 0x7a,
        (byte) 0xec, (byte) 0xec, 0x19, 0x6a, (byte) 0xcc, (byte) 0xc5, 0x29, 0x73};

    // ---- persistent state ------------------------------------------------------
    private final OwnerPIN pin;
    private final RandomData rng;
    // HSS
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
    // ML-KEM
    private final MlKem1024 kem;
    private final byte[] ek = new byte[MlKem1024.EK_LEN];
    private final byte[] dk = new byte[MlKem1024.DK_LEN];
    private boolean kemReady;
    private short unwrapsLeft;
    // P-384
    private final KeyPair ec;
    private final KeyAgreement ecdh;
    private boolean ecReady;
    // The input buffer: a message to sign or a ciphertext, written in pieces.
    private final byte[] in = new byte[IN_MAX];
    private short inLen;

    // ---- working memory --------------------------------------------------------
    private final byte[] out;          // what READ gives out after HSS SIGN
    private final byte[] tmp;          // 64 random bytes for ML-KEM key generation
    private final short[] outState;    // [0] length of the output, [1] 0 = out, 1 = ML-KEM public key

    private PqcToken(byte height, byte width, short unwrapLimit, byte[] pinBytes, short pinOff, byte pinLen) {
        if (pinLen < 1 || pinLen > PIN_MAX || unwrapLimit < 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        lms = new Lms(height, width, transientOrNot(Lms.WORK_LEN));
        this.height = height;
        this.width = width;
        tree = new byte[lms.treeLength()];
        pin = new OwnerPIN(PIN_TRIES, PIN_MAX);
        pin.update(pinBytes, pinOff, pinLen);
        rng = RandomData.getInstance(RandomData.ALG_KEYGENERATION);
        unwrapsLeft = unwrapLimit;

        Keccak keccak = new Keccak(transientOrNot(Keccak.WORK_LEN));
        kem = new MlKem1024(keccak, transientShortsOrNot(MlKem1024.POLY_WORK_LEN),
                transientOrNot(MlKem1024.BYTE_WORK_LEN));

        ECPublicKey pub = (ECPublicKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC,
                KeyBuilder.LENGTH_EC_FP_384, false);
        ECPrivateKey priv = (ECPrivateKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE,
                KeyBuilder.LENGTH_EC_FP_384, false);
        setP384(pub);
        setP384(priv);
        ec = new KeyPair(pub, priv);
        ecdh = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, false);

        out = transientOrNot((short) (4 + lms.signatureLength()));
        tmp = transientOrNot((short) 64);
        outState = JCSystem.makeTransientShortArray((short) 2, JCSystem.CLEAR_ON_DESELECT);
    }

    private static void setP384(javacard.security.ECKey k) {
        k.setFieldFP(P384_P, (short) 0, (short) P384_P.length);
        k.setA(P384_A, (short) 0, (short) P384_A.length);
        k.setB(P384_B, (short) 0, (short) P384_B.length);
        k.setG(P384_G, (short) 0, (short) P384_G.length);
        k.setR(P384_N, (short) 0, (short) P384_N.length);
        k.setK((short) 1);
    }

    private static byte[] transientOrNot(short len) {
        try {
            return JCSystem.makeTransientByteArray(len, JCSystem.CLEAR_ON_DESELECT);
        } catch (SystemException e) {
            return new byte[len];
        }
    }

    private static short[] transientShortsOrNot(short len) {
        try {
            return JCSystem.makeTransientShortArray(len, JCSystem.CLEAR_ON_DESELECT);
        } catch (SystemException e) {
            return new short[len];
        }
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        short aidOff = (short) (bOffset + 1);
        byte aidLen = bArray[bOffset];
        short o = (short) (aidOff + aidLen);
        o = (short) ((short) (o + 1) + (short) (bArray[o] & 0xFF));     // skip the control information
        short dataLen = (short) (bArray[o] & 0xFF);
        o++;
        if (dataLen < 5 || dataLen != (short) (5 + (short) (bArray[(short) (o + 4)] & 0xFF))) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        new PqcToken(bArray[o], bArray[(short) (o + 1)], Util.getShort(bArray, (short) (o + 2)), bArray,
                (short) (o + 5), bArray[(short) (o + 4)]).register(bArray, aidOff, aidLen);
    }

    public void deselect() {
        pin.reset();
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buf = apdu.getBuffer();
        if (buf[ISO7816.OFFSET_CLA] != (byte) 0x80) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }
        short len = apdu.setIncomingAndReceive();
        short p = Util.getShort(buf, ISO7816.OFFSET_P1);
        short d = ISO7816.OFFSET_CDATA;
        short n = 0;
        switch (buf[ISO7816.OFFSET_INS]) {
            case INS_INFO:
                n = info(buf);
                break;
            case INS_VERIFY_PIN:
                verifyPin(buf, d, len);
                break;
            case INS_LOGOUT:
                pin.reset();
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
                n = hssSign(buf);
                break;
            case INS_MLKEM_GENERATE:
                mlkemGenerate();
                break;
            case INS_MLKEM_PUBLIC_KEY:
                need(kemReady);
                n = ready(buf, MlKem1024.EK_LEN, (short) 1);
                break;
            case INS_MLKEM_DECAPSULATE:
                n = mlkemDecapsulate(buf);
                break;
            case INS_EC_GENERATE:
                requirePin();
                if (ecReady) {
                    ISOException.throwIt(SW_KEY_EXISTS);
                }
                ec.genKeyPair();
                ecReady = true;
                break;
            case INS_EC_PUBLIC_KEY:
                need(ecReady);
                n = ((ECPublicKey) ec.getPublic()).getW(buf, (short) 0);
                break;
            case INS_ECDH:
                n = ecdhAgree(buf, d, len);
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

    // ---- small things ------------------------------------------------------------

    private void requirePin() {
        if (!pin.isValidated()) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    private static void need(boolean present) {
        if (!present) {
            ISOException.throwIt(SW_NO_KEY);
        }
    }

    /** The output is ready: READ gives out its `len` bytes from `source`. Returns 2. */
    private short ready(byte[] buf, short len, short source) {
        outState[0] = len;
        outState[1] = source;
        Util.setShort(buf, (short) 0, len);
        return 2;
    }

    private short info(byte[] buf) {
        buf[0] = 1;
        buf[1] = (byte) ((hssReady ? 1 : 0) | (kemReady ? 2 : 0) | (ecReady ? 4 : 0)
                | (pin.isValidated() ? 8 : 0));
        buf[2] = pin.getTriesRemaining();
        buf[3] = height;
        buf[4] = width;
        Util.setShort(buf, (short) 5, next);
        Util.setShort(buf, (short) 7, lms.capacity());
        Util.setShort(buf, (short) 9, unwrapsLeft);
        return 11;
    }

    private void verifyPin(byte[] buf, short d, short len) {
        if (pin.getTriesRemaining() == 0) {
            ISOException.throwIt(ISO7816.SW_FILE_INVALID);
        }
        if (len <= PIN_MAX && pin.check(buf, d, (byte) len)) {
            return;
        }
        byte left = pin.getTriesRemaining();
        ISOException.throwIt(left == 0 ? ISO7816.SW_FILE_INVALID : (short) (SW_WRONG_PIN | left));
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

    private short read(byte[] buf, short off) {
        short total = outState[0];
        if (off < 0 || off > total) {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        short n = (short) (total - off);
        if (n > CHUNK) {
            n = CHUNK;
        }
        Util.arrayCopyNonAtomic(outState[1] == 1 ? ek : out, off, buf, (short) 0, n);
        return n;
    }

    // ---- HSS ---------------------------------------------------------------------

    private short hssGenerateStep(byte[] buf) {
        requirePin();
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
        requirePin();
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
        return ready(buf, (short) (4 + sigLen), (short) 0);
    }

    // ---- ML-KEM ------------------------------------------------------------------

    private void mlkemGenerate() {
        requirePin();
        if (kemReady) {
            ISOException.throwIt(SW_KEY_EXISTS);
        }
        rng.nextBytes(tmp, (short) 0, (short) 64);                   // d, then z
        kem.keyGen(tmp, (short) 0, ek, (short) 0, dk, (short) 0);
        Util.arrayFillNonAtomic(tmp, (short) 0, (short) 64, (byte) 0);
        kemReady = true;
    }

    /** One decapsulation is spent before it runs, as the limit is about attempts. */
    private short mlkemDecapsulate(byte[] buf) {
        requirePin();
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

    // ---- P-384 -------------------------------------------------------------------

    private short ecdhAgree(byte[] buf, short d, short len) {
        requirePin();
        need(ecReady);
        if (len != EC_POINT_LEN || buf[d] != 0x04) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        short n = 0;
        try {
            ecdh.init(ec.getPrivate());
            n = ecdh.generateSecret(buf, d, len, tmp, (short) 0);   // refuses a point not on the curve
        } catch (CryptoException e) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        } catch (RuntimeException e) {
            // A simulator may refuse a bad point with an exception of its own.
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        Util.arrayCopyNonAtomic(tmp, (short) 0, buf, (short) 0, n);
        Util.arrayFillNonAtomic(tmp, (short) 0, n, (byte) 0);
        return n;
    }
}

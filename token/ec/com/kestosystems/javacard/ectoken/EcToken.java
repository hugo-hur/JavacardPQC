// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * One P-384 key pair, made inside the card and never given out, for key
 * agreement on the card's own elliptic-curve code (the X coordinate of the
 * shared point). One of three token applets, one per algorithm (EcToken,
 * MlKemToken, HssToken); a card carries the ones it needs, and the PKCS#11
 * module in token/pkcs11 shows them as one token.
 *
 * PIN: the card's GlobalPlatform PIN, shared by every applet on the card (see
 * CardPin).
 *
 * STATUS: runs in the jCardSim simulator with a stand-in for the GlobalPlatform
 * API (token/sim/gp).
 *
 * Install parameters (applet data): PIN length (0 to use the card's PIN as it
 * is, else 1 to 32 to set it, which a card that has a PIN refuses), PIN.
 *
 * Commands, class 0x80:
 *   10 INFO                  -> u8 version 1, u8 flags (1 key made, 2 PIN verified),
 *                               u8 PIN tries left
 *   20 VERIFY PIN  PIN
 *   22 LOGOUT
 *   50 EC GENERATE           (after PIN; once)
 *   52 EC PUBLIC KEY         -> 97 bytes, uncompressed point
 *   54 ECDH        point     97 bytes -> 48 bytes, X coordinate (after PIN)
 *
 * Refusals: 6982 PIN needed, 6983 PIN blocked, 63Cx wrong PIN (x tries left),
 * 6985 no card PIN set (or, installing, one set already), 69A0 no key yet, 69A1 key exists already, 6A80 bad
 * data (a point not on the curve, a wrong length).
 */
package com.kestosystems.javacard.ectoken;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacard.security.CryptoException;
import javacard.security.ECKey;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyAgreement;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import org.globalplatform.CVM;

public final class EcToken extends Applet {

    static final byte INS_INFO = (byte) 0x10;
    static final byte INS_VERIFY_PIN = (byte) 0x20;
    static final byte INS_LOGOUT = (byte) 0x22;
    static final byte INS_EC_GENERATE = (byte) 0x50;
    static final byte INS_EC_PUBLIC_KEY = (byte) 0x52;
    static final byte INS_ECDH = (byte) 0x54;

    static final short SW_NO_KEY = (short) 0x69A0;
    static final short SW_KEY_EXISTS = (short) 0x69A1;

    private static final short EC_POINT_LEN = 97;
    /** Where ECDH puts its secret in the APDU buffer, past the point it reads. */
    private static final short EC_OUT = 128;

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

    private final CVM cvm;
    private final KeyPair ec;
    private final KeyAgreement ecdh;
    private boolean ecReady;

    private EcToken(byte[] pinBytes, short pinOff, byte pinLen) {
        cvm = CardPin.get(pinBytes, pinOff, pinLen);
        ECPublicKey pub = (ECPublicKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC,
                KeyBuilder.LENGTH_EC_FP_384, false);
        ECPrivateKey priv = (ECPrivateKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE,
                KeyBuilder.LENGTH_EC_FP_384, false);
        setP384(pub);
        setP384(priv);
        ec = new KeyPair(pub, priv);
        ecdh = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, false);
    }

    private static void setP384(ECKey k) {
        k.setFieldFP(P384_P, (short) 0, (short) P384_P.length);
        k.setA(P384_A, (short) 0, (short) P384_A.length);
        k.setB(P384_B, (short) 0, (short) P384_B.length);
        k.setG(P384_G, (short) 0, (short) P384_G.length);
        k.setR(P384_N, (short) 0, (short) P384_N.length);
        k.setK((short) 1);
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        short aidOff = (short) (bOffset + 1);
        byte aidLen = bArray[bOffset];
        short o = (short) (aidOff + aidLen);
        o = (short) ((short) (o + 1) + (short) (bArray[o] & 0xFF));     // skip the control information
        short dataLen = (short) (bArray[o] & 0xFF);
        o++;
        if (dataLen < 1 || dataLen != (short) (1 + (short) (bArray[o] & 0xFF))) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        new EcToken(bArray, (short) (o + 1), bArray[o]).register(bArray, aidOff, aidLen);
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
        short d = ISO7816.OFFSET_CDATA;
        short n = 0;
        switch (buf[ISO7816.OFFSET_INS]) {
            case INS_INFO:
                CardPin.info(cvm, ecReady, buf);
                n = 3;
                break;
            case INS_VERIFY_PIN:
                CardPin.verify(cvm, buf, d, len);
                break;
            case INS_LOGOUT:
                cvm.resetState();
                break;
            case INS_EC_GENERATE:
                CardPin.require(cvm);
                if (ecReady) {
                    ISOException.throwIt(SW_KEY_EXISTS);
                }
                ec.genKeyPair();
                ecReady = true;
                break;
            case INS_EC_PUBLIC_KEY:
                if (!ecReady) {
                    ISOException.throwIt(SW_NO_KEY);
                }
                n = ((ECPublicKey) ec.getPublic()).getW(buf, (short) 0);
                break;
            case INS_ECDH:
                n = ecdhAgree(buf, d, len);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        if (n > 0) {
            apdu.setOutgoingAndSend((short) 0, n);
        }
    }

    private short ecdhAgree(byte[] buf, short d, short len) {
        CardPin.require(cvm);
        if (!ecReady) {
            ISOException.throwIt(SW_NO_KEY);
        }
        if (len != EC_POINT_LEN || buf[d] != 0x04) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        short n = 0;
        try {
            ecdh.init(ec.getPrivate());
            // Into the APDU buffer past the point, so input and output never overlap.
            n = ecdh.generateSecret(buf, d, len, buf, EC_OUT);   // refuses a point not on the curve
        } catch (CryptoException e) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        } catch (RuntimeException e) {
            // A simulator may refuse a bad point with an exception of its own.
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        Util.arrayCopyNonAtomic(buf, EC_OUT, buf, (short) 0, n);
        Util.arrayFillNonAtomic(buf, EC_OUT, n, (byte) 0);
        return n;
    }
}

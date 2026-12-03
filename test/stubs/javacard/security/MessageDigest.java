// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * TEST STUB, for running the library on a PC. Not Java Card code and never
 * loaded onto a card: a card has its own SHA-256. This one uses the PC's.
 * Only what the library calls is here.
 */
package javacard.security;

public abstract class MessageDigest {

    public static final byte ALG_SHA_256 = 4;

    public static MessageDigest getInstance(byte algorithm, boolean externalAccess) {
        if (algorithm != ALG_SHA_256) {
            throw new IllegalArgumentException("stub: only ALG_SHA_256");
        }
        return new Sha256();
    }

    public abstract void update(byte[] inBuff, short inOffset, short inLength);

    /** As on a card, the input and the output may overlap. */
    public abstract short doFinal(byte[] inBuff, short inOffset, short inLength, byte[] outBuff,
            short outOffset);

    public abstract void reset();

    private static final class Sha256 extends MessageDigest {

        private final java.security.MessageDigest md;

        Sha256() {
            try {
                md = java.security.MessageDigest.getInstance("SHA-256");
            } catch (java.security.NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public void update(byte[] inBuff, short inOffset, short inLength) {
            md.update(inBuff, inOffset, inLength);
        }

        @Override
        public short doFinal(byte[] inBuff, short inOffset, short inLength, byte[] outBuff,
                short outOffset) {
            md.update(inBuff, inOffset, inLength);
            byte[] d = md.digest();
            System.arraycopy(d, 0, outBuff, outOffset, d.length);
            return (short) d.length;
        }

        @Override
        public void reset() {
            md.reset();
        }
    }
}

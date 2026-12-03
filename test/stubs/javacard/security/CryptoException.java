// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * TEST STUB, for running the library on a PC. Not Java Card code and never
 * loaded onto a card.
 */
package javacard.security;

public class CryptoException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public static final short ILLEGAL_VALUE = 1;

    private final short reason;

    public CryptoException(short reason) {
        super("CryptoException reason " + reason);
        this.reason = reason;
    }

    public short getReason() {
        return reason;
    }

    public static void throwIt(short reason) {
        throw new CryptoException(reason);
    }
}

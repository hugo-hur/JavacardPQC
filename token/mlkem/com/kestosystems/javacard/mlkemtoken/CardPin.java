// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * The card's GlobalPlatform PIN as the token applets use it. The same file is
 * in each token applet's package (ectoken, mlkemtoken, hsstoken) so that each
 * CAP file stands alone; keep the copies the same.
 *
 * The PIN is shared by every applet on the card: verified once, it holds for
 * all of them until LOGOUT or a card reset, whichever applet is selected.
 *
 * Who may change it: the GlobalPlatform API reserves that to an applet with
 * the CVM Management privilege, but the NXP J3R180 lets any applet change it
 * (seen 2026-12-11). These applets change it only while being installed, which
 * takes the card manager's keys, and only when the card has no PIN yet.
 */
package com.kestosystems.javacard.mlkemtoken;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import org.globalplatform.CVM;
import org.globalplatform.GPSystem;

final class CardPin {

    static final short SW_WRONG_PIN = (short) 0x63C0;
    static final byte TRIES = 3;
    static final byte MAX = 32;
    /** The PIN is compared as the bytes given, whatever they are. */
    private static final byte FORMAT = CVM.FORMAT_HEX;

    private CardPin() {
    }

    /**
     * The card's PIN. With a PIN in the install data (pinLen 1 to MAX) it is
     * set first, with a limit of TRIES; installation fails if the card has a
     * PIN already or refuses to change it. pinBytes is the install data, a
     * global array, as the GlobalPlatform API requires.
     */
    static CVM get(byte[] pinBytes, short pinOff, byte pinLen) {
        CVM c = GPSystem.getCVM(GPSystem.CVM_GLOBAL_PIN);
        if (c == null || pinLen < 0 || pinLen > MAX) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if (pinLen > 0) {
            if (c.isActive()) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);     // never replaced
            }
            if (!(c.update(pinBytes, pinOff, pinLen, FORMAT) && c.setTryLimit(TRIES))) {
                ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
            }
        }
        return c;
    }

    static void require(CVM c) {
        if (!c.isVerified()) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    /** The PIN is read straight from the APDU buffer, a global array. */
    static void verify(CVM c, byte[] buf, short d, short len) {
        if (c.isBlocked()) {
            ISOException.throwIt(ISO7816.SW_FILE_INVALID);
        }
        if (!c.isActive()) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);         // no card PIN set
        }
        if (len >= 1 && len <= MAX && c.verify(buf, d, (byte) len, FORMAT) == CVM.CVM_SUCCESS) {
            return;
        }
        byte left = c.getTriesRemaining();
        ISOException.throwIt(left == 0 ? ISO7816.SW_FILE_INVALID : (short) (SW_WRONG_PIN | left));
    }

    /** INFO's first three bytes: version 1, flags (1 if the key is made, 2 PIN verified), tries left. */
    static void info(CVM c, boolean keyMade, byte[] buf) {
        buf[0] = 1;
        buf[1] = (byte) ((keyMade ? 1 : 0) | (c.isVerified() ? 2 : 0));
        buf[2] = c.getTriesRemaining();
    }
}

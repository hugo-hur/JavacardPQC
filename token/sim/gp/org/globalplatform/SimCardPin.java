// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * The card's global PIN in the simulator, behind the GlobalPlatform CVM
 * interface. As on the NXP J3R180 (seen 2026-12-11), any applet may change it:
 * there is no privilege check. One simulator process is one card session, so
 * a verified PIN stays verified until resetState.
 */
package org.globalplatform;

final class SimCardPin implements CVM {

    private static final int NOT_SET = 0, ACTIVE = 1, INVALID_SUBMISSION = 2, VALIDATED = 3, BLOCKED = 4;

    private int state = NOT_SET;
    private byte[] value;
    private byte format;
    private byte limit = 3;
    private byte tries = 3;

    public boolean isActive() {
        return state != NOT_SET;
    }

    public boolean isSubmitted() {
        return state == INVALID_SUBMISSION || state == VALIDATED;
    }

    public boolean isVerified() {
        return state == VALIDATED;
    }

    public boolean isBlocked() {
        return state == BLOCKED;
    }

    public byte getTriesRemaining() {
        return tries;
    }

    public boolean update(byte[] buf, short off, byte len, byte fmt) {
        if (len < 1) {
            return false;
        }
        value = java.util.Arrays.copyOfRange(buf, off, off + len);
        format = fmt;
        tries = limit;
        state = ACTIVE;
        return true;
    }

    public boolean resetState() {
        if (state != INVALID_SUBMISSION && state != VALIDATED) {
            return false;
        }
        state = ACTIVE;
        return true;
    }

    public boolean blockState() {
        if (state == NOT_SET) {
            return false;
        }
        state = BLOCKED;
        return true;
    }

    public boolean resetAndUnblockState() {
        if (state != BLOCKED) {
            return false;
        }
        tries = limit;
        state = ACTIVE;
        return true;
    }

    public boolean setTryLimit(byte n) {
        if (n < 1) {
            return false;
        }
        limit = n;
        tries = n;
        return true;
    }

    public short verify(byte[] buf, short off, byte len, byte fmt) {
        if (state == NOT_SET || state == BLOCKED) {
            return CVM_FAILURE;
        }
        boolean same = fmt == format && len == value.length
                && java.util.Arrays.equals(value, java.util.Arrays.copyOfRange(buf, off, off + len));
        if (same) {
            tries = limit;
            state = VALIDATED;
            return CVM_SUCCESS;
        }
        tries--;
        state = tries == 0 ? BLOCKED : INVALID_SUBMISSION;
        return CVM_FAILURE;
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * A stand-in for the GlobalPlatform API's GPSystem, for the jCardSim simulator
 * only (jCardSim has no GlobalPlatform API). It gives the one thing the token
 * applets use: the card's global PIN. Compiled ahead of the real API's jar on
 * the class path, so the applets, built against the real API, find this one.
 * Written for this project; it copies nothing from the API.
 */
package org.globalplatform;

public final class GPSystem {

    public static final byte CVM_GLOBAL_PIN = (byte) 0x11;

    private static final SimCardPin PIN = new SimCardPin();

    private GPSystem() {
    }

    public static CVM getCVM(byte id) {
        return id == CVM_GLOBAL_PIN ? PIN : null;
    }
}

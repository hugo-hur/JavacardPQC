// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * Runs the token applets in the jCardSim card simulator and passes card
 * commands to them over standard input and output: the simulated card behind
 * the PKCS#11 module (token/pkcs11) when that is told to use the simulator.
 * One process is one card; its state is gone when the process ends. The
 * card's GlobalPlatform PIN comes from the stand-in in token/sim/gp.
 *
 * Protocol, one line each way:
 *   in:  "install <applet> <applet data in hex>"   out: "ok", or "error <reason>"
 *        <applet> is ec, mlkem or hss; each may be installed once
 *   in:  "<command APDU in hex>"   out: "<response data><status word>" in hex
 * Commands go to the selected applet; SELECT by AID chooses it, as on a card.
 * The applet data may hold the PIN, so it comes in here, not on the command line.
 */
import com.kestosystems.javacard.ectoken.EcToken;
import com.kestosystems.javacard.hsstoken.HssToken;
import com.kestosystems.javacard.mlkemtoken.MlKemToken;
import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;
import javacard.framework.AID;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

public final class TokenSimHost {

    // Placeholder AIDs from the private range: F0, a name, then 01.
    private static String aidOf(String applet) {
        switch (applet) {
            case "ec": return "F04543544F4B454E01";        // ECTOKEN
            case "mlkem": return "F04D4C4B454D544F4B01";   // MLKEMTOK
            case "hss": return "F0485353544F4B454E01";     // HSSTOKEN
            default: throw new IllegalArgumentException("no applet " + applet);
        }
    }

    private static Class<? extends javacard.framework.Applet> classOf(String applet) {
        switch (applet) {
            case "ec": return EcToken.class;
            case "mlkem": return MlKemToken.class;
            default: return HssToken.class;
        }
    }

    private static byte[] hex(String s) {
        if (s.length() % 2 != 0) {
            throw new IllegalArgumentException("odd number of hex digits");
        }
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return b;
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(2 * b.length);
        for (byte x : b) {
            s.append(Character.forDigit((x >> 4) & 15, 16)).append(Character.forDigit(x & 15, 16));
        }
        return s.toString();
    }

    public static void main(String[] args) throws IOException {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        PrintStream out = new PrintStream(System.out, false, StandardCharsets.US_ASCII);
        // jCardSim prints notes of its own on standard output; keep them off the protocol.
        System.setOut(new PrintStream(OutputStream.nullOutputStream(), false, StandardCharsets.US_ASCII));
        CardSimulator sim = new CardSimulator();
        Set<String> installed = new HashSet<>();
        String line;
        while ((line = in.readLine()) != null) {
            line = line.trim();
            if (line.isEmpty()) {
                continue;
            }
            try {
                if (line.startsWith("install ")) {
                    String[] w = line.split(" ");
                    if (w.length != 3 || !installed.add(w[1])) {
                        throw new IllegalStateException("bad or repeated install");
                    }
                    AID aid = AIDUtil.create(aidOf(w[1]));
                    byte[] a = hex(aidOf(w[1]));
                    byte[] data = hex(w[2]);
                    // As a card hands it to install(): AID, control information,
                    // applet data, each with its length in front.
                    byte[] par = new byte[a.length + data.length + 3];
                    par[0] = (byte) a.length;
                    System.arraycopy(a, 0, par, 1, a.length);
                    par[a.length + 1] = 0;
                    par[a.length + 2] = (byte) data.length;
                    System.arraycopy(data, 0, par, a.length + 3, data.length);
                    sim.installApplet(aid, classOf(w[1]), par, (short) 0, (byte) par.length);
                    out.println("ok");
                } else if (installed.isEmpty()) {
                    out.println("error not installed");
                } else {
                    ResponseAPDU r = sim.transmitCommand(new CommandAPDU(hex(line)));
                    out.println(hex(r.getBytes()));
                }
            } catch (RuntimeException e) {
                out.println("error " + e.getClass().getSimpleName());
            }
            out.flush();
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * Runs the test applet in the jCardSim card simulator and compares what it
 * answers with the values written by model/make_vectors.py: the same values
 * the PC test uses, now through card commands.
 *
 * jCardSim runs the applet's ordinary class files. This shows that the library
 * works through the Java Card API as the simulator implements it (its SHA-256,
 * its transient arrays, its command buffer). It says nothing about the CAP
 * file, a real card, speed or memory.
 */
import com.kestosystems.javacard.pqctest.TestApplet;
import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;
import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import javacard.framework.AID;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

public final class RunInSimulator {

    private static final String AID_HEX = "F04B4553544F5051435401";
    private static final int CHUNK = 200;

    private static int checks = 0;
    private static int failures = 0;

    private static byte[] hex(String s) {
        if (s.equals("-")) {
            return new byte[0];
        }
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return b;
    }

    private static void fail(String what) {
        failures++;
        if (failures <= 20) {
            System.out.println("FAIL " + what);
        }
    }

    private static void same(String what, byte[] want, byte[] got) {
        checks++;
        if (!Arrays.equals(want, got)) {
            fail(what);
        }
    }

    private static byte[] digest(String name, byte[] data) {
        try {
            return MessageDigest.getInstance(name).digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** One card with one applet instance. */
    private static final class Card {
        private final CardSimulator sim = new CardSimulator();

        Card(int kemKeep, int lmsHeight, int lmsWidth) {
            AID aid = AIDUtil.create(AID_HEX);
            byte[] a = hex(AID_HEX);
            // As a card hands it to install(): AID, control information, applet data,
            // each with its length in front.
            byte[] par = new byte[a.length + 6];
            par[0] = (byte) a.length;
            System.arraycopy(a, 0, par, 1, a.length);
            par[a.length + 1] = 0;
            par[a.length + 2] = 3;
            par[a.length + 3] = (byte) kemKeep;
            par[a.length + 4] = (byte) lmsHeight;
            par[a.length + 5] = (byte) lmsWidth;
            sim.installApplet(aid, TestApplet.class, par, (short) 0, (byte) par.length);
            sim.selectApplet(aid);
        }

        /** Sends a command and returns its answer; anything but "success" is a failure. */
        byte[] send(String what, int ins, int p1p2, byte[] data) {
            ResponseAPDU r = sim.transmitCommand(
                    new CommandAPDU(0x80, ins, (p1p2 >> 8) & 0xFF, p1p2 & 0xFF, data));
            checks++;
            if (r.getSW() != 0x9000) {
                fail(what + ": status " + Integer.toHexString(r.getSW()));
            }
            return r.getData();
        }

        int status(int ins, int p1p2, byte[] data) {
            return sim.transmitCommand(new CommandAPDU(0x80, ins, (p1p2 >> 8) & 0xFF, p1p2 & 0xFF, data)).getSW();
        }

        byte[] read(String what, int which, int length) {
            byte[] out = new byte[length];
            for (int off = 0; off < length; off += CHUNK) {
                int n = Math.min(CHUNK, length - off);
                byte[] part = send(what, 0x40, off, new byte[] {(byte) which, (byte) n});
                System.arraycopy(part, 0, out, off, Math.min(n, part.length));
            }
            return out;
        }

        void write(String what, int ins, byte[] data) {
            for (int off = 0; off < data.length; off += CHUNK) {
                send(what, ins, off, Arrays.copyOfRange(data, off, Math.min(data.length, off + CHUNK)));
            }
        }
    }

    private static void keccak(Card card, String[] f, int line) {
        int rate = Integer.parseInt(f[1]);
        int suffix = Integer.parseInt(f[2]);
        byte[] msg = hex(f[3]);
        byte[] want = hex(f[5]);
        int alg = (suffix == 6) ? (rate == 136 ? 0 : 1) : (rate == 168 ? 2 : 3);
        String what = "keccak line " + line;
        // The message goes in over several commands, so the hash state has to
        // survive between commands.
        int first = Math.min(msg.length, 150);
        card.send(what, 0x10, alg << 8, Arrays.copyOfRange(msg, 0, first));
        for (int off = first; off < msg.length; off += CHUNK) {
            card.send(what, 0x11, 0, Arrays.copyOfRange(msg, off, Math.min(msg.length, off + CHUNK)));
        }
        // The output comes out in two commands where it is long enough.
        int a = Math.min(want.length, 100);
        int b = Math.min(want.length - a, 150);
        byte[] got = new byte[a + b];
        System.arraycopy(card.send(what, 0x12, a << 8, new byte[0]), 0, got, 0, a);
        if (b > 0) {
            System.arraycopy(card.send(what, 0x12, b << 8, new byte[0]), 0, got, a, b);
        }
        same(what, Arrays.copyOf(want, a + b), got);
    }

    private static void mlkem(Card card, String[] f, int line, String mode) {
        String what = "ml-kem line " + line + ", " + mode;
        byte[] dz = hex(f[1]);
        byte[] m = hex(f[2]);
        byte[] ek = hex(f[3]);
        byte[] dk = hex(f[4]);
        byte[] ct = hex(f[5]);
        byte[] ss = hex(f[6]);
        byte[] bad = hex(f[7]);
        byte[] badSs = hex(f[8]);

        same(what + ": hash of the public key", digest("SHA3-256", ek), card.send(what, 0x30, 0, dz));
        same(what + ": public key", ek, card.read(what, 1, ek.length));
        same(what + ": private key", dk, card.read(what, 2, dk.length));
        same(what + ": key check accepts", new byte[] {1}, card.send(what, 0x33, 0, new byte[0]));

        same(what + ": secret from encapsulation", ss, card.send(what, 0x31, 0, m));
        same(what + ": ciphertext", ct, card.read(what, 0, ct.length));
        same(what + ": secret from decapsulation", ss, card.send(what, 0x32, 0, new byte[0]));
        card.write(what, 0x41, bad);
        same(what + ": secret for a damaged ciphertext", badSs, card.send(what, 0x32, 0, new byte[0]));

        byte[] ekBad = ek.clone();
        ekBad[0] = (byte) 0xFF;
        ekBad[1] |= 0x0F;
        card.write(what, 0x42, ekBad);
        same(what + ": key check refuses a value of 4095", new byte[] {0}, card.send(what, 0x33, 0, new byte[0]));
    }

    private static Card lmsCard;
    private static String lmsKeyId = "";

    private static void lmsKey(String[] f, int line) {
        int height = Integer.parseInt(f[1]);
        int width = Integer.parseInt(f[2]);
        String what = "lms line " + line + ", height " + height + " W" + width;
        byte[] seed = hex(f[3]);
        byte[] id = hex(f[4]);
        lmsCard = new Card(0, height, width);
        byte[] key = new byte[48];
        System.arraycopy(seed, 0, key, 0, 32);
        System.arraycopy(id, 0, key, 32, 16);
        lmsCard.send(what, 0x20, 0, key);
        // The tree is built over several commands, in pieces of different sizes
        // and not in order.
        int half = 1 << (height - 1);
        int[][] parts = {{5, half - 5}, {0, 1}, {1, 4}};
        for (int[] part : parts) {
            byte[] d = {(byte) (part[0] >> 8), (byte) part[0], (byte) (part[1] >> 8), (byte) part[1]};
            lmsCard.send(what, 0x21, 0, d);
        }
        same(what + ": public key", hex(f[5]), lmsCard.send(what, 0x22, 0, new byte[0]));
        lmsKeyId = f[1] + " " + f[2] + " " + f[3] + " " + f[4];
    }

    private static void lmsSig(String[] f, int line) {
        String what = "lms line " + line + ", signature number " + f[5];
        if (!lmsKeyId.equals(f[1] + " " + f[2] + " " + f[3] + " " + f[4])) {
            fail(what + ": no key line before it");
            return;
        }
        int q = Integer.parseInt(f[5]);
        byte[] msg = hex(f[6]);
        byte[] want = hex(f[7]);
        byte[] answer = lmsCard.send(what, 0x23, q, msg);
        byte[] expect = new byte[34];
        expect[0] = (byte) (want.length >> 8);
        expect[1] = (byte) want.length;
        System.arraycopy(digest("SHA-256", want), 0, expect, 2, 32);
        same(what + ": length and the card's SHA-256 of it", expect, answer);
        same(what + ": signature", want, lmsCard.read(what, 0, want.length));
    }

    public static void main(String[] args) throws IOException {
        Card small = new Card(0, 5, 8);
        Card part = new Card(2, 5, 8);
        Card large = new Card(4, 5, 8);
        int[] kinds = new int[4];
        int line = 0;
        try (BufferedReader in = Files.newBufferedReader(Paths.get(args[0]), StandardCharsets.US_ASCII)) {
            String s;
            while ((s = in.readLine()) != null) {
                line++;
                String[] f = s.split(" ");
                switch (f[0]) {
                    case "keccak":
                        keccak(small, f, line);
                        kinds[0]++;
                        break;
                    case "mlkem":
                        mlkem(small, f, line, "small work array");
                        mlkem(part, f, line, "work array keeping two");
                        mlkem(large, f, line, "large work array");
                        kinds[1]++;
                        break;
                    case "lmskey":
                        lmsKey(f, line);
                        kinds[2]++;
                        break;
                    case "lmssig":
                        lmsSig(f, line);
                        kinds[3]++;
                        break;
                    default:
                        fail("line " + line + ": unknown kind " + f[0]);
                }
            }
        }
        // Refusals: an unknown command, a read past the end of a buffer, a
        // signature number the key does not have.
        checks += 3;
        if (small.status(0x7E, 0, new byte[0]) != 0x6D00) {
            fail("an unknown command was not refused");
        }
        if (small.status(0x40, 1500, new byte[] {1, (byte) 200}) != 0x6B00) {
            fail("a read past the end of the public key was not refused");
        }
        if (lmsCard != null && lmsCard.status(0x23, 0x7FFF, new byte[0]) == 0x9000) {
            fail("a signature number beyond the key was not refused");
        }

        System.out.println("keccak: " + kinds[0] + " cases, message and output over several commands");
        System.out.println("ml-kem: " + kinds[1] + " key pairs, each with three sizes of work array (keeping 0, 2 and 4)");
        System.out.println("lms: " + kinds[2] + " keys, " + kinds[3] + " signatures");
        System.out.println(checks + " checks in the simulator, " + failures + " failed");
        if (failures != 0 || checks == 0) {
            System.exit(1);
        }
    }
}

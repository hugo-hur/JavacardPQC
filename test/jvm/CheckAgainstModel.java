// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

/*
 * Runs the library on a PC, against the stubs in test/stubs, and compares its
 * output with the values written by model/make_vectors.py.
 *
 * This shows that the Java code computes what the checked models compute. It
 * says nothing about the CAP file, the card's own SHA-256, speed or memory.
 */
import com.kestosystems.javacard.pqc.Keccak;
import com.kestosystems.javacard.pqc.Lms;
import com.kestosystems.javacard.pqc.MlKem1024;
import java.io.BufferedReader;
import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Random;

public final class CheckAgainstModel {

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

    private static void same(String what, byte[] want, byte[] got, int gotOff) {
        checks++;
        if (!Arrays.equals(want, Arrays.copyOfRange(got, gotOff, gotOff + want.length))) {
            failures++;
            if (failures <= 20) {
                System.out.println("FAIL " + what);
            }
        }
    }

    private static void yes(String what, boolean ok) {
        checks++;
        if (!ok) {
            failures++;
            if (failures <= 20) {
                System.out.println("FAIL " + what);
            }
        }
    }

    /** A buffer with rubbish before and after, to catch a write outside the range. */
    private static byte[] padded(int len, Random rnd) {
        byte[] b = new byte[len + 2 * PAD];
        rnd.nextBytes(b);
        return b;
    }

    private static final int PAD = 7;

    private static void untouched(String what, byte[] buf, byte[] before, int len) {
        yes(what + ": bytes before the output changed",
                Arrays.equals(Arrays.copyOfRange(buf, 0, PAD), Arrays.copyOfRange(before, 0, PAD)));
        yes(what + ": bytes after the output changed",
                Arrays.equals(Arrays.copyOfRange(buf, PAD + len, buf.length),
                        Arrays.copyOfRange(before, PAD + len, before.length)));
    }

    private static void keccak(String[] f, int line) {
        Keccak k = new Keccak(new byte[Keccak.WORK_LEN]);
        short rate = Short.parseShort(f[1]);
        byte suffix = (byte) Integer.parseInt(f[2]);
        byte[] msg = hex(f[3]);
        int outLen = Integer.parseInt(f[4]);
        byte[] want = hex(f[5]);
        // In one piece.
        byte[] out = new byte[outLen];
        k.init(rate, suffix);
        k.absorb(msg, (short) 0, (short) msg.length);
        k.squeeze(out, (short) 0, (short) outLen);
        same("keccak line " + line, want, out, 0);
        // In uneven pieces, with one byte through absorbByte, and squeezed in two parts.
        Arrays.fill(out, (byte) 0);
        k.init(rate, suffix);
        int i = 0;
        int[] steps = {7, 200, 1};
        for (int n = 0; i < msg.length; n++) {
            int step = Math.min(steps[n % 3], msg.length - i);
            if (step == 1) {
                k.absorbByte(msg[i]);
            } else {
                k.absorb(msg, (short) i, (short) step);
            }
            i += step;
        }
        int a = outLen / 3;
        k.squeeze(out, (short) 0, (short) a);
        k.squeeze(out, (short) a, (short) (outLen - a));
        same("keccak in pieces, line " + line, want, out, 0);
    }

    /** A private static method of MlKem1024, for the checks of every input below. */
    private static MethodHandle handle(String name, Class<?>... args) throws ReflectiveOperationException {
        Method m = MlKem1024.class.getDeclaredMethod(name, args);
        m.setAccessible(true);
        return MethodHandles.lookup().unreflect(m);
    }

    /**
     * The arithmetic modulo Q, for every input it can get: reduce and
     * reduceCentered for every short, mul, add and sub for every pair in
     * [0, Q), compress for every value in [0, Q) and each d that is used.
     */
    private static void mlkemArithmetic() {
        final int q = 3329;
        try {
            MethodHandle reduce = handle("reduce", short.class);
            MethodHandle centered = handle("reduceCentered", short.class);
            MethodHandle center = handle("center", short.class);
            MethodHandle mul = handle("mul", short.class, short.class);
            MethodHandle add = handle("add", short.class, short.class);
            MethodHandle sub = handle("sub", short.class, short.class);
            MethodHandle compress = handle("compress", short.class, short.class);
            int bad = 0;
            for (int x = -32768; x < 32768; x++) {
                short r = (short) reduce.invokeExact((short) x);
                short c = (short) centered.invokeExact((short) x);
                if (r != Math.floorMod(x, q) || c < -1664 || c > 1664 || Math.floorMod(c - x, q) != 0) {
                    bad++;
                }
            }
            yes("reduce and reduceCentered of every short", bad == 0);
            bad = 0;
            for (int a = 0; a < q; a++) {
                short c = (short) center.invokeExact((short) a);
                if (c < -1664 || c > 1664 || Math.floorMod(c, q) != a) {
                    bad++;
                }
            }
            yes("center of every value below Q", bad == 0);
            int badMul = 0;
            int badAdd = 0;
            int badSub = 0;
            for (int a = 0; a < q; a++) {
                for (int b = 0; b < q; b++) {
                    if ((short) mul.invokeExact((short) a, (short) b) != a * b % q) {
                        badMul++;
                    }
                    if ((short) add.invokeExact((short) a, (short) b) != (a + b) % q) {
                        badAdd++;
                    }
                    if ((short) sub.invokeExact((short) a, (short) b) != Math.floorMod(a - b, q)) {
                        badSub++;
                    }
                }
            }
            yes("mul of every pair below Q", badMul == 0);
            yes("add of every pair below Q", badAdd == 0);
            yes("sub of every pair below Q", badSub == 0);
            bad = 0;
            for (int d : new int[] {1, 5, 11}) {
                for (int x = 0; x < q; x++) {
                    int want = (int) ((((long) x << d) + 1664) / q) % (1 << d);
                    if ((short) compress.invokeExact((short) x, (short) d) != want) {
                        bad++;
                    }
                }
            }
            yes("compress of every value below Q, d = 1, 5 and 11", bad == 0);
        } catch (Throwable e) {
            yes("ml-kem arithmetic: " + e, false);
        }
    }

    /** After a call, the work memory that call used must be all zero. */
    private static void cleared(String what, short[] poly, byte[] bytes, byte[] kw) {
        int used = poly.length >= MlKem1024.POLY_WORK_KEEP_LEN
                ? MlKem1024.POLY_WORK_KEEP_LEN : MlKem1024.POLY_WORK_LEN;
        boolean zero = true;
        for (int i = 0; i < used; i++) {
            zero &= poly[i] == 0;
        }
        for (byte b : bytes) {
            zero &= b == 0;
        }
        for (byte b : kw) {
            zero &= b == 0;
        }
        yes(what + ": work memory cleared", zero);
    }

    private static void mlkem(String[] f, int line, short polyLen, Random rnd) {
        String what = "ml-kem line " + line + ", " + polyLen + " shorts";
        byte[] dz = hex(f[1]);
        byte[] m = hex(f[2]);
        byte[] ekWant = hex(f[3]);
        byte[] dkWant = hex(f[4]);
        byte[] ctWant = hex(f[5]);
        byte[] ssWant = hex(f[6]);
        byte[] bad = hex(f[7]);
        byte[] badSs = hex(f[8]);
        // Work arrays start full of rubbish: nothing left in them may matter.
        short[] poly = new short[polyLen];
        for (int i = 0; i < poly.length; i++) {
            poly[i] = (short) rnd.nextInt(3329);
        }
        byte[] bytes = new byte[MlKem1024.BYTE_WORK_LEN];
        rnd.nextBytes(bytes);
        byte[] kw = new byte[Keccak.WORK_LEN];
        MlKem1024 kem = new MlKem1024(new Keccak(kw), poly, bytes);

        byte[] ek = padded(MlKem1024.EK_LEN, rnd);
        byte[] dk = padded(MlKem1024.DK_LEN, rnd);
        byte[] ek0 = ek.clone();
        byte[] dk0 = dk.clone();
        kem.keyGen(dz, (short) 0, ek, (short) PAD, dk, (short) PAD);
        cleared(what + ": keyGen", poly, bytes, kw);
        same(what + ": encapsulation key", ekWant, ek, PAD);
        same(what + ": decapsulation key", dkWant, dk, PAD);
        untouched(what + ": ek", ek, ek0, MlKem1024.EK_LEN);
        untouched(what + ": dk", dk, dk0, MlKem1024.DK_LEN);
        yes(what + ": checkEncapsKey accepts a good key", kem.checkEncapsKey(ek, (short) PAD));
        byte[] ekBad = ek.clone();
        ekBad[PAD] = (byte) 0xFF;
        ekBad[PAD + 1] |= 0x0F;
        yes(what + ": checkEncapsKey refuses a value of 4095", !kem.checkEncapsKey(ekBad, (short) PAD));

        byte[] ct = padded(MlKem1024.CT_LEN, rnd);
        byte[] ss = padded(MlKem1024.SS_LEN, rnd);
        byte[] ct0 = ct.clone();
        byte[] ss0 = ss.clone();
        kem.encaps(ek, (short) PAD, m, (short) 0, ct, (short) PAD, ss, (short) PAD);
        cleared(what + ": encaps", poly, bytes, kw);
        same(what + ": ciphertext", ctWant, ct, PAD);
        same(what + ": secret from encaps", ssWant, ss, PAD);
        untouched(what + ": ct", ct, ct0, MlKem1024.CT_LEN);
        untouched(what + ": ss", ss, ss0, MlKem1024.SS_LEN);

        byte[] out = padded(MlKem1024.SS_LEN, rnd);
        byte[] out0 = out.clone();
        kem.decaps(dk, (short) PAD, ct, (short) PAD, out, (short) PAD);
        cleared(what + ": decaps", poly, bytes, kw);
        same(what + ": secret from decaps", ssWant, out, PAD);
        untouched(what + ": decaps out", out, out0, MlKem1024.SS_LEN);
        same(what + ": decaps changed the ciphertext", ctWant, ct, PAD);
        kem.decaps(dk, (short) PAD, bad, (short) 0, out, (short) PAD);
        cleared(what + ": decaps of a damaged ciphertext", poly, bytes, kw);
        same(what + ": secret for a damaged ciphertext", badSs, out, PAD);
        same(what + ": decaps changed the key", dkWant, dk, PAD);
    }

    private static String lmsKeyId = "";
    private static Lms lms;
    private static byte[] lmsTree;

    private static void lmsKey(String[] f, int line) {
        byte height = Byte.parseByte(f[1]);
        byte w = Byte.parseByte(f[2]);
        byte[] seed = hex(f[3]);
        byte[] id = hex(f[4]);
        byte[] pubWant = hex(f[5]);
        lms = new Lms(height, w, new byte[Lms.WORK_LEN]);
        yes("lms line " + line + ": capacity", lms.capacity() == (short) (1 << height));
        lmsTree = new byte[lms.treeLength()];
        short half = (short) (lms.capacity() / 2);
        // Pairs in a mixed order: the documentation says any order works.
        for (short n = 0; n < half; n++) {
            short pair = (short) ((n * 7 + 3) % half);
            lms.generatePair(seed, (short) 0, id, (short) 0, lmsTree, (short) 0, pair);
        }
        lms.finishTree(id, (short) 0, lmsTree, (short) 0);
        byte[] pub = new byte[Lms.PUBLIC_KEY_LEN];
        yes("lms line " + line + ": public key length",
                lms.publicKey(id, (short) 0, lmsTree, (short) 0, pub, (short) 0) == Lms.PUBLIC_KEY_LEN);
        same("lms line " + line + ": public key, height " + height + " W" + w, pubWant, pub, 0);
        lmsKeyId = f[1] + " " + f[2] + " " + f[3] + " " + f[4];
    }

    private static void lmsSig(String[] f, int line, Random rnd) {
        String keyId = f[1] + " " + f[2] + " " + f[3] + " " + f[4];
        if (!keyId.equals(lmsKeyId)) {
            failures++;
            System.out.println("FAIL lms line " + line + ": no key line before this signature");
            return;
        }
        byte[] seed = hex(f[3]);
        byte[] id = hex(f[4]);
        short q = Short.parseShort(f[5]);
        byte[] msg = hex(f[6]);
        byte[] want = hex(f[7]);
        yes("lms line " + line + ": signatureLength", lms.signatureLength() == want.length);
        byte[] sig = padded(want.length, rnd);
        byte[] sig0 = sig.clone();
        // A call that fails half-way, with input already hashed (the message
        // reaches past its array), must not change the next signature.
        boolean threw = false;
        try {
            lms.sign(seed, (short) 0, id, (short) 0, lmsTree, (short) 0, q, msg, (short) 0,
                    (short) (msg.length + 1), sig, (short) PAD);
        } catch (RuntimeException e) {
            threw = true;
        }
        yes("lms line " + line + ": a message past its array is refused", threw);
        System.arraycopy(sig0, 0, sig, 0, sig.length);
        short len = lms.sign(seed, (short) 0, id, (short) 0, lmsTree, (short) 0, q, msg, (short) 0,
                (short) msg.length, sig, (short) PAD);
        yes("lms line " + line + ": returned length", len == want.length);
        same("lms line " + line + ": signature number " + q, want, sig, PAD);
        untouched("lms line " + line + ": sig", sig, sig0, want.length);
    }

    public static void main(String[] args) throws IOException {
        Random rnd = new Random(1);
        mlkemArithmetic();
        int line = 0;
        int[] kinds = new int[4];
        try (BufferedReader in = Files.newBufferedReader(Paths.get(args[0]), StandardCharsets.US_ASCII)) {
            String s;
            while ((s = in.readLine()) != null) {
                line++;
                String[] f = s.split(" ");
                switch (f[0]) {
                    case "keccak":
                        keccak(f, line);
                        kinds[0]++;
                        break;
                    case "mlkem":
                        mlkem(f, line, MlKem1024.POLY_WORK_LEN, rnd);
                        mlkem(f, line, MlKem1024.POLY_WORK_KEEP_LEN, rnd);
                        mlkem(f, line, (short) (MlKem1024.POLY_WORK_KEEP_LEN - 1), rnd);
                        kinds[1]++;
                        break;
                    case "lmskey":
                        lmsKey(f, line);
                        kinds[2]++;
                        break;
                    case "lmssig":
                        lmsSig(f, line, rnd);
                        kinds[3]++;
                        break;
                    default:
                        failures++;
                        System.out.println("FAIL line " + line + ": unknown kind " + f[0]);
                }
            }
        }
        System.out.println("keccak: " + kinds[0] + " cases, each whole and in pieces");
        System.out.println("ml-kem: " + kinds[1] + " key pairs, each with three sizes of work array");
        System.out.println("lms: " + kinds[2] + " keys, " + kinds[3] + " signatures");
        System.out.println(checks + " checks, " + failures + " failed");
        if (failures != 0 || checks == 0) {
            System.exit(1);
        }
    }
}

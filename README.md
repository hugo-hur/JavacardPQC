# javacard-pqc

Post-quantum and hash-based algorithms as Java Card library code. Nothing here
knows about any particular applet or product.

## Status

**The Java code compiles, computes the same values as the checked models on a
PC and inside the jCardSim card simulator, and converts to a CAP file for a
Java Card 3.0.5 card with the optional 32-bit `int` type. Keccak,
ML-KEM-1024 and LMS have run on one card, an NXP J3R180, with the same results
as the models; see "On a card" below. PqcToken has not run on a card.**

**The library needs 32-bit integers.** A card without `int` support refuses to
load it. An earlier version used only `byte` and `short`; on the J3R180 it
took 5 to 6 minutes per ML-KEM call, which was not usable, so it was dropped
on 2026-12-11 (it is in the history up to commit `710ad3a`).

Each algorithm has a Python model that does the same steps on the same arrays,
with the card's limits: values fit a 16-bit `short`, and the ML-KEM
multiplication fits a 32-bit `int`. The models are checked against outside
references (table below). The Java files are line-by-line counterparts of the
models, with one exception: Keccak's permutation is written out round by round
on `int` variables by `gen/make_keccak_permute.py` and is checked through its
output. `test/run_jvm_checks.sh` runs the Java on a PC and compares:
874 checks over 60 hash cases, 3 ML-KEM key pairs with five sizes of
work array, and LMS keys with their signatures (the RFC 8554 key of height 10
with `--slow`). The ML-KEM arithmetic modulo Q is checked for every input it
can get (every pair for multiplication), and `test/check_branch_free.py`
checks on the bytecode that it has no jumps and that nothing in MlKem1024
divides.

`ant cap` runs Oracle's converter and its verifier on the library, for Java
Card 3.0.5 with 32-bit integers allowed: 0 errors. Its card
components are about 12.2 KB (without the Descriptor component), 11.4 KB
of it code, most of that the written-out Keccak permutation.

`test/run_sim_checks.sh` runs the library inside the jCardSim card simulator,
through the commands of a test applet (`test/applet`): 1648 checks on
the same test values as the PC run, with three sizes of ML-KEM work array.
Here the card's classes are the simulator's, with its SHA-256, its transient
arrays and its command buffer; the hash state is carried from one command to
the next, and LMS keys are built over several commands. `ant testcap`
converts the test applet to a second CAP file that imports the library
package: 0 errors.

The simulator runs ordinary class files, not a CAP file, and says nothing
about a card's speed or memory. For what was seen on a card, see the next
section.

## On a card

On 2026-12-11 the library and the test applet were loaded with
GlobalPlatformPro v25.10.20 onto an NXP J3R180 (JCOP 4, Java Card 3.0.5),
through an ACS ACR39U reader, as two packages: the card loads and links them.
Every key, shared secret and ciphertext the card gave was compared with the
Python model, and a damaged ciphertext gave the model's rejection secret.
Times are per card command as the PC saw them, one run each:

| | earlier byte/short version | `int` Keccak only | `int` library, keeping 0 | keeping 2, as shorts | keeping 4, packed |
|---|---|---|---|---|---|
| One Keccak permutation | 3.1-3.4 s | 0.24 s | 0.24 s | | |
| ML-KEM key generation | 299 s | 59 s | 37.6 s | 37.7 s | 37.5 s |
| ML-KEM encapsulation | 347 s | 89 s | 45.6 s | 39.3 s | 35.4 s |
| ML-KEM decapsulation | 355 s | 98 s | 45.7 s | 39.4 s | 35.5 s |
| the same, damaged ciphertext | 355 s | 98 s | 45.6 s | 39.4 s | 35.5 s |
| ML-KEM key check | 0.4 s | 0.4 s | 0.4 s | | 0.4 s |

"Keeping" is how many polynomials of the encryption vector the ML-KEM work
array has room for (see below). "As shorts" was the way of commit `12db797`,
512 bytes a polynomial; now they are kept packed, 384 bytes each. The byte-wise Keccak of the earlier version
was most of its time: a key generation does 69 permutations, an encapsulation
or decapsulation 86.

**Memory.** The J3R180 has about 3.6 KB of transient memory for applets,
one pool for memory cleared on deselect and on reset. Measured with the test
applet's free-memory command:

- At `12db797` (Keccak 252 bytes, LMS 121, ML-KEM 256 + 1536 + a 64-byte
  input copy), keeping none left 1392 bytes free cleared on deselect and 1405
  cleared on reset; keeping two as shorts (1024 bytes more) left 384 and 50.
  Three or four did not install (status 6F00), cleared on deselect or on reset.
- Now (Keccak 204 bytes, no input copy, the four polynomials packed in 1536
  bytes) the test applet installed without LMS keeps all four and leaves 336
  bytes free cleared on deselect and 338 on reset. With LMS as well it did not
  install (6F00), though LMS's work array is only 121 bytes. Its two SHA-256
  objects seem to take transient memory of their own: with LMS installed and
  no ML-KEM polynomials kept, only 98 bytes cleared on reset were free.

**LMS** (height 5, W4, the test applet keeping no ML-KEM polynomials), one
run of the key and three signatures:

| | Time |
|---|---|
| One key step (`generatePair`, two leaves, about 2149 SHA-256 calls) | 5.84 s, so about 2.7 ms per call |
| The whole key of height 5 (16 steps) | 93 s |
| `finishTree` | 0.18 s |
| A signature (2348 bytes) | 4.74-4.81 s |

The public key equalled the model's, and every signature passed the separate
RFC 8554 verifier in `model/run_checks.py`. Nearly all the time is the card's
SHA-256 calls, so LMS keeps its `short` arithmetic: `int` would not make the
hashing faster. Not measured: height 10 and W8; at 2.7 ms a call a height-10
W4 key would take about 50 minutes, and with W8 a key step about 47 s and a
signature about 35 s.

Not measured: how the remaining ML-KEM time divides between
arithmetic, Keccak and writes to persistent memory (the key and ciphertext
buffers of the test applet are persistent and are written byte by byte).

| Part | Java file | Model | What the model was checked against |
|---|---|---|---|
| SHA3-256, SHA3-512, SHAKE128, SHAKE256 | `Keccak.java` | `model/keccak.py` | Python's `hashlib`, 60 comparisons |
| ML-KEM-1024 (FIPS 203): key generation, encapsulation, decapsulation | `MlKem1024.java` | `model/mlkem.py` | OpenSSL 3.5: both keys, encapsulation, decapsulation and the answer to a damaged ciphertext, with no polynomial kept and with all four; and all five sizes of work array against each other |
| LMS (RFC 8554): key generation and signing, heights 5 and 10, W4 and W8 | `Lms.java` | `model/lms.py` | The public key of RFC 8554 Test Case 2 (height 10, W4), and a separate verifier written from the RFC |

Run the model checks, and then the Java against the models, with:

```bash
python3 model/run_checks.py --slow
```

```bash
test/run_jvm_checks.sh --slow
```

## Converting for a card

```bash
ant cap
```

This writes `build/cap/javacard-pqc.cap`, a library package without an applet.
Its package AID in `build.xml` is a placeholder from the private range.

It needs a JDK, Ant, and two downloads that are not in this repository. They
go into `tools/` and `sdk/`, which git ignores. As used on 2026-12-03, with
JDK 21:

| What | From | Version | SHA-256 |
|---|---|---|---|
| `tools/ant-javacard.jar` | github.com/martinpaljak/ant-javacard, release asset | v26.11.25 | `735123b5f1106e0c1f7285a19f639eb3985bbb08f2fc787ea4c7411011174dcf` |
| `sdk/mirror/jc320v26.1_kit` | github.com/martinpaljak/oracle_javacard_sdks, commit `b8a59c0e` | Oracle Java Card kit 26.1 | `lib/tools.jar`: `13ef49e51cac927e9924f2562ec66bde1a04cafd52da1cd0f2234646532a6269` |

The kit is Oracle's software under Oracle's licence; the mirror is kept by a
third party, the author of ant-javacard. Kits older than 25.0 are not listed
as working with JDK 21.

```bash
mkdir -p tools sdk
curl -fsSL -o tools/ant-javacard.jar https://github.com/martinpaljak/ant-javacard/releases/download/v26.11.25/ant-javacard.jar
git clone --depth 1 --filter=blob:none --sparse https://github.com/martinpaljak/oracle_javacard_sdks sdk/mirror
git -C sdk/mirror sparse-checkout set jc320v26.1_kit
```

## Running in a card simulator

```bash
test/run_sim_checks.sh --slow
```

This needs a jCardSim jar as `tools/jcardsim.jar` (or its path in
`JCARDSIM_JAR`). jCardSim (github.com/licel/jcardsim, Apache License 2.0)
publishes no release tags, so the jar used here was built from its source:
branch `master`, commit `caa8af2` of 2026-11-27, version 3.0.5-SNAPSHOT, with
Maven 3.9 and JDK 21. All 250 of its own tests passed. Its build wants the
Java Card 3.0.5 API as `$JC_CLASSIC_HOME/lib/api_classic.jar`; the file
`lib/api_classic-3.0.5.jar` of the kit above serves. With Maven 3.9 that jar
has to be put into the local Maven store before the build:

```bash
git clone https://github.com/licel/jcardsim && cd jcardsim && git checkout caa8af2
mkdir -p ../jc-api/lib && cp <kit>/lib/api_classic-3.0.5.jar ../jc-api/lib/api_classic.jar
export JC_CLASSIC_HOME="$PWD/../jc-api"
mvn -B install:install-file -Dfile="$JC_CLASSIC_HOME/lib/api_classic.jar" -DgroupId=oracle.javacard -DartifactId=api_classic -Dversion=3.0.5 -Dpackaging=jar
mvn -B package
cp target/jcardsim-3.0.5-SNAPSHOT.jar <this repository>/tools/jcardsim.jar
```

The test applet is for testing and measuring only. It reads out private keys
on request. Never install it on a card that holds anything real. Its commands
are listed at the top of `TestApplet.java`.

Not here: verification of LMS signatures (it runs off the card), HSS of more
than one level, and other ML-KEM sizes. PqcToken gives out one-level HSS.

## A generic token and its PKCS#11 module

`token/` makes the library usable by any program through PKCS#11, the
standard interface for cryptographic tokens. It has two parts:

1. **The PqcToken applet** (`token/applet`), on the card: one key of each kind,
   made inside the card and never given out.
   - An HSS signing key (RFC 8554, one level: an LMS tree of height 5 or 10).
     The card counts its signatures and commits the count before a signature
     leaves the card.
   - An ML-KEM-1024 key pair, for decapsulation, with a lifetime limit set at
     install.
   - A P-384 key pair, using the card's own elliptic-curve key agreement.
2. **The PKCS#11 module** (`token/pkcs11`), on the PC: a shared library
   (`libpqctoken-pkcs11.so`, C++23 with the standard C entry points) that turns
   PKCS#11 calls into the applet's card commands.

   | PKCS#11 | On the card |
   |---|---|
   | `C_GenerateKeyPair` with `CKM_HSS_KEY_PAIR_GEN`, `CKM_ML_KEM_KEY_PAIR_GEN`, `CKM_EC_KEY_PAIR_GEN` (P-384) | key generation |
   | `C_Sign` with `CKM_HSS` | HSS signature |
   | `C_DecapsulateKey` with `CKM_ML_KEM` (PKCS#11 3.2) | ML-KEM decapsulation |
   | `C_DeriveKey` with `CKM_ECDH1_DERIVE` (`CKD_NULL`) | P-384 key agreement |
   | `C_Login`, `C_FindObjects`, `C_GetAttributeValue` | PIN, keys, public keys |

   Shared secrets come back as session objects (generic secret keys). The
   module offers the 3.2 function table through `C_GetInterface` and the 2.40
   one through `C_GetFunctionList`. Public-key operations the host does
   itself (verification, encapsulation) are not offered.

PKCS#11 runs on the PC, never on the card: the same module serves the real
card and the simulator, and only the transport differs. Today the module
reaches only the simulator, chosen by environment variables (see the top of
`token/pkcs11/module.cpp`); a PC/SC card reader comes when the cards are here.

`token/pkcs11/pqc_pkcs11.h` is the part of the PKCS#11 3.2 interface the
module uses, written for this project. `token/pkcs11/check_header.py DIR`
compares it with the official OASIS 3.2 headers in DIR: the order and
argument counts of all 104 functions and every constant. Checked on
2026-12-04: no differences; the sizes of all its structures and the offsets
in the function tables were compared too.

```
make -C token/pkcs11                  build the module
sh token/test/run_checks.sh           the module against the applet in jCardSim
ant tokencap                          the applet as a CAP file
```

`token/test/check_module.py` loads the module with Python's ctypes, as any
program would, and checks 62 things: the interfaces, sessions, PIN and its
blocking, key generation and its refusals, attributes, HSS signatures checked
with the independent RFC 8554 verifier in `model/run_checks.py`, ML-KEM
decapsulation against an encapsulation by OpenSSL 3.5, P-384 key agreement
against OpenSSL, refusal of a point not on the curve, the decapsulation
limit, and signing until the key is used up. It was seen to fail with the
module signing one byte short, with the applet ignoring its decapsulation
limit, and with the module giving out a secret marked sensitive. `ant
tokencap`: 0 errors, about 3.6 KB of card components on top of the library.

Not shown: anything on a card; that a card refuses a P-384 point not on its
curve (jCardSim does); any PKCS#11 application other than the test.

## Layout

```
src/com/kestosystems/javacard/pqc/   the library: Keccak, MlKem1024, Lms
gen/make_keccak_permute.py           writes Keccak's permute() in src/
model/                               the Python models, their checks, and the
                                     test values for the Java (make_vectors.py)
test/jvm/                            runs the library on a PC against those values
test/check_branch_free.py            checks the ML-KEM bytecode for jumps and division
test/stubs/                          PC stand-ins for the card's own classes;
                                     never loaded onto a card
test/applet/                         a test applet: the library behind card commands
test/sim/                            runs that applet in the jCardSim simulator
token/applet/                        the PqcToken applet: HSS, ML-KEM-1024, P-384
token/pkcs11/                        its PKCS#11 module for the PC, and our
                                     PKCS#11 3.2 header with its check
token/sim/                           runs PqcToken in jCardSim for the module
token/test/                          the module, end to end, against the simulator
build.xml                            converts the library (ant cap), the test
                                     applet (ant testcap) and PqcToken (ant tokencap)
                                     to CAP files
```

## Rules the code follows

- Java Card API only, so the code that runs in a simulator is the code that
  runs on a card. First target: Java Card 3.0.5 (NXP J3R180).
- 32-bit `int` only where it pays: Keccak's permutation and the ML-KEM
  multiplication. Everything else is `byte` and `short`. Java Card 3.0.5 has
  no transient `int` arrays, so `int` values live in local variables only;
  `Keccak` keeps one small persistent table of round constants as `int`.
- Memory is allocated in constructors only, so at installation. Working
  arrays are handed in by the caller, who decides what kind of memory they are.
  They should be transient (RAM).
- The library starts no transaction of its own and keeps no counter.

## What a caller has to know

### LMS

- **The caller owns the signature number.** A number that signs two different
  messages gives the private key away. The applet records the next number,
  together with its own state, before a signature leaves the card.
- The private key is a 32-byte seed and a 16-byte identifier, both random and
  kept by the caller. One-time keys are derived as in RFC 8554 Appendix A.
- The randomizer of a signature is derived from the seed, so the same number
  on the same message gives the same signature again.
- Only the nodes above the leaves are stored: 32736 bytes for height 10, which
  fits one Java Card array (the limit is 32767 bytes). The leaf next to the
  signing leaf is computed again for every signature. That makes signing about
  three times as much work as with stored leaves.
- Key generation is done in steps (`generatePair`), one step per two leaves, so
  it can be spread over many commands.

### ML-KEM-1024

- **Side channels: no secret branches, but no masking.** No branch, loop
  count, division or remainder depends on a secret value. The arithmetic
  modulo Q chooses with masks instead of `if` and reduces without `%`, with a
  Barrett estimate `((x >>> 8) * 20158) >>> 18` and one masked subtraction
  (checked for every pair below Q); the bits of the message are taken and set without
  branches; the ciphertext check and implicit rejection do not branch on the
  result. Rejection sampling branches only on the public matrix seed. The
  work arrays and the Keccak state are cleared at the end of each call.
- **Not done:** masking or shuffling against power and electromagnetic
  analysis. The values still show in a trace, and an attacker who holds the
  card can train on a card of the same kind loaded with this public code. Not
  known: whether the card's interpreter takes the same time for one bytecode
  whatever its operands are. On the J3R180 a decapsulation of a valid and of a
  damaged ciphertext took the same time to 0.1 s (one run each); nothing
  finer was measured.
- The caller supplies the random bytes, so the functions are the "internal"
  ones of FIPS 203.
- Working memory is three polynomials (768 shorts, `POLY_WORK_LEN`) and at
  least 256 bytes (`BYTE_WORK_LEN`), plus 204 bytes for Keccak. At that size
  the secret vector of an encryption, four polynomials, is built again for
  each of its five uses.
- Each 384 bytes more of the byte work array keep one of those four
  polynomials, packed at 12 bits a value: built once per call, then unpacked
  for each use. 1792 bytes (`BYTE_WORK_KEEP_LEN`) keep all four. The results
  are the same bytes. Counted in the model, per call:

  | Polynomials kept | 0 | 1 | 2 | 3 | 4 |
  |---|---|---|---|---|---|
  | Byte work array | 256 | 640 | 1024 | 1408 | 1792 |
  | Encapsulation: multiplications | 36480 | 32896 | 29312 | 25728 | 22144 |
  | Encapsulation: Keccak permutations | 86 | 82 | 78 | 74 | 70 |
  | Decapsulation: multiplications | 43776 | 40192 | 36608 | 33024 | 29440 |
  | Decapsulation: Keccak permutations | 86 | 82 | 78 | 74 | 70 |

  Key generation is the same at every size. On the J3R180 the test applet
  keeps all four when installed without LMS (see "On a card").
- The work arrays and the Keccak state are cleared at the end of each call,
  but a call cut off by a card tear leaves them as they were. They hold secret
  values (the shared secret, the encryption randomness, the kept polynomials),
  so they should be transient arrays that only the applet can reach: the card
  clears those on deselect or reset.

## Open

- On a card, still to measure: LMS of height 10 and with W8, and PqcToken.
- LMS signing could avoid recomputing the neighbouring leaf, about two thirds
  of its hash calls, by storing the leaves (32 KB more for height 10).
- ML-KEM on the J3R180 still takes about 35 s per decapsulation. Ideas not
  tried: `mul` written into the NTT loops; packing keys and ciphertexts into
  RAM and copying them out once.
- Whether LMS and ML-KEM keeping all four fit in one applet on the J3R180
  (they did not in the test applet).
- A registered package AID in place of the placeholder.
- How an applet takes the library in: as a library package of its own on the
  card, or compiled into the applet's package. The J3R180 loads and links the
  first way (library and test applet as two CAP files).
- Build tool and the Java Card kit version to build against.
- LMS: whether to store the leaves, and whether to add HSS.

## Licence

Apache License 2.0, see `LICENSE` and `NOTICE`. Copyright 2026 Hugo Hurskainen.

The licence covers what is in this repository. Oracle's Java Card kit and
ant-javacard, which `ant cap` needs, are not part of it and have their own
licences.

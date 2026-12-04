# javacard-pqc

Post-quantum and hash-based algorithms as Java Card library code. Nothing here
knows about any particular applet or product.

## Status

**The Java code compiles, computes the same values as the checked models on a
PC and inside the jCardSim card simulator, and converts to a CAP file for a
Java Card 3.0.5 card without 32-bit integers. It has never been run on a card.**

Each algorithm has a Python model that does the same steps on the same arrays,
with the same 16-bit limits. The models are checked against outside references
(table below). The Java files are line-by-line counterparts of the models, and
`test/run_jvm_checks.sh` runs the Java on a PC and compares: 706 checks over
60 hash cases, 3 ML-KEM key pairs with each size of work array, and 3 LMS keys
with 71 signatures, one of them the RFC 8554 key of height 10. The ML-KEM
arithmetic modulo Q is checked for every input it can get (every pair for
multiplication), and `test/check_branch_free.py` checks on the bytecode that
it has no jumps and that nothing in MlKem1024 divides.

`ant cap` runs Oracle's converter and its verifier on the library, for Java
Card 3.0.5 and with 32-bit integers switched off: 0 errors. The CAP file's
components for the card are about 6.9 KB, 5.2 KB of it code. That the
converter does refuse 32-bit integers was checked with a scratch copy that
used one.

`test/run_sim_checks.sh` runs the library inside the jCardSim card simulator,
through the commands of a test applet (`test/applet`): 1577 checks on the same
test values as the PC run. Here the card's classes are the simulator's, with
its SHA-256, its transient arrays and its command buffer; the hash state is
carried from one command to the next, and LMS keys are built over several
commands. `ant testcap` converts the test applet to a second CAP file that
imports the library package: 0 errors, about 1.9 KB.

What none of this shows: anything about a card. Its own SHA-256, its speed,
its memory, and whether it loads the CAP files. The simulator runs ordinary
class files, not a CAP file, so the CAP files have never been executed
anywhere.

| Part | Java file | Model | What the model was checked against |
|---|---|---|---|
| SHA3-256, SHA3-512, SHAKE128, SHAKE256 | `Keccak.java` | `model/keccak.py` | Python's `hashlib`, 60 comparisons |
| ML-KEM-1024 (FIPS 203): key generation, encapsulation, decapsulation | `MlKem1024.java` | `model/mlkem.py` | OpenSSL 3.5: both keys, encapsulation, decapsulation and the answer to a damaged ciphertext, with each of the two sizes of work array; and the two sizes against each other |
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
- Only `byte` and `short`. No 32-bit integers, which are optional on a card.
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
  modulo Q chooses with masks instead of `if` and reduces without `%`, using
  4096 = 767 mod Q; the bits of the message are taken and set without
  branches; the ciphertext check and implicit rejection do not branch on the
  result. Rejection sampling branches only on the public matrix seed. The
  work arrays and the Keccak state are cleared at the end of each call.
- **Not done:** masking or shuffling against power and electromagnetic
  analysis. The values still show in a trace, and an attacker who holds the
  card can train on a card of the same kind loaded with this public code. Not
  known: whether the card's interpreter takes the same time for one bytecode
  whatever its operands are. No timing has been measured on a card.
- The caller supplies the random bytes, so the functions are the "internal"
  ones of FIPS 203.
- Working memory is three polynomials (768 shorts) and 256 bytes, plus 252
  bytes for Keccak. To stay that small, the secret vector of an encryption is
  built again for each of its five uses.
- Handing in a short work array of 1792 shorts (`POLY_WORK_KEEP_LEN`, 2048
  bytes more) makes encapsulation and decapsulation build that vector once and
  keep it. The results are the same bytes. Counted in the model, per call:

  | | Multiplications, small | kept | Keccak permutations, small | kept |
  |---|---|---|---|---|
  | Encapsulation | 36480 | 22144 (39% fewer) | 86 | 70 (19% fewer) |
  | Decapsulation | 43776 | 29440 (33% fewer) | 86 | 70 (19% fewer) |

  These are counts of operations, not times. Speed on a card is not measured
  and is expected to be slow in both modes. Key generation is the same in both.
- The work arrays are not wiped after a call. They hold secret values (the
  shared secret, the encryption randomness and, in the larger array, the
  vector), so they should be transient arrays that only the applet can reach.

## Open

- Load the CAP files onto a card and run the test applet there. Nothing here
  has run on a card. First things to measure: time per LMS pair and per
  signature, time of the three ML-KEM calls, and whether the large ML-KEM work
  array can be allocated at all.
- A registered package AID in place of the placeholder.
- Speed and memory on a real card.
- How an applet takes the library in: as a library package of its own on the
  card, or compiled into the applet's package. The converter accepts the first
  way (the test applet imports the library package); whether a card loads and
  links the two CAP files is not tested.
- Build tool and the Java Card kit version to build against.
- LMS: whether to store the leaves, and whether to add HSS.
- A faster variant for cards that do have 32-bit integers.

## Licence

Apache License 2.0, see `LICENSE` and `NOTICE`. Copyright 2026 Hugo Hurskainen.

The licence covers what is in this repository. Oracle's Java Card kit and
ant-javacard, which `ant cap` needs, are not part of it and have their own
licences.

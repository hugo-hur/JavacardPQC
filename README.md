# javacard-pqc

Post-quantum and hash-based algorithms as Java Card library code. Nothing here
knows about any particular applet or product.

## Status

**The Java code has never been compiled or run.** It was written on a machine
without Java. What has been checked is a Python model of each algorithm that
does the same steps on the same arrays, with the same 16-bit limits. The Java
files are line-by-line counterparts of those models. Until the Java code has
been compiled, converted to a CAP file and tested, treat it as a draft.

| Part | Java file | Model | What the model was checked against |
|---|---|---|---|
| SHA3-256, SHA3-512, SHAKE128, SHAKE256 | `Keccak.java` | `model/keccak.py` | Python's `hashlib`, 60 comparisons |
| ML-KEM-1024 (FIPS 203): key generation, encapsulation, decapsulation | `MlKem1024.java` | `model/mlkem.py` | OpenSSL 3.5: both keys, encapsulation, decapsulation and the answer to a damaged ciphertext |
| LMS (RFC 8554): key generation and signing, heights 5 and 10, W4 and W8 | `Lms.java` | `model/lms.py` | The public key of RFC 8554 Test Case 2 (height 10, W4), and a separate verifier written from the RFC |

Run the model checks with:

```bash
python3 model/run_checks.py --slow
```

Not here: verification of LMS signatures (it runs off the card), HSS (several
LMS trees in levels), and other ML-KEM sizes.

## Layout

```
src/com/kestosystems/javacard/pqc/   the library: Keccak, MlKem1024, Lms
model/                               the Python models and their checks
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

- **No protection against timing or power analysis.** Do not hold a real key
  with this code before that has been dealt with.
- The caller supplies the random bytes, so the functions are the "internal"
  ones of FIPS 203.
- Working memory is three polynomials (768 shorts) and 256 bytes, plus 252
  bytes for Keccak. To stay that small, some vectors are computed several
  times. Speed on a card is not measured and is expected to be slow.

## Open

- Compile, convert and test the Java code. Nothing below can be settled before.
- Speed and memory on a real card.
- Licence.
- How an applet takes the library in: as a library package of its own on the
  card, or compiled into the applet's package.
- Build tool and the Java Card kit version to build against.
- LMS: whether to store the leaves, and whether to add HSS.
- A faster variant for cards that do have 32-bit integers.

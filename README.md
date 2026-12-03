# javacard-pqc

Post-quantum and hash-based algorithms as Java Card library code. Nothing here
knows about any particular applet or product.

## Status

**The Java code compiles and, run on a PC, computes the same values as the
checked models. It has never been converted to a CAP file and never run on a
card or in a card simulator.**

Each algorithm has a Python model that does the same steps on the same arrays,
with the same 16-bit limits. The models are checked against outside references
(table below). The Java files are line-by-line counterparts of the models, and
`test/run_jvm_checks.sh` runs the Java on a PC and compares: 664 checks over
60 hash cases, 3 ML-KEM key pairs with each size of work array, and 3 LMS keys
with 71 signatures, one of them the RFC 8554 key of height 10.

What that run does not show:

- Whether the Java Card converter accepts the code. A scan of the compiled
  classes found no instruction that needs 32-bit integers, long, float or
  double; the converter has more rules than that.
- Anything about a card: its own SHA-256, its speed, its memory. On the PC the
  card's classes are replaced by the small stubs in `test/stubs`.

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

Not here: verification of LMS signatures (it runs off the card), HSS (several
LMS trees in levels), and other ML-KEM sizes.

## Layout

```
src/com/kestosystems/javacard/pqc/   the library: Keccak, MlKem1024, Lms
model/                               the Python models, their checks, and the
                                     test values for the Java (make_vectors.py)
test/jvm/                            runs the library on a PC against those values
test/stubs/                          PC stand-ins for the card's own classes;
                                     never loaded onto a card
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

- Convert the Java code to a CAP file and test it in a simulator and on a card.
- Speed and memory on a real card.
- Licence.
- How an applet takes the library in: as a library package of its own on the
  card, or compiled into the applet's package.
- Build tool and the Java Card kit version to build against.
- LMS: whether to store the leaves, and whether to add HSS.
- A faster variant for cards that do have 32-bit integers.

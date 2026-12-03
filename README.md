# javacard-pqc

Post-quantum and hash-based algorithms as Java Card library code. Nothing here
knows about any particular applet or product.

Status: empty. No code yet, nothing built, nothing tested.

## Planned contents

| Part | What | Needed for |
|---|---|---|
| LMS | Key generation and signing, RFC 8554 / NIST SP 800-208, on the card's own SHA-256 | A card that signs with a fixed supply of signatures |
| ML-KEM-1024 | Key generation, encapsulation, decapsulation, FIPS 203 | A card that holds a decryption key |
| SHA-3 / SHAKE | Keccak, FIPS 202 | ML-KEM, and cards without SHA-3 of their own |

Verification of LMS signatures is not planned here. It runs off the card.

## Rules for the code

- Java Card API only, so the code that runs in a simulator is the code that
  runs on a card.
- First target: Java Card 3.0.5 (NXP J3R180).
- No memory is allocated after installation. The caller hands in the working
  buffers.
- The library starts no transaction of its own. An LMS signature number is
  used once only, so the caller records the new number, together with its own
  state, before a signature leaves the card.
- Every algorithm is tested against the published test values of its standard.

## Open

- Licence.
- How an applet takes the library in: as a library package of its own on the
  card, or compiled into the applet's package.
- Build tool and the Java Card kit version to build against.
- LMS parameters to support first.

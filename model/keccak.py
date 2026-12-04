# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen

"""Model of src/.../Keccak.java: the same steps on the same byte arrays.

Only bytes and 16-bit values are used, as on a card without 32-bit integers.
Checked against Python's hashlib by run_checks.py.
"""


class Keccak:
    SHA3_256_RATE = 136
    SHA3_512_RATE = 72
    SHAKE128_RATE = 168
    SHAKE256_RATE = 136
    SUFFIX_SHA3 = 0x06
    SUFFIX_SHAKE = 0x1F

    def __init__(self):
        self.st = bytearray(200)   # 25 lanes of 8 bytes, least significant byte first
        self.bc = bytearray(40)    # scratch: five lanes
        self.lane = bytearray(8)
        self.rc = bytearray(192)   # 24 round constants
        self.piln = bytearray(24)  # lane order of the rho/pi step
        self.rotc = bytearray(24)  # rotation of each lane in that order
        self.pos = 0
        self.rate = 0
        self.suffix = 0
        self.squeezing = 0

        lfsr = 1
        for rnd in range(24):
            for j in range(7):
                bitpos = (1 << j) - 1
                if lfsr & 1:
                    self.rc[rnd * 8 + (bitpos >> 3)] ^= 1 << (bitpos & 7)
                if lfsr & 0x80:
                    lfsr = ((lfsr << 1) ^ 0x71) & 0xFF
                else:
                    lfsr = lfsr << 1
        x, y = 1, 0
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            self.piln[t] = x + 5 * y
            self.rotc[t] = ((t + 1) * (t + 2) // 2) % 64

    def permute(self):
        st, bc, lane = self.st, self.bc, self.lane
        for rnd in range(24):
            # theta
            for i in range(40):
                bc[i] = st[i] ^ st[40 + i] ^ st[80 + i] ^ st[120 + i] ^ st[160 + i]
            for x in range(5):
                x4 = 8 * ((x + 4) % 5)
                x1 = 8 * ((x + 1) % 5)
                for b in range(8):
                    d = bc[x4 + b] ^ ((bc[x1 + b] << 1) & 0xFF) ^ (bc[x1 + ((b + 7) & 7)] >> 7)
                    o = 8 * x + b
                    for _ in range(5):
                        st[o] ^= d
                        o += 40
            # rho and pi
            for b in range(8):
                lane[b] = st[8 + b]
            for i in range(24):
                j = self.piln[i] * 8
                n = self.rotc[i]
                bs = n >> 3
                s = n & 7
                for b in range(8):
                    bc[b] = st[j + b]
                for b in range(8):
                    v = ((lane[b] << s) & 0xFF) | (lane[(b + 7) & 7] >> (8 - s))
                    st[j + ((b + bs) & 7)] = v
                for b in range(8):
                    lane[b] = bc[b]
            # chi
            for row in range(0, 200, 40):
                for i in range(40):
                    bc[i] = st[row + i]
                for x in range(5):
                    x1 = 8 * ((x + 1) % 5)
                    x2 = 8 * ((x + 2) % 5)
                    for b in range(8):
                        st[row + 8 * x + b] = bc[8 * x + b] ^ ((~bc[x1 + b] & 0xFF) & bc[x2 + b])
            # iota
            for b in range(8):
                st[b] ^= self.rc[8 * rnd + b]

    def wipe(self):
        """Clear state, scratch and counters, as Keccak.wipe does."""
        for buf in (self.st, self.bc, self.lane):
            for i in range(len(buf)):
                buf[i] = 0
        self.pos = self.rate = self.suffix = self.squeezing = 0

    def init(self, rate, suffix):
        for i in range(200):
            self.st[i] = 0
        self.pos = 0
        self.rate = rate
        self.suffix = suffix
        self.squeezing = 0

    def absorb(self, buf, off, length):
        for i in range(length):
            self.st[self.pos] ^= buf[off + i]
            self.pos += 1
            if self.pos == self.rate:
                self.permute()
                self.pos = 0

    def absorb_byte(self, b):
        self.st[self.pos] ^= b
        self.pos += 1
        if self.pos == self.rate:
            self.permute()
            self.pos = 0

    def squeeze(self, out, off, length):
        if not self.squeezing:
            self.st[self.pos] ^= self.suffix
            self.st[self.rate - 1] ^= 0x80
            self.permute()
            self.pos = 0
            self.squeezing = 1
        for i in range(length):
            if self.pos == self.rate:
                self.permute()
                self.pos = 0
            out[off + i] = self.st[self.pos]
            self.pos += 1

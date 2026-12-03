# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen

"""Model of src/.../Lms.java: LMS key generation and signing (RFC 8554).

One tree, SHA-256, private keys derived from a seed as in RFC 8554 Appendix A.
Same steps and same buffers as the card code. Checked by run_checks.py against
the key of RFC 8554 Test Case 2 and against a separate verifier.

Stored tree: only the nodes above the leaves, node r at 32 * (r - 1), so a
tree of height 10 is 32736 bytes and fits one Java Card array. The leaf next
to the signing leaf is computed again for every signature.
"""
import hashlib

D_PBLC = 0x8080
D_MESG = 0x8181
D_LEAF = 0x8282
D_INTR = 0x8383
I_RANDOMIZER = 0xFFFD     # index used to derive the randomizer C from the seed
# layout of the work array
W_I, W_Q, W_IDX, W_J, W_TMP, HB_LEN = 0, 16, 20, 22, 23, 55
W_MSG, W_CKSM, W_K, WORK_LEN = 55, 87, 89, 121


class Sha256:
    """Stands in for javacard.security.MessageDigest."""

    def __init__(self):
        self.h = hashlib.sha256()

    def update(self, buf, off, length):
        self.h.update(bytes(buf[off:off + length]))

    def do_final(self, buf, off, length, out, out_off):
        self.h.update(bytes(buf[off:off + length]))
        out[out_off:out_off + 32] = self.h.digest()
        self.h = hashlib.sha256()


class Lms:
    def __init__(self, height, w, work):
        assert height in (5, 10) and w in (4, 8)
        self.md1 = Sha256()
        self.md2 = Sha256()
        self.work = work
        self.h = height
        self.w = w
        self.lms_type = 5 if height == 5 else 6
        if w == 4:
            self.ots_type, self.p, self.u, self.ls = 3, 67, 64, 4
        else:
            self.ots_type, self.p, self.u, self.ls = 4, 34, 32, 0

    def tree_length(self):
        return 32 * ((1 << self.h) - 1)

    def public_key_length(self):
        return 56

    def signature_length(self):
        return 12 + 32 * (self.p + 1) + 32 * self.h

    # ---- pieces ------------------------------------------------------------
    def _header(self, ident, i_off, number, idx):
        wk = self.work
        for i in range(16):
            wk[W_I + i] = ident[i_off + i]
        wk[W_Q] = 0
        wk[W_Q + 1] = 0
        wk[W_Q + 2] = (number >> 8) & 0xFF
        wk[W_Q + 3] = number & 0xFF
        wk[W_IDX] = (idx >> 8) & 0xFF
        wk[W_IDX + 1] = idx & 0xFF

    def _secret(self, seed, seed_off, idx):
        """work[W_TMP..] = H(I || q || idx || 0xff || SEED); I and q are in place."""
        wk = self.work
        wk[W_IDX] = (idx >> 8) & 0xFF
        wk[W_IDX + 1] = idx & 0xFF
        wk[W_J] = 0xFF
        for i in range(32):
            wk[W_TMP + i] = seed[seed_off + i]
        self.md1.do_final(wk, 0, HB_LEN, wk, W_TMP)

    def _chain(self, start, end):
        wk = self.work
        for j in range(start, end):
            wk[W_J] = j
            self.md1.do_final(wk, 0, HB_LEN, wk, W_TMP)

    def _coef(self, i):
        wk = self.work
        if self.w == 8:
            return wk[W_MSG + i]
        b = wk[W_MSG + (i >> 1)]
        return (b & 0x0F) if (i & 1) else (b >> 4)

    def _leaf(self, seed, seed_off, ident, i_off, q, out, out_off):
        wk = self.work
        self._header(ident, i_off, q, D_PBLC)
        self.md2.update(wk, 0, W_J)
        steps = (1 << self.w) - 1
        for i in range(self.p):
            self._secret(seed, seed_off, i)
            self._chain(0, steps)
            self.md2.update(wk, W_TMP, 32)
        self.md2.do_final(wk, 0, 0, wk, W_K)
        self._header(ident, i_off, (1 << self.h) + q, D_LEAF)
        self.md1.update(wk, 0, W_J)
        self.md1.do_final(wk, W_K, 32, out, out_off)

    # ---- key generation ----------------------------------------------------
    def generate_pair(self, seed, seed_off, ident, i_off, tree, tree_off, pair):
        """One step of key generation: the node above leaves 2*pair and 2*pair + 1."""
        wk = self.work
        r = (1 << (self.h - 1)) + pair
        slot = tree_off + 32 * (r - 1)
        self._leaf(seed, seed_off, ident, i_off, 2 * pair, tree, slot)
        self._leaf(seed, seed_off, ident, i_off, 2 * pair + 1, wk, W_MSG)
        self._header(ident, i_off, r, D_INTR)
        self.md1.update(wk, 0, W_J)
        self.md1.update(tree, slot, 32)
        self.md1.do_final(wk, W_MSG, 32, tree, slot)

    def finish_tree(self, ident, i_off, tree, tree_off):
        """After every pair: the rest of the tree, up to the root."""
        wk = self.work
        r = (1 << (self.h - 1)) - 1
        while r >= 1:
            self._header(ident, i_off, r, D_INTR)
            self.md1.update(wk, 0, W_J)
            self.md1.do_final(tree, tree_off + 32 * (2 * r - 1), 64, tree, tree_off + 32 * (r - 1))
            r -= 1

    def public_key(self, ident, i_off, tree, tree_off, out, off):
        for i in range(8):
            out[off + i] = 0
        out[off + 3] = self.lms_type
        out[off + 7] = self.ots_type
        for i in range(16):
            out[off + 8 + i] = ident[i_off + i]
        for i in range(32):
            out[off + 24 + i] = tree[tree_off + i]
        return 56

    # ---- signing -----------------------------------------------------------
    def sign(self, seed, seed_off, ident, i_off, tree, tree_off, q, msg, msg_off, msg_len, sig, off):
        """Signature number q on msg. q must never be used for two messages."""
        wk = self.work
        assert 0 <= q < (1 << self.h)
        for i in range(8):
            sig[off + i] = 0
        sig[off + 2] = (q >> 8) & 0xFF
        sig[off + 3] = q & 0xFF
        sig[off + 7] = self.ots_type
        # randomizer C, derived from the seed
        self._header(ident, i_off, q, 0)
        self._secret(seed, seed_off, I_RANDOMIZER)
        for i in range(32):
            sig[off + 8 + i] = wk[W_TMP + i]
        # Q = H(I || q || D_MESG || C || message), then its checksum
        wk[W_IDX] = (D_MESG >> 8) & 0xFF
        wk[W_IDX + 1] = D_MESG & 0xFF
        self.md1.update(wk, 0, W_J)
        self.md1.update(sig, off + 8, 32)
        self.md1.do_final(msg, msg_off, msg_len, wk, W_MSG)
        total = 0
        for i in range(self.u):
            total += (1 << self.w) - 1 - self._coef(i)
        total = total << self.ls
        wk[W_CKSM] = (total >> 8) & 0xFF
        wk[W_CKSM + 1] = total & 0xFF
        # one chain per digit
        o = off + 40
        for i in range(self.p):
            a = self._coef(i)
            self._secret(seed, seed_off, i)
            self._chain(0, a)
            for k in range(32):
                sig[o + k] = wk[W_TMP + k]
            o += 32
        sig[o] = 0
        sig[o + 1] = 0
        sig[o + 2] = 0
        sig[o + 3] = self.lms_type
        o += 4
        # the path: the neighbouring leaf is computed, the rest is read from the tree
        self._leaf(seed, seed_off, ident, i_off, q ^ 1, sig, o)
        o += 32
        r = ((1 << self.h) + q) >> 1
        while r > 1:
            src = tree_off + 32 * ((r ^ 1) - 1)
            for k in range(32):
                sig[o + k] = tree[src + k]
            o += 32
            r >>= 1
        return o - off

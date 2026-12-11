#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen
"""Drives the token PKCS#11 module end to end, the way any application would:
the module is loaded with ctypes, found through C_GetInterface, and talks to the
token applets (ML-KEM, P-384, HSS: one per algorithm, sharing the card's PIN)
in jCardSim. Run by token/test/run_checks.sh.

What is checked against something other than this project's own code:
  * HSS signatures, with the LMS verifier of model/run_checks.py, written from
    RFC 8554 (independent of the card's signer);
  * ML-KEM-1024 decapsulation, against an encapsulation by OpenSSL 3.5;
  * P-384 key agreement, against OpenSSL.

  python3 token/test/check_module.py <module.so>            all three applets
  python3 token/test/check_module.py <module.so> --ec-only  the P-384 one, no PIN
with PQCTOKEN_SIM_CLASSPATH set (the script sets PQCTOKEN_SIM_INSTALL itself).
"""
import ctypes as C
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "model"))
from run_checks import lms_verify  # noqa: E402

PIN = b"4711"
HEIGHT, WIDTH, UNWRAPS = 5, 4, 3
EC_ONLY = "--ec-only" in sys.argv[2:]
# The ML-KEM applet is installed first and sets the card's PIN; the others use it.
os.environ["PQCTOKEN_SIM_INSTALL"] = "ec:00" if EC_ONLY else ",".join((
    "mlkem:" + bytes([UNWRAPS >> 8, UNWRAPS & 0xff, len(PIN)]).hex() + PIN.hex(),
    "ec:00",
    "hss:" + bytes([HEIGHT, WIDTH, 0]).hex()))

# ---- the parts of pqc_pkcs11.h this test needs ------------------------------------

ULONG = C.c_ulong


def constants():
    text = open(os.path.join(ROOT, "token", "pkcs11", "pqc_pkcs11.h")).read()
    k = {m.group(1): int(m.group(2), 0)
         for m in re.finditer(r"^#define\s+(CK[A-Z]_\w+)\s+(0x[0-9A-Fa-f]+|\d+)UL", text, re.M)}
    names = re.findall(r"X\((C_\w+),", text.replace("\\\n", " "))
    return k, names


K, FUNCTIONS = constants()
assert len(FUNCTIONS) == 104


class Version(C.Structure):
    _fields_ = [("major", C.c_ubyte), ("minor", C.c_ubyte)]


class Interface(C.Structure):
    _fields_ = [("name", C.c_char_p), ("functions", C.c_void_p), ("flags", ULONG)]


class Attribute(C.Structure):
    _fields_ = [("type", ULONG), ("value", C.c_void_p), ("len", ULONG)]


class Mechanism(C.Structure):
    _fields_ = [("mechanism", ULONG), ("parameter", C.c_void_p), ("len", ULONG)]


class EcdhParams(C.Structure):
    _fields_ = [("kdf", ULONG), ("shared_len", ULONG), ("shared", C.c_void_p),
                ("public_len", ULONG), ("public", C.c_void_p)]


class TokenInfo(C.Structure):
    _fields_ = [("label", C.c_ubyte * 32), ("manufacturer", C.c_ubyte * 32), ("model", C.c_ubyte * 16),
                ("serial", C.c_ubyte * 16), ("flags", ULONG)] + [(f"u{i}", ULONG) for i in range(10)] + \
               [("hw", Version), ("fw", Version), ("time", C.c_ubyte * 16)]


class MechanismInfo(C.Structure):
    _fields_ = [("min", ULONG), ("max", ULONG), ("flags", ULONG)]


class Module:
    """The function table a module hands out, called by name."""

    def __init__(self, path):
        self.lib = C.CDLL(path)
        get = self.lib.C_GetInterface
        get.restype = ULONG
        get.argtypes = [C.c_char_p, C.POINTER(Version), C.POINTER(C.POINTER(Interface)), ULONG]
        iface = C.POINTER(Interface)()
        assert get(None, None, C.byref(iface), 0) == 0
        self.interface = iface.contents
        self.table = C.cast(self.interface.functions, C.POINTER(C.c_void_p))
        version = C.cast(self.interface.functions, C.POINTER(Version)).contents
        self.version = (version.major, version.minor)

    def __getattr__(self, name):
        # The table: a CK_VERSION (padded to a pointer), then the functions in order.
        ptr = self.table[1 + FUNCTIONS.index(name)]
        def arg_type(a):
            if isinstance(a, int):
                return ULONG
            return type(a) if hasattr(type(a), "from_param") else C.c_void_p  # byref(): a pointer
        return lambda *args: C.CFUNCTYPE(ULONG, *[arg_type(a) for a in args])(ptr)(*args)


# ---- small helpers -------------------------------------------------------------

checks = 0
failures = 0


def check(what, ok):
    global checks, failures
    checks += 1
    if not ok:
        failures += 1
        print("FAIL", what)


def ul(v):
    return ULONG(v)


def template(*pairs):
    """[(type, bytes-or-int-or-bool), ...] as a CK_ATTRIBUTE array, with the buffers kept alive."""
    arr = (Attribute * len(pairs))()
    keep = []
    for i, (t, v) in enumerate(pairs):
        if isinstance(v, bool):
            buf = C.create_string_buffer(bytes([1 if v else 0]), 1)
        elif isinstance(v, int):
            buf = C.create_string_buffer(bytes(ULONG(v)), C.sizeof(ULONG))
        else:
            buf = C.create_string_buffer(bytes(v), len(v))
        keep.append(buf)
        arr[i] = Attribute(t, C.cast(buf, C.c_void_p), len(buf))
    return arr, keep


def get_attr(m, session, obj, attr):
    """(rv, bytes or None) of one attribute, asking for its size first."""
    a = (Attribute * 1)(Attribute(attr, None, 0))
    rv = m.C_GetAttributeValue(ul(session), ul(obj), a, ul(1))
    if rv != 0:
        return rv, None
    buf = C.create_string_buffer(a[0].len)
    a[0].value = C.cast(buf, C.c_void_p)
    rv = m.C_GetAttributeValue(ul(session), ul(obj), a, ul(1))
    return rv, buf.raw[:a[0].len]


def find(m, session, *pairs):
    t, keep = template(*pairs)
    assert m.C_FindObjectsInit(ul(session), t, ul(len(pairs))) == 0
    out = (ULONG * 16)()
    n = ULONG()
    assert m.C_FindObjects(ul(session), out, ul(16), C.byref(n)) == 0
    assert m.C_FindObjectsFinal(ul(session)) == 0
    return list(out[:n.value])


def sign(m, session, key, message):
    mech = Mechanism(K["CKM_HSS"], None, 0)
    rv = m.C_SignInit(ul(session), C.byref(mech), ul(key))
    if rv != 0:
        return rv, None
    msg = C.create_string_buffer(message, len(message))
    n = ULONG()
    rv = m.C_Sign(ul(session), msg, ul(len(message)), C.c_void_p(), C.byref(n))
    if rv != 0:
        return rv, None
    out = C.create_string_buffer(n.value)
    rv = m.C_Sign(ul(session), msg, ul(len(message)), out, C.byref(n))
    return rv, out.raw[:n.value] if rv == 0 else None


def hss_verify(pub, msg, sig):
    return (pub[:4] == (1).to_bytes(4, "big") and sig[:4] == bytes(4)
            and lms_verify(pub[4:], msg, sig[4:]))


def der(tag, body):
    n = len(body)
    if n < 0x80:
        length = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + length + body


def openssl(*args):
    return subprocess.run(("openssl",) + args, check=True, capture_output=True).stdout


# ---- the test --------------------------------------------------------------------

def ec_only():
    """A card with only the P-384 applet, and no PIN set on it."""
    m = Module(sys.argv[1])
    check("C_Initialize", m.C_Initialize(C.c_void_p()) == 0)
    mechs = (ULONG * 16)()
    n = ULONG(16)
    check("only the P-384 mechanisms", m.C_GetMechanismList(ul(0), mechs, C.byref(n)) == 0 and
          sorted(mechs[:n.value]) == sorted(K[x] for x in ("CKM_EC_KEY_PAIR_GEN", "CKM_ECDH1_DERIVE")))
    mi = MechanismInfo()
    check("no ML-KEM here", m.C_GetMechanismInfo(ul(0), ul(K["CKM_ML_KEM"]), C.byref(mi)) ==
          K["CKR_MECHANISM_INVALID"])
    s = ULONG()
    assert m.C_OpenSession(ul(0), ul(K["CKF_SERIAL_SESSION"] | K["CKF_RW_SESSION"]), C.c_void_p(), C.c_void_p(),
                           C.byref(s)) == 0
    pin = C.create_string_buffer(PIN, len(PIN))
    check("a card without a PIN says so", m.C_Login(ul(s.value), ul(K["CKU_USER"]), pin, ul(len(PIN))) ==
          K["CKR_USER_PIN_NOT_INITIALIZED"])
    check("no objects", find(m, s.value) == [])
    check("C_Finalize", m.C_Finalize(C.c_void_p()) == 0)
    print(f"{checks} checks through the PKCS#11 module (P-384 applet alone), {failures} failed")
    return 1 if failures else 0


def main():
    if EC_ONLY:
        return ec_only()
    m = Module(sys.argv[1])
    tmp = tempfile.mkdtemp()
    check("C_GetInterface gives the 3.2 table", m.version == (3, 2) and m.interface.name == b"PKCS 11")
    lst = C.c_void_p()
    m.lib.C_GetFunctionList.restype = ULONG
    check("C_GetFunctionList gives the 2.40 table",
          m.lib.C_GetFunctionList(C.byref(lst)) == 0 and
          (C.cast(lst, C.POINTER(Version)).contents.major, C.cast(lst, C.POINTER(Version)).contents.minor) == (2, 40))
    check("calls before C_Initialize are refused", m.C_GetSlotList(C.c_ubyte(1), C.c_void_p(), C.byref(ULONG())) ==
          K["CKR_CRYPTOKI_NOT_INITIALIZED"])
    check("C_Initialize", m.C_Initialize(C.c_void_p()) == 0)
    check("twice is refused", m.C_Initialize(C.c_void_p()) == K["CKR_CRYPTOKI_ALREADY_INITIALIZED"])

    # slot, token, mechanisms
    n = ULONG()
    check("one slot with a token", m.C_GetSlotList(C.c_ubyte(1), C.c_void_p(), C.byref(n)) == 0 and n.value == 1)
    info = TokenInfo()
    check("token info", m.C_GetTokenInfo(ul(0), C.byref(info)) == 0 and bytes(info.label).startswith(b"PqcToken")
          and info.flags & K["CKF_LOGIN_REQUIRED"])
    mechs = (ULONG * 16)()
    n = ULONG(16)
    check("mechanism list", m.C_GetMechanismList(ul(0), mechs, C.byref(n)) == 0 and
          sorted(mechs[:n.value]) == sorted(K[x] for x in ("CKM_HSS", "CKM_HSS_KEY_PAIR_GEN", "CKM_ML_KEM",
                                                           "CKM_ML_KEM_KEY_PAIR_GEN", "CKM_EC_KEY_PAIR_GEN",
                                                           "CKM_ECDH1_DERIVE")))
    mi = MechanismInfo()
    check("ML-KEM decapsulates", m.C_GetMechanismInfo(ul(0), ul(K["CKM_ML_KEM"]), C.byref(mi)) == 0
          and mi.flags & K["CKF_DECAPSULATE"])
    check("an unknown mechanism", m.C_GetMechanismInfo(ul(0), ul(0x1234), C.byref(mi)) == K["CKR_MECHANISM_INVALID"])
    check("an unsupported function says so", m.C_DigestInit(ul(1), C.c_void_p()) == K["CKR_FUNCTION_NOT_SUPPORTED"])

    s = ULONG()
    check("open a session", m.C_OpenSession(ul(0), ul(K["CKF_SERIAL_SESSION"] | K["CKF_RW_SESSION"]), C.c_void_p(),
                                            C.c_void_p(), C.byref(s)) == 0)
    s = s.value
    pub, priv = ULONG(), ULONG()
    mech = Mechanism(K["CKM_ML_KEM_KEY_PAIR_GEN"], None, 0)
    check("no key generation before the PIN",
          m.C_GenerateKeyPair(ul(s), C.byref(mech), C.c_void_p(), ul(0), C.c_void_p(), ul(0), C.byref(pub),
                              C.byref(priv)) == K["CKR_USER_NOT_LOGGED_IN"])
    pin = C.create_string_buffer(b"0000", 4)
    check("a wrong PIN", m.C_Login(ul(s), ul(K["CKU_USER"]), pin, ul(4)) == K["CKR_PIN_INCORRECT"])
    pin = C.create_string_buffer(PIN, len(PIN))
    check("log in", m.C_Login(ul(s), ul(K["CKU_USER"]), pin, ul(len(PIN))) == 0)
    check("not twice", m.C_Login(ul(s), ul(K["CKU_USER"]), pin, ul(len(PIN))) == K["CKR_USER_ALREADY_LOGGED_IN"])

    # key generation on the card
    def generate(mechanism, pub_pairs=(), priv_pairs=()):
        mech = Mechanism(K[mechanism], None, 0)
        pt, k1 = template(*pub_pairs) if pub_pairs else (C.c_void_p(), None)
        vt, k2 = template(*priv_pairs) if priv_pairs else (C.c_void_p(), None)
        pub, priv = ULONG(), ULONG()
        rv = m.C_GenerateKeyPair(ul(s), C.byref(mech), pt, ul(len(pub_pairs)), vt, ul(len(priv_pairs)),
                                 C.byref(pub), C.byref(priv))
        return rv, pub.value, priv.value

    rv, hss_pub, hss_priv = generate("CKM_HSS_KEY_PAIR_GEN", [(K["CKA_HSS_LEVELS"], 1)])
    check("HSS key pair", rv == 0)
    check("HSS of two levels is refused",
          generate("CKM_HSS_KEY_PAIR_GEN", [(K["CKA_HSS_LEVELS"], 2)])[0] == K["CKR_TEMPLATE_INCONSISTENT"])
    rv, kem_pub, kem_priv = generate("CKM_ML_KEM_KEY_PAIR_GEN", [(K["CKA_PARAMETER_SET"], K["CKP_ML_KEM_1024"])])
    check("ML-KEM-1024 key pair", rv == 0)
    check("EC without its curve", generate("CKM_EC_KEY_PAIR_GEN")[0] == K["CKR_TEMPLATE_INCOMPLETE"])
    p256 = bytes.fromhex("06082a8648ce3d030107")
    check("EC on another curve", generate("CKM_EC_KEY_PAIR_GEN", [(K["CKA_EC_PARAMS"], p256)])[0] ==
          K["CKR_TEMPLATE_INCONSISTENT"])
    p384 = bytes.fromhex("06052b81040022")
    rv, ec_pub, ec_priv = generate("CKM_EC_KEY_PAIR_GEN", [(K["CKA_EC_PARAMS"], p384)])
    check("P-384 key pair", rv == 0)
    check("one key of a kind", generate("CKM_ML_KEM_KEY_PAIR_GEN")[0] == K["CKR_ACTION_PROHIBITED"])

    # objects
    privs = find(m, s, (K["CKA_CLASS"], K["CKO_PRIVATE_KEY"]))
    check("three private keys", sorted(privs) == sorted([hss_priv, kem_priv, ec_priv]))
    check("found by key type", find(m, s, (K["CKA_KEY_TYPE"], K["CKK_HSS"])) == [hss_pub, hss_priv])
    rv, hss_key = get_attr(m, s, hss_pub, K["CKA_VALUE"])
    check("HSS public key: 60 bytes, one level", rv == 0 and len(hss_key) == 60 and hss_key[:4] == b"\0\0\0\1")
    check("a private key's value is sensitive",
          get_attr(m, s, hss_priv, K["CKA_VALUE"])[0] == K["CKR_ATTRIBUTE_SENSITIVE"])
    rv, left = get_attr(m, s, hss_priv, K["CKA_HSS_KEYS_REMAINING"])
    check("32 signatures left", rv == 0 and int.from_bytes(left, sys.byteorder) == 32)
    rv, kem_key = get_attr(m, s, kem_pub, K["CKA_VALUE"])
    check("ML-KEM public key", rv == 0 and len(kem_key) == 1568)
    rv, ec_point = get_attr(m, s, ec_pub, K["CKA_EC_POINT"])
    check("P-384 point in an OCTET STRING", rv == 0 and ec_point[:3] == b"\x04\x61\x04" and len(ec_point) == 99)
    check("an unknown attribute", get_attr(m, s, hss_pub, 0x7fff)[0] == K["CKR_ATTRIBUTE_TYPE_INVALID"])

    # HSS signing, checked with the RFC 8554 verifier of the model
    rv, sig = sign(m, s, hss_priv, b"hello")
    check("sign", rv == 0 and len(sig) == 4 + 12 + 32 * 68 + 32 * HEIGHT)
    check("the signature verifies (independent verifier)", sig and hss_verify(hss_key, b"hello", sig))
    check("not for another message", sig and not hss_verify(hss_key, b"hellO", sig))
    check("signature number 0", sig and sig[4:8] == bytes(4))
    rv, sig2 = sign(m, s, hss_priv, b"")
    check("an empty message, number 1", rv == 0 and hss_verify(hss_key, b"", sig2) and sig2[4:8] == b"\0\0\0\1")
    # multi-part
    mech = Mechanism(K["CKM_HSS"], None, 0)
    assert m.C_SignInit(ul(s), C.byref(mech), ul(hss_priv)) == 0
    check("sign in parts", m.C_SignUpdate(ul(s), C.create_string_buffer(b"tapir/v2/", 9), ul(9)) == 0 and
          m.C_SignUpdate(ul(s), C.create_string_buffer(b"issuer-cert", 11), ul(11)) == 0)
    small = ULONG(10)
    check("too small a buffer keeps the operation",
          m.C_SignFinal(ul(s), C.create_string_buffer(10), C.byref(small)) == K["CKR_BUFFER_TOO_SMALL"])
    out = C.create_string_buffer(small.value)
    check("then it signs", m.C_SignFinal(ul(s), out, C.byref(small)) == 0 and
          hss_verify(hss_key, b"tapir/v2/issuer-cert", out.raw[:small.value]))
    check("an operation ends", m.C_Sign(ul(s), C.create_string_buffer(1), ul(1), C.c_void_p(), C.byref(ULONG())) ==
          K["CKR_OPERATION_NOT_INITIALIZED"])
    check("only HSS signs", m.C_SignInit(ul(s), C.byref(mech), ul(kem_priv)) == K["CKR_KEY_TYPE_INCONSISTENT"])
    rv, left = get_attr(m, s, hss_priv, K["CKA_HSS_KEYS_REMAINING"])
    check("29 signatures left", int.from_bytes(left, sys.byteorder) == 29)
    check("key IDs: ML-KEM 1, P-384 2, HSS 3",
          [get_attr(m, s, h, K["CKA_ID"])[1] for h in (kem_priv, ec_priv, hss_priv)] == [b"\1", b"\2", b"\3"])

    # ML-KEM-1024: OpenSSL encapsulates to the card's key, the card decapsulates
    oid_mlkem1024 = der(0x06, bytes.fromhex("608648016503040403"))
    spki = der(0x30, der(0x30, oid_mlkem1024) + der(0x03, b"\0" + kem_key))
    open(f"{tmp}/kem.der", "wb").write(spki)
    openssl("pkeyutl", "-encap", "-inkey", f"{tmp}/kem.der", "-keyform", "DER", "-pubin",
            "-out", f"{tmp}/ct", "-secret", f"{tmp}/ss")
    ct = open(f"{tmp}/ct", "rb").read()
    ss = open(f"{tmp}/ss", "rb").read()

    def decapsulate(ciphertext, *pairs):
        mech = Mechanism(K["CKM_ML_KEM"], None, 0)
        t, keep = template(*pairs) if pairs else (C.c_void_p(), None)
        h = ULONG()
        rv = m.C_DecapsulateKey(ul(s), C.byref(mech), ul(kem_priv), t, ul(len(pairs)),
                                C.create_string_buffer(ciphertext, len(ciphertext)), ul(len(ciphertext)),
                                C.byref(h))
        return rv, h.value

    rv, h = decapsulate(ct, (K["CKA_CLASS"], K["CKO_SECRET_KEY"]), (K["CKA_KEY_TYPE"], K["CKK_GENERIC_SECRET"]))
    check("decapsulate", rv == 0)
    check("the same secret as OpenSSL's", get_attr(m, s, h, K["CKA_VALUE"]) == (0, ss))
    bad = bytearray(ct)
    bad[100] ^= 1
    rv, h2 = decapsulate(bytes(bad))
    check("a damaged ciphertext gives another secret, no error",
          rv == 0 and get_attr(m, s, h2, K["CKA_VALUE"])[1] not in (None, ss))
    check("a wrong length", decapsulate(ct[:-1])[0] == K["CKR_ENCRYPTED_DATA_LEN_RANGE"])
    rv, h3 = decapsulate(ct, (K["CKA_SENSITIVE"], True))
    check("a sensitive secret is not given out",
          rv == 0 and get_attr(m, s, h3, K["CKA_VALUE"])[0] == K["CKR_ATTRIBUTE_SENSITIVE"])
    check("the lifetime limit (3) is kept", decapsulate(ct)[0] == K["CKR_KEY_EXHAUSTED"])

    # P-384: OpenSSL's key agrees with the card's
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", f"{tmp}/peer.pem")
    peer_point = openssl("pkey", "-in", f"{tmp}/peer.pem", "-pubout", "-outform", "DER")[-97:]
    ec_spki = der(0x30, der(0x30, der(0x06, bytes.fromhex("2a8648ce3d0201")) + p384) + der(0x03, b"\0" + ec_point[2:]))
    open(f"{tmp}/card_ec.der", "wb").write(ec_spki)
    z = openssl("pkeyutl", "-derive", "-inkey", f"{tmp}/peer.pem", "-peerkey", f"{tmp}/card_ec.der",
                "-peerform", "DER")

    def derive(point, *pairs):
        buf = C.create_string_buffer(point, len(point))
        params = EcdhParams(K["CKD_NULL"], 0, None, len(point), C.cast(buf, C.c_void_p))
        mech = Mechanism(K["CKM_ECDH1_DERIVE"], C.cast(C.pointer(params), C.c_void_p), C.sizeof(params))
        t, keep = template(*pairs) if pairs else (C.c_void_p(), None)
        h = ULONG()
        rv = m.C_DeriveKey(ul(s), C.byref(mech), ul(ec_priv), t, ul(len(pairs)), C.byref(h))
        return rv, h.value

    rv, h = derive(peer_point)
    check("ECDH", rv == 0 and get_attr(m, s, h, K["CKA_VALUE"]) == (0, z))
    rv, h = derive(b"\x04\x61" + peer_point)
    check("the point in an OCTET STRING too", rv == 0 and get_attr(m, s, h, K["CKA_VALUE"]) == (0, z))
    rv, h = derive(peer_point, (K["CKA_VALUE_LEN"], 32))
    check("a shorter key: the leading bytes", rv == 0 and get_attr(m, s, h, K["CKA_VALUE"]) == (0, z[:32]))
    off_curve = bytearray(peer_point)
    off_curve[60] ^= 1
    check("a point not on the curve is refused", derive(bytes(off_curve))[0] == K["CKR_MECHANISM_PARAM_INVALID"])
    check("secrets can be destroyed, card keys cannot",
          m.C_DestroyObject(ul(s), ul(h)) == 0 and m.C_DestroyObject(ul(s), ul(ec_priv)) == K["CKR_ACTION_PROHIBITED"])

    # signing until the key is used up
    left = 29
    while left:
        rv, _ = sign(m, s, hss_priv, b"x")
        if rv != 0:
            break
        left -= 1
    check("all 32 signatures", left == 0)
    check("then the key is exhausted", sign(m, s, hss_priv, b"x")[0] == K["CKR_KEY_EXHAUSTED"])

    # logging out hides private keys
    check("log out", m.C_Logout(ul(s)) == 0)
    check("private keys hidden", find(m, s, (K["CKA_CLASS"], K["CKO_PRIVATE_KEY"])) == [])
    check("public keys still there", len(find(m, s, (K["CKA_CLASS"], K["CKO_PUBLIC_KEY"]))) == 3)
    wrong = [m.C_Login(ul(s), ul(K["CKU_USER"]), C.create_string_buffer(b"0000", 4), ul(4)) for _ in range(3)]
    check("three wrong PINs in a row block it",
          wrong == [K["CKR_PIN_INCORRECT"], K["CKR_PIN_INCORRECT"], K["CKR_PIN_LOCKED"]])
    check("then even the right PIN is refused",
          m.C_Login(ul(s), ul(K["CKU_USER"]), pin, ul(len(PIN))) == K["CKR_PIN_LOCKED"])

    check("close the session", m.C_CloseSession(ul(s)) == 0)
    check("C_Finalize", m.C_Finalize(C.c_void_p()) == 0)
    print(f"{checks} checks through the PKCS#11 module, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

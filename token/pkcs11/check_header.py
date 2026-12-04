#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen
"""Checks token/pkcs11/pqc_pkcs11.h against the official PKCS#11 3.2 headers.

  python3 token/pkcs11/check_header.py DIR

DIR holds pkcs11f.h and pkcs11t.h as published by OASIS
(github.com/oasis-tcs/pkcs11, published/3-02). Checked: the order of all
function-table entries and the number of arguments of each, and that every
constant defined in pqc_pkcs11.h has the official value. The official
headers are only read; nothing from them is written anywhere.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def ours():
    text = open(os.path.join(HERE, "pqc_pkcs11.h")).read()
    text = text.replace("\\\n", " ")
    functions = []
    for m in re.finditer(r"X\((C_\w+),\s*\(([^)]*)\)\)", text):
        args = [a for a in m.group(2).split(",") if a.strip()]
        functions.append((m.group(1), len(args)))
    constants = {}
    for m in re.finditer(r"^#define\s+(CK[A-Z]_\w+|CK_INVALID_HANDLE)\s+(0x[0-9A-Fa-f]+|\d+)UL", text, re.M):
        constants[m.group(1)] = int(m.group(2), 0)
    return functions, constants


def official(directory):
    f = open(os.path.join(directory, "pkcs11f.h")).read()
    f = re.sub(r"/\*.*?\*/", "", f, flags=re.S)
    functions = []
    for m in re.finditer(r"CK_PKCS11_FUNCTION_INFO\((C_\w+)\)\s*#ifdef CK_NEED_ARG_LIST\s*\((.*?)\);", f, re.S):
        args = [a for a in m.group(2).split(",") if a.strip()]
        functions.append((m.group(1), len(args)))
    t = open(os.path.join(directory, "pkcs11t.h")).read()
    constants = {}
    for m in re.finditer(r"^#define\s+(\w+)\s+\(?(0x[0-9A-Fa-f]+|\d+)UL", t, re.M):
        constants[m.group(1)] = int(m.group(2), 0)
    return functions, constants


def main():
    our_f, our_c = ours()
    off_f, off_c = official(sys.argv[1])
    failures = 0
    if our_f != off_f:
        failures += 1
        for i, (a, b) in enumerate(zip(our_f, off_f)):
            if a != b:
                print(f"FAIL function {i + 1}: ours {a}, official {b}")
        if len(our_f) != len(off_f):
            print(f"FAIL function count: ours {len(our_f)}, official {len(off_f)}")
    for name, value in our_c.items():
        if off_c.get(name) != value:
            failures += 1
            print(f"FAIL {name}: ours {value:#x}, official {off_c.get(name)}")
    print(f"{len(our_f)} functions (order and argument counts) and {len(our_c)} constants checked, "
          f"{failures} wrong")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

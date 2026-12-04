#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen
"""Reads the compiled MlKem1024 class with javap and checks, on the bytecode:

- the arithmetic modulo Q (center, fold, reduce, reduceCentered, mul, add,
  sub) has no jump of any kind, so it runs the same instructions for every
  value;
- compress has exactly one conditional jump: its loop over d, which is public;
- no method of the class divides or takes a remainder.

The Java Card converter turns these instructions into the card's own one by
one, so the same holds for the CAP file. Whether the card takes the same time
for one instruction whatever its operands are is not something this can show.

Run test/run_jvm_checks.sh first; it compiles the classes into build/classes.
"""
import re
import subprocess
import sys

CLASS = sys.argv[1] if len(sys.argv) > 1 else "build/classes/com/kestosystems/javacard/pqc/MlKem1024.class"
STRAIGHT = ["center", "fold", "reduce", "reduceCentered", "mul", "add", "sub"]
JUMP = re.compile(r"^\s*\d+: (if\w*|goto\w*|tableswitch|lookupswitch|jsr\w*)\b")
CONDITIONAL = re.compile(r"^\s*\d+: if\w*\b")
DIVIDE = re.compile(r"^\s*\d+: [ilfd](div|rem)\b")


def methods(listing):
    """Method name -> its instruction lines."""
    out = {}
    name = None
    for line in listing.splitlines():
        m = re.match(r"^  \S.*?\b(\w+)\(.*\);$", line)
        if m:
            name = m.group(1)
            out.setdefault(name, [])
        elif name and re.match(r"^\s+\d+: ", line):
            out[name].append(line)
    return out


def main():
    listing = subprocess.run(["javap", "-c", "-p", CLASS], check=True,
                             capture_output=True, text=True).stdout
    code = methods(listing)
    failures = 0
    checks = 0

    def check(what, ok):
        nonlocal failures, checks
        checks += 1
        if not ok:
            failures += 1
            print("FAIL " + what)

    for name in STRAIGHT:
        check(f"{name} exists", name in code and len(code[name]) > 0)
        jumps = [l.strip() for l in code.get(name, []) if JUMP.match(l)]
        check(f"{name}: no jumps {jumps}", not jumps)
    conds = [l.strip() for l in code.get("compress", []) if CONDITIONAL.match(l)]
    check(f"compress: one conditional jump, the loop {conds}", len(conds) == 1)
    for name, lines in code.items():
        div = [l.strip() for l in lines if DIVIDE.match(l)]
        check(f"{name}: no division or remainder {div}", not div)
    print(f"bytecode: {len(STRAIGHT)} arithmetic methods without jumps, compress with one loop,"
          f" no division in {len(code)} methods: {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

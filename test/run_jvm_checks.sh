#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen
# Compiles the library for a PC, with the stubs in test/stubs standing in for
# the card's own classes, and compares what it computes with the models.
# Then checks on the bytecode that the ML-KEM arithmetic has no jumps and that
# nothing divides (test/check_branch_free.py).
# Needs a JDK and Python 3. Leaves everything it makes under build/.
#   test/run_jvm_checks.sh           everything except the LMS key of height 10
#   test/run_jvm_checks.sh --slow    also the RFC 8554 key of height 10
set -eu
cd "$(dirname "$0")/.."
mkdir -p build/classes
python3 model/make_vectors.py "$@" > build/vectors.txt
javac -Xlint:all -Werror -d build/classes \
    test/stubs/javacard/framework/*.java \
    test/stubs/javacard/security/*.java \
    src/com/kestosystems/javacard/pqc/*.java \
    test/jvm/CheckAgainstModel.java
java -cp build/classes CheckAgainstModel build/vectors.txt
python3 test/check_branch_free.py

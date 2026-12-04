#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen
# The PqcToken applet behind its PKCS#11 module, end to end: builds the applet
# and the simulator host, builds the module, and drives the module with
# token/test/check_module.py against the applet in jCardSim. Needs a JDK, a C++23
# compiler, Python 3, OpenSSL 3.5 (for ML-KEM) and a jCardSim jar
# (tools/jcardsim.jar, or the path in JCARDSIM_JAR).
set -eu
cd "$(dirname "$0")/../.."
jar="${JCARDSIM_JAR:-tools/jcardsim.jar}"
if [ ! -f "$jar" ]; then
    echo "no jCardSim jar at $jar; see README, 'Running in a card simulator'" >&2
    exit 2
fi
mkdir -p build/token
javac -Xlint:all -Xlint:-options -Werror -d build/token -cp "$jar" \
    src/com/kestosystems/javacard/pqc/*.java \
    token/applet/com/kestosystems/javacard/pqctoken/*.java \
    token/sim/TokenSimHost.java
make -s -C token/pkcs11
PQCTOKEN_SIM_CLASSPATH="$(pwd)/build/token:$(pwd)/$jar" \
    python3 token/test/check_module.py build/pkcs11/libpqctoken-pkcs11.so

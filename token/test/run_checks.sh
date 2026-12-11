#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen
# The token applets behind their PKCS#11 module, end to end: builds the applets
# and the simulator host, builds the module, and drives the module with
# token/test/check_module.py against the applets in jCardSim. Needs a JDK, a
# C++23 compiler, Python 3, OpenSSL 3.5 (for ML-KEM), a jCardSim jar
# (tools/jcardsim.jar, or the path in JCARDSIM_JAR) and the GlobalPlatform API
# jar (tools/globalplatform/gpapi-globalplatform.jar), which the applets are
# compiled against; in the simulator the stand-in in token/sim/gp answers.
set -eu
cd "$(dirname "$0")/../.."
jar="${JCARDSIM_JAR:-tools/jcardsim.jar}"
gp=tools/globalplatform/gpapi-globalplatform.jar
for f in "$jar" "$gp"; do
    if [ ! -f "$f" ]; then
        echo "no $f; see README, 'Running in a card simulator'" >&2
        exit 2
    fi
done
rm -rf build/token
mkdir -p build/token
# The stand-in GPSystem is compiled from source, so it wins over the jar's.
# -proc:none: nothing in the jars runs while compiling; -sourcepath "": the
# GlobalPlatform jar carries Java sources too, and only its classes are wanted;
# -Xlint:-auxiliaryclass: its class files draw a warning that is not ours.
javac -proc:none -sourcepath "" -Xlint:all -Xlint:-options -Xlint:-auxiliaryclass -Werror -d build/token -cp "$jar:$gp" \
    src/com/kestosystems/javacard/pqc/*.java \
    token/sim/gp/org/globalplatform/*.java \
    token/ec/com/kestosystems/javacard/ectoken/*.java \
    token/mlkem/com/kestosystems/javacard/mlkemtoken/*.java \
    token/hss/com/kestosystems/javacard/hsstoken/*.java \
    token/sim/TokenSimHost.java
make -s -C token/pkcs11
cp="$(pwd)/build/token:$(pwd)/$jar:$(pwd)/$gp"
PQCTOKEN_SIM_CLASSPATH="$cp" python3 token/test/check_module.py build/pkcs11/libpqctoken-pkcs11.so
PQCTOKEN_SIM_CLASSPATH="$cp" python3 token/test/check_module.py build/pkcs11/libpqctoken-pkcs11.so --ec-only

#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen
# Runs the test applet in the jCardSim card simulator and compares its answers
# with the models. Needs a JDK, Python 3 and a jCardSim jar: tools/jcardsim.jar,
# or the path in JCARDSIM_JAR. The README says how that jar was built.
#   test/run_sim_checks.sh           everything except the LMS key of height 10
#   test/run_sim_checks.sh --slow    also the RFC 8554 key of height 10
set -eu
cd "$(dirname "$0")/.."
jar="${JCARDSIM_JAR:-tools/jcardsim.jar}"
if [ ! -f "$jar" ]; then
    echo "no jCardSim jar at $jar; see README, 'Running in a card simulator'" >&2
    exit 2
fi
mkdir -p build/sim
python3 model/make_vectors.py "$@" > build/vectors.txt
# The stubs of the PC test are not used here: the card classes come from jCardSim.
javac -Xlint:all -Xlint:-options -Werror -d build/sim -cp "$jar" \
    src/com/kestosystems/javacard/pqc/*.java \
    test/applet/com/kestosystems/javacard/pqctest/*.java \
    test/sim/RunInSimulator.java
java -cp "build/sim:$jar" RunInSimulator build/vectors.txt

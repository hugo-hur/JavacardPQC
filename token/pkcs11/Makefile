# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hugo Hurskainen
#
# Builds the PqcToken PKCS#11 module: make -C token/pkcs11
# The library lands in build/pkcs11/libpqctoken-pkcs11.so (build/ is ignored by git).

CXX      ?= g++
CXXFLAGS ?= -O2
CXXFLAGS += -std=c++23 -Wall -Wextra -Wpedantic -Werror -fPIC -fvisibility=hidden
BUILD    ?= ../../build/pkcs11
LIB      := $(BUILD)/libpqctoken-pkcs11.so
SOURCES  := module.cpp token_card.cpp pcsc.cpp
HEADERS  := pqc_pkcs11.h token_card.hpp

$(LIB): $(SOURCES) $(HEADERS)
	mkdir -p $(BUILD)
	$(CXX) $(CXXFLAGS) -shared -o $@ $(SOURCES) -Wl,--no-undefined -Wl,-z,defs

clean:
	rm -f $(LIB)

.PHONY: clean

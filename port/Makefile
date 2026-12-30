# SPDX-License-Identifier: MPL-2.0
# Build f171 (HONOR PTP-AN70, 6.6.118) UNNUM-769c adaptation with the on-device
# clang (Termux cc).  Override CC/CFLAGS for an NDK toolchain if preferred.

CC      ?= cc
CFLAGS  ?= -O2 -Wall
PATCHELF ?= patchelf

BINS := out/fast769c_f171 out/calib_f171 out/pm_f171 out/drop_uid

.PHONY: all clean

all: $(BINS)

out/%: src/%.c
	@mkdir -p out
	$(CC) $(CFLAGS) -o $@ $<
	@if command -v $(PATCHELF) >/dev/null 2>&1; then $(PATCHELF) --remove-rpath $@; fi

clean:
	rm -f $(BINS)

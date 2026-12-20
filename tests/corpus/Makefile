# SPDX-License-Identifier: BSD-2-Clause
# Test corpus: small programs that each exercise one control-flow feature.
#
# Builds the matrix {gcc, clang} x {pie, nopie} x {O0, O2} into build/<cc>-<pie>-<opt>/.
# For every binary X it produces:
#   X.gt  unstripped, linked with --emit-relocs and -g: ground truth for analysis tests (M1)
#   X     the same binary stripped: the input the rewriter actually sees
#
#   make                 build everything
#   make CONFIGS=gcc-pie-O2   build one configuration
#   make clean

CONFIGS ?= $(foreach cc,gcc clang,$(foreach pie,pie nopie,$(foreach opt,O0 O2,$(cc)-$(pie)-$(opt))))

.PHONY: all clean $(CONFIGS)
all: $(CONFIGS)

$(CONFIGS):
	@$(MAKE) --no-print-directory -f config.mk CONFIG=$@

clean:
	rm -rf build

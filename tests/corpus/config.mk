# SPDX-License-Identifier: BSD-2-Clause
# Builds one corpus configuration. Invoked by Makefile as: make -f config.mk CONFIG=<cc>-<pie>-<opt>

parts := $(subst -, ,$(CONFIG))
cc_name := $(word 1,$(parts))
pie := $(word 2,$(parts))
opt := $(word 3,$(parts))

ifeq ($(cc_name),gcc)
  CC := gcc
  CXX := g++
else ifeq ($(cc_name),clang)
  CC := clang
  CXX := clang++
else
  $(error unknown compiler in CONFIG=$(CONFIG))
endif

ifeq ($(pie),pie)
  PIEFLAGS := -fPIE -pie
else ifeq ($(pie),nopie)
  PIEFLAGS := -fno-pie -no-pie
else
  $(error unknown pie mode in CONFIG=$(CONFIG))
endif

OUT := build/$(CONFIG)
COMMON := -$(opt) -g -Wall -Wextra -pthread
CFLAGS := $(COMMON) -std=gnu11  # GCC 7 (openSUSE Leap 15.6) has no gnu17
CXXFLAGS := $(COMMON) -std=c++17
GTFLAGS := -Wl,--emit-relocs
# dlopen is in libdl before glibc 2.34; from 2.34 on -ldl links an empty archive
LDLIBS := -ldl

C_PROGS := fptr switch tailcall setjmp ucontext signals varargs threads_tls dlopen ifunc ctors computed_goto
CXX_PROGS := virtual exceptions
OTHER := datatext fptr_lazy
PROGS := $(C_PROGS) $(CXX_PROGS) $(OTHER)

STRIPPED := $(addprefix $(OUT)/,$(PROGS) libplugin.so)
TRUTH := $(addsuffix .gt,$(STRIPPED))

.PHONY: all
all: $(STRIPPED) $(TRUTH)

$(OUT):
	mkdir -p $@

$(addprefix $(OUT)/,$(addsuffix .gt,$(C_PROGS))): $(OUT)/%.gt: src/%.c | $(OUT)
	$(CC) $(CFLAGS) $(PIEFLAGS) $(GTFLAGS) -o $@ $< $(LDLIBS)

$(addprefix $(OUT)/,$(addsuffix .gt,$(CXX_PROGS))): $(OUT)/%.gt: src/%.cpp | $(OUT)
	$(CXX) $(CXXFLAGS) $(PIEFLAGS) $(GTFLAGS) -o $@ $<

# Hand-written assembly with data and a jump table inside .text.
$(OUT)/datatext.gt: src/datatext_main.c src/datatext.S | $(OUT)
	$(CC) $(CFLAGS) $(PIEFLAGS) $(GTFLAGS) -o $@ $^

# Lazy binding: PLT calls go through ld.so's _dl_runtime_resolve.
$(OUT)/fptr_lazy.gt: src/fptr.c | $(OUT)
	$(CC) $(CFLAGS) $(PIEFLAGS) $(GTFLAGS) -Wl,-z,lazy -o $@ $<

# The dlopen plugin is always position-independent.
$(OUT)/libplugin.so.gt: src/plugin.c | $(OUT)
	$(CC) $(CFLAGS) -fPIC -shared $(GTFLAGS) -o $@ $<

$(STRIPPED): %: %.gt
	strip -o $@ $<

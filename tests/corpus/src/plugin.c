/* SPDX-License-Identifier: BSD-2-Clause */
/* A small shared library, loaded with dlopen by dlopen.c. Built with -fPIC -shared. */
#include <stdio.h>

static int loaded;

__attribute__((constructor)) static void plugin_init(void) { loaded = 1; }

int plugin_scale(int x) { return x * 3 + loaded; }

/* Calls back into the program through a pointer the program passes in. */
int plugin_apply(int (*cb)(int), int x) { return cb(plugin_scale(x)); }

const char *plugin_name(void) { return "corpus-plugin"; }

/* SPDX-License-Identifier: BSD-2-Clause */
/* Constructors, destructors and atexit: libc and ld.so call program code through pointers. */
#include <stdio.h>
#include <stdlib.h>

static int order[8];
static int norder;

__attribute__((constructor(101))) static void ctor_first(void) { order[norder++] = 1; }
__attribute__((constructor(102))) static void ctor_second(void) { order[norder++] = 2; }
__attribute__((destructor)) static void dtor(void) { printf("destructor ran\n"); }

static void at_exit_a(void) { printf("atexit a\n"); }
static void at_exit_b(void) { printf("atexit b\n"); }

int main(void) {
    printf("constructors ran in order:");
    for (int i = 0; i < norder; i++) printf(" %d", order[i]);
    printf("\n");
    atexit(at_exit_a);
    atexit(at_exit_b);
    fflush(stdout);
    return 0;
}

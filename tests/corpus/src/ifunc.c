/* SPDX-License-Identifier: BSD-2-Clause */
/* GNU indirect functions: a resolver picks the implementation at load time (IRELATIVE). */
#include <stdio.h>
#include <stdlib.h>

static int impl_generic(int x) { return x + 1; }
static int impl_fast(int x) { return x + 1; } /* same result, different code */

typedef int (*impl_fn)(int);

__attribute__((used)) static impl_fn resolve_increment(void) {
    /* Pick by environment so both resolvers paths are exercised by the test harness. */
    return getenv("CORPUS_IFUNC_GENERIC") ? impl_generic : impl_fast;
}

int increment(int x) __attribute__((ifunc("resolve_increment")));

int main(void) {
    int v = 0;
    for (int i = 0; i < 10; i++) v = increment(v);
    impl_fn via_pointer = increment; /* address of an ifunc symbol */
    printf("increment x10 = %d, via pointer = %d\n", v, via_pointer(41));
    return 0;
}

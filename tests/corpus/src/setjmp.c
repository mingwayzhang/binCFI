/* SPDX-License-Identifier: BSD-2-Clause */
/* setjmp/longjmp across several frames, and sigsetjmp/siglongjmp. */
#include <setjmp.h>
#include <stdio.h>

/* deep() leaves only through longjmp: the recursion is the point (real frames to unwind). */
#pragma GCC diagnostic ignored "-Winfinite-recursion"

static jmp_buf env;
static sigjmp_buf senv;

__attribute__((noinline)) static void deep(int depth, int target) {
    if (depth == target) longjmp(env, depth + 100);
    deep(depth + 1, target);
    printf("not reached %d\n", depth);
}

__attribute__((noinline)) static void deep_sig(int n) {
    if (n == 0) siglongjmp(senv, 7);
    deep_sig(n - 1);
}

int main(void) {
    for (volatile int t = 0; t < 5; t++) {
        volatile int rounds = 0;
        int r = setjmp(env);
        rounds++;
        if (r == 0) {
            deep(0, t);
        } else {
            printf("longjmp returned %d after %d round(s)\n", r, rounds);
        }
    }
    int s = sigsetjmp(senv, 1);
    if (s == 0)
        deep_sig(10);
    else
        printf("siglongjmp returned %d\n", s);
    return 0;
}

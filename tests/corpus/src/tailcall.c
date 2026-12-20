/* SPDX-License-Identifier: BSD-2-Clause */
/* Tail calls: direct (mutual recursion) and indirect (jmp through a pointer) at -O2. */
#include <stdio.h>

typedef long (*step_fn)(long, long);

static long is_even(long n);
static long is_odd(long n) { return n == 0 ? 0 : is_even(n - 1); }
static long is_even(long n) { return n == 0 ? 1 : is_odd(n - 1); }

static long step_a(long n, long acc);
static long step_b(long n, long acc);
static volatile step_fn steps[2] = {step_a, step_b};

static long step_a(long n, long acc) {
    if (n <= 0) return acc;
    return steps[n & 1](n - 1, acc + n); /* indirect tail call */
}
static long step_b(long n, long acc) {
    if (n <= 0) return acc;
    return steps[(n >> 1) & 1](n - 1, acc * 3 % 1000003); /* indirect tail call */
}

__attribute__((noinline)) static long dispatch(step_fn f, long n) { return f(n, 1); }

int main(void) {
    for (long n = 0; n < 12; n++) printf("even(%ld)=%ld odd(%ld)=%ld\n", n, is_even(n), n, is_odd(n));
    printf("even(100001)=%ld\n", is_even(100001));
    for (long n = 1; n < 2000; n *= 3) printf("steps(%ld)=%ld\n", n, dispatch(step_a, n));
    return 0;
}

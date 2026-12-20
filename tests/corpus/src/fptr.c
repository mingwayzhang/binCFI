/* SPDX-License-Identifier: BSD-2-Clause */
/* Function pointers: tables, callbacks into libc (qsort, bsearch), pointers in data. */
#include <stdio.h>
#include <stdlib.h>

typedef int (*binop)(int, int);

static int add(int a, int b) { return a + b; }
static int sub(int a, int b) { return a - b; }
static int mul(int a, int b) { return a * b; }
static int xor_(int a, int b) { return a ^ b; }

/* Code pointers stored in initialized data (relocations in PIE, absolute in non-PIE). */
static const binop table[] = {add, sub, mul, xor_};
static const char *const names[] = {"add", "sub", "mul", "xor"};

struct handler {
    const char *name;
    void (*fn)(int);
};

static void h_print(int v) { printf("  print %d\n", v); }
static void h_square(int v) { printf("  square %d\n", v * v); }
static struct handler handlers[] = {{"print", h_print}, {"square", h_square}};

static int cmp_int(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

/* Pointer chosen at run time, so the compiler cannot turn the call into a direct one. */
static binop pick(int i) { return table[i % 4]; }

int main(int argc, char **argv) {
    (void)argv;
    for (int i = 0; i < 4; i++)
        printf("%s(7,3) = %d\n", names[i], table[i](7, 3));
    for (int i = 0; i < 8; i++)
        printf("pick(%d)(%d,%d) = %d\n", i, i, argc, pick(i + argc)(i, argc + 1));
    for (unsigned i = 0; i < sizeof handlers / sizeof handlers[0]; i++) {
        printf("handler %s\n", handlers[i].name);
        handlers[i].fn((int)i + 5);
    }
    int arr[] = {42, -7, 19, 0, 1000, 3, -250, 8};
    size_t n = sizeof arr / sizeof arr[0];
    qsort(arr, n, sizeof arr[0], cmp_int);
    printf("sorted:");
    for (size_t i = 0; i < n; i++) printf(" %d", arr[i]);
    printf("\n");
    int key = 19;
    int *found = bsearch(&key, arr, n, sizeof arr[0], cmp_int);
    printf("bsearch 19 -> index %ld\n", found ? (long)(found - arr) : -1L);
    return 0;
}

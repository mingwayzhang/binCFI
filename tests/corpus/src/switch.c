/* SPDX-License-Identifier: BSD-2-Clause */
/* Dense switch statements, which compilers turn into jump tables (computed code pointers). */
#include <stdio.h>

static const char *dense(int v) {
    switch (v) {
    case 0: return "zero";
    case 1: return "one";
    case 2: return "two";
    case 3: return "three";
    case 4: return "four";
    case 5: return "five";
    case 6: return "six";
    case 7: return "seven";
    case 8: return "eight";
    case 9: return "nine";
    case 10: return "ten";
    case 11: return "eleven";
    default: return "many";
    }
}

/* Cases with side effects so each one is real code, not a lookup table of strings. */
static int compute(int op, int a, int b) {
    int r;
    switch (op) {
    case 0: r = a + b; break;
    case 1: r = a - b; break;
    case 2: r = a * b; break;
    case 3: r = b ? a / b : 0; break;
    case 4: r = b ? a % b : 0; break;
    case 5: r = a << (b & 7); break;
    case 6: r = a >> (b & 7); break;
    case 7: r = a & b; break;
    case 8: r = a | b; break;
    case 9: r = a ^ b; break;
    case 10: r = -a; break;
    case 11: r = ~a; break;
    case 12: r = a > b ? a : b; break;
    case 13: r = a < b ? a : b; break;
    default: r = 0x7fff; break;
    }
    printf("op %2d -> %d\n", op, r);
    return r;
}

/* Sparse switch with an offset range, plus a nested switch. */
static int nested(int x, int y) {
    switch (x) {
    case 100:
    case 101:
        switch (y) {
        case 0: return 1;
        case 1: return 2;
        case 2: return 3;
        case 3: return 4;
        case 4: return 5;
        default: return 6;
        }
    case 102: return 7;
    case 103: return 8;
    case 104: return 9;
    case 105: return 10;
    case 106: return 11;
    case 107: return 12;
    default: return -1;
    }
}

int main(int argc, char **argv) {
    (void)argv;
    int acc = 0;
    for (int i = -1; i < 14; i++) printf("%d: %s\n", i, dense(i));
    for (int op = 0; op < 16; op++) acc += compute(op, 1000 + argc, 3 + argc);
    for (int x = 99; x < 109; x++)
        for (int y = 0; y < 6; y++) acc += nested(x, y);
    printf("acc = %d\n", acc);
    return 0;
}

/* SPDX-License-Identifier: BSD-2-Clause */
/* GCC "labels as values": code pointers to labels inside a function (an interpreter loop). */
#include <stdio.h>

enum { OP_PUSH, OP_ADD, OP_MUL, OP_DUP, OP_PRINT, OP_JNZ, OP_DEC, OP_HALT };

static long run(const int *code) {
    static const void *dispatch[] = {&&push, &&add, &&mul, &&dup, &&print, &&jnz, &&dec, &&halt};
    long stack[64];
    int sp = 0, pc = 0;
#define NEXT goto *dispatch[code[pc++]]
    NEXT;
push:
    stack[sp++] = code[pc++];
    NEXT;
add:
    sp--;
    stack[sp - 1] += stack[sp];
    NEXT;
mul:
    sp--;
    stack[sp - 1] *= stack[sp];
    NEXT;
dup:
    stack[sp] = stack[sp - 1];
    sp++;
    NEXT;
print:
    printf("top = %ld\n", stack[sp - 1]);
    NEXT;
dec:
    stack[sp - 1]--;
    NEXT;
jnz:
    if (stack[sp - 1] != 0) {
        pc = code[pc];
    } else {
        pc++;
    }
    NEXT;
halt:
    return sp ? stack[sp - 1] : 0;
#undef NEXT
}

int main(void) {
    /* Counts 5 down to 0, printing each value. */
    const int prog[] = {OP_PUSH, 5, OP_PRINT, OP_DEC, OP_JNZ, 2, OP_PUSH, 6, OP_PUSH, 7, OP_MUL, OP_PRINT, OP_HALT};
    printf("result = %ld\n", run(prog));
    return 0;
}

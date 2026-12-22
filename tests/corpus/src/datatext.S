/* SPDX-License-Identifier: BSD-2-Clause */
/* Hand-written assembly with constant data placed inside .text, as OpenSSL and libc do.
 * Exercises the disassembler's handling of data in code (M1); the rewritten copy reads
 * the data at its original addresses (M2; unchanged bytes since header format 6).
 *
 *   long datatext_sum(long n);   returns the sum of the first n (<= 8) table entries
 *   long datatext_pick(long i);  returns table[i & 7], via a jump table stored in .text
 *
 * The data is marked with local OBJECT symbols (kept in the .gt build) so the ground-truth
 * tests know which bytes inside .text are data; a name ending in _jt marks a jump table of
 * 4-byte offsets relative to its own start.
 */
    .text
    .globl  datatext_sum
    .type   datatext_sum, @function
datatext_sum:
    endbr64
    leaq    .Ltable(%rip), %rdx
    xorl    %eax, %eax
    testq   %rdi, %rdi
    jle     .Ldone
    cmpq    $8, %rdi
    jle     .Lloop
    movq    $8, %rdi
.Lloop:
    addq    (%rdx), %rax
    addq    $8, %rdx
    decq    %rdi
    jnz     .Lloop
.Ldone:
    ret
    .size   datatext_sum, .-datatext_sum

    /* 8-byte constants directly after the code, inside .text. Some of these
     * bytes decode as plausible instructions, which is the point. */
    .p2align 3
    .type   datatext_table, @object
datatext_table:
.Ltable:
    .quad   0x0000000000000011
    .quad   0x00000000c3c3c3c3
    .quad   0x48b8e8ff15e9cc90
    .quad   0x0000000000000400
    .quad   0x7fffffffffffffff
    .quad   0xffffffffffffffff
    .quad   0x000000000000beef
    .quad   0x0102030405060708
    .size   datatext_table, .-datatext_table

    .globl  datatext_pick
    .type   datatext_pick, @function
datatext_pick:
    endbr64
    andq    $7, %rdi
    leaq    .Ljt(%rip), %rdx
    movslq  (%rdx,%rdi,4), %rax
    addq    %rdx, %rax
    jmp     *%rax
.Lc0: movq $10, %rax
    ret
.Lc1: movq $11, %rax
    ret
.Lc2: movq $12, %rax
    ret
.Lc3: movq $13, %rax
    ret
.Lc4: movq $14, %rax
    ret
.Lc5: movq $15, %rax
    ret
.Lc6: movq $16, %rax
    ret
.Lc7: movq $17, %rax
    ret
    /* Relative jump table in .text (gcc puts these in .rodata; hand-written code may not). */
    .size   datatext_pick, .-datatext_pick
    .p2align 2
    .type   datatext_jt, @object
datatext_jt:
.Ljt:
    .long   .Lc0-.Ljt, .Lc1-.Ljt, .Lc2-.Ljt, .Lc3-.Ljt
    .long   .Lc4-.Ljt, .Lc5-.Ljt, .Lc6-.Ljt, .Lc7-.Ljt
    .size   datatext_jt, .-datatext_jt

    .section .note.GNU-stack,"",@progbits

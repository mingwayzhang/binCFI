# SPDX-License-Identifier: BSD-2-Clause
"""M5d's anchors (analysis/anchors.py): what is reported missing."""

from __future__ import annotations

from bincfi.analysis.anchors import find_anchors
from bincfi.analysis.module import analyze
from bincfi.elf import ElfImage

# glibc before 2.34 (docs/cases.md SS-8): libpthread's longjmp calls libc's through the PLT,
# and libc's and libpthread's local _Unwind_Resume call libgcc_s's through a pointer.
FORWARDERS = r"""
    .text
    .globl longjmp
    .type longjmp, @function
longjmp:
    .cfi_startproc
    pop %rax
    sub $8, %rsp
    call __libc_siglongjmp@PLT
    .cfi_endproc
    .size longjmp, .-longjmp

    .type _Unwind_Resume, @function
_Unwind_Resume:
    .cfi_startproc
    sub $0x18, %rsp
    .cfi_adjust_cfa_offset 0x18
    mov resume(%rip), %rax
    add $0x18, %rsp
    .cfi_adjust_cfa_offset -0x18
    jmp *%rax
    .cfi_endproc
    .size _Unwind_Resume, .-_Unwind_Resume

    .data
resume: .quad 0
"""

# The same names, doing the work themselves without glibc's or libgcc's shapes.
UNRECOGNIZED = r"""
    .text
    .globl longjmp
    .type longjmp, @function
longjmp:
    .cfi_startproc
    mov 0x30(%rdi), %rsp
    jmp *0x38(%rdi)
    .cfi_endproc
    .size longjmp, .-longjmp

    .type _Unwind_Resume, @function
_Unwind_Resume:
    .cfi_startproc
    push %rax                       # the exception data registers, saved as a function
    .cfi_adjust_cfa_offset 8        # calling __builtin_eh_return saves them
    .cfi_offset %rax, -16
    push %rdx
    .cfi_adjust_cfa_offset 8
    .cfi_offset %rdx, -24
    pop %rdx
    .cfi_adjust_cfa_offset -8
    pop %rax
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size _Unwind_Resume, .-_Unwind_Resume
"""


def test_forwarders_are_not_missing_anchors(assemble):
    a = find_anchors(analyze(ElfImage.from_path(assemble(FORWARDERS))))
    assert a.missing == []


def test_unrecognized_longjmp_and_unwinder_are_missing(assemble):
    a = find_anchors(analyze(ElfImage.from_path(assemble(UNRECOGNIZED))))
    assert any(m.startswith("longjmp") for m in a.missing)
    assert any(m.startswith("eh_return") for m in a.missing)


# glibc 2.31's ld.so (Ubuntu 20.04): a VLA's stack pointer saved through a register, restored
# from its slot (docs/cases.md SS-7). A restore, not a stack switch.
VLA_THROUGH_REGISTER = r"""
    .text
    .globl f
    .type f, @function
f:
    .cfi_startproc
    push %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    mov %rsp, %rbp
    .cfi_def_cfa_register %rbp
    sub $0x78, %rsp
    mov %rsp, %rcx
    sub %rdi, %rsp
    mov %rcx, -0x58(%rbp)
    call g@PLT
    mov -0x58(%rbp), %rsp
    leave
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc
    .size f, .-f

    .globl h
    .type h, @function
h:
    .cfi_startproc
    mov (%rdi), %rcx                # from elsewhere: a switch (3 bytes)
    mov %rcx, -0x58(%rsp)           # 5 bytes
    mov -0x58(%rsp), %rsp
    ret
    .cfi_endproc
    .size h, .-h
"""


def test_restore_through_a_register_and_slot_is_no_switch(assemble):
    path = assemble(VLA_THROUGH_REGISTER)
    image = ElfImage.from_path(path)
    a = find_anchors(analyze(image))
    h = next(s.value for s in image.dynamic_symbols if s.name == "h")
    assert a.switches == [h + 8]

# SPDX-License-Identifier: BSD-2-Clause
"""M5d's anchors (analysis/anchors.py): what is reported missing, which stack switches are followed."""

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
    assert a.unfollowed == [h + 8] and a.switches == []


# docs/cases.md SS-14: which %rsp loads binCFI follows. A coroutine switch loads a stack
# pointer its caller passed (an argument register, or memory through one, unwritten from the
# function's entry) and leaves at once, without a call: followed. A call made on another
# stack comes back by a restore: nothing to follow. Anything else is reported, not followed:
# a restore the restore analysis misses (OpenSSL's SHA-512 reads its saved %rsp through
# another base; libffi's `leave` sits behind a jump table) must never be hooked.
STACK_SWITCHES = r"""
    .text
    .globl jump                     # boost.context's jump_fcontext
    .type jump, @function
jump:
    lea -0x38(%rsp), %rsp
    mov %rbx, 0x30(%rsp)
    mov %rsp, %rax
    mov %rdi, %rsp
    mov 0x38(%rsp), %r8
    mov 0x30(%rsp), %rbx
    lea 0x40(%rsp), %rsp
    mov %rax, %rdi
    jmp *%r8
    .size jump, .-jump

    .globl transfer                 # Ruby's coroutine_transfer: through memory
    .type transfer, @function
transfer:
    push %rbp
    push %rbx
    mov %rsp, (%rdi)
    mov (%rsi), %rsp
    pop %rbx
    pop %rbp
    ret
    .size transfer, .-transfer

    .globl on_stack                 # Rust's psm: on another stack, and back
    .type on_stack, @function
on_stack:
    push %rbx
    mov %rsp, %rbx
    mov %rsi, %rsp
    call *%rdx
    mov %rbx, %rsp
    pop %rbx
    ret
    .size on_stack, .-on_stack

    .globl sha                      # OpenSSL's SHA-512: its restore, read through %rbp
    .type sha, @function
sha:
    .cfi_startproc
    mov %rsp, %rax
    sub $0x220, %rsp
    and $-1024, %rsp
    mov %rax, 0x58(%rsp)
    lea (%rsp), %rbp
    mov 0x58(%rbp), %rsi
    lea (%rsi), %rsp
    ret
    .cfi_endproc
    .size sha, .-sha

    .globl late                     # the argument register is written first
    .type late, @function
late:
    mov 8(%rdi), %rdi
    mov %rdi, %rsp
    ret
    .size late, .-late

    .globl ffi_call                 # libffi's ffi_call_unix64: its argument area, a call,
    .type ffi_call, @function       # then `leave; ret` behind a jump table
ffi_call:
    mov (%rsp), %rax
    mov %rbp, (%rsi)
    mov %rax, 8(%rsi)
    mov %rsi, %rbp
    mov %rdi, %rsp
    call *0x10(%rbp)
    lea 1f(%rip), %r10
    jmp *%r10
1:  leave
    ret
    .size ffi_call, .-ffi_call
"""


def _at(image: ElfImage, name: str, insn: str) -> int:
    """The first `insn` (Intel syntax) at or after symbol `name`."""
    start = next(s.value for s in image.static_symbols if s.name == name)
    return next(i.addr for i in analyze(image).dis.insns if i.addr >= start and f"{i.mnemonic} {i.op_str}" == insn)


def test_which_stack_switches_are_followed(assemble):
    image = ElfImage.from_path(assemble(STACK_SWITCHES))
    a = find_anchors(analyze(image))
    assert a.switches == [_at(image, "jump", "mov rsp, rdi"), _at(image, "transfer", "mov rsp, qword ptr [rsi]")]
    assert a.unfollowed == [_at(image, n, x) for n, x in (("sha", "lea rsp, [rsi]"), ("late", "mov rsp, rdi"), ("ffi_call", "mov rsp, rdi"))]
    assert a.found["stack_switch"] == a.switches


# Amazon Linux 2023's PHP: jump_fcontext is hidden and the module stripped, and hand-written
# assembly has no FDE: found in the code between ranges, entered by a direct call.
STRIPPED_SWITCH = r"""
    .text
    .globl fiber_switch
    .type fiber_switch, @function
fiber_switch:
    .cfi_startproc
    sub $8, %rsp
    .cfi_adjust_cfa_offset 8
    call jump
    add $8, %rsp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size fiber_switch, .-fiber_switch

    .p2align 4
    .hidden jump
jump:
    lea -0x38(%rsp), %rsp
    mov %rbx, 0x30(%rsp)
    mov %rsp, %rax
    mov %rdi, %rsp
    mov 0x38(%rsp), %r8
    mov 0x30(%rsp), %rbx
    lea 0x40(%rsp), %rsp
    mov %rax, %rdi
    jmp *%r8
"""


def test_stack_switch_in_stripped_assembly(assemble):
    named = ElfImage.from_path(assemble(STRIPPED_SWITCH))
    image = ElfImage.from_path(assemble(STRIPPED_SWITCH, ldflags=("-s",)))
    assert not any(s.name == "jump" for s in [*image.static_symbols, *image.dynamic_symbols])
    a = find_anchors(analyze(image))
    assert a.switches == [_at(named, "jump", "mov rsp, rdi")] and a.unfollowed == []

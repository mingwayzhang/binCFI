# SPDX-License-Identifier: BSD-2-Clause
"""docs/cases.md LDR-8: recognising libffi, its closure entries and its mmap GOT slot."""

from __future__ import annotations


import pytest
from tests.system import system_lib

from bincfi.analysis.module import analyze
from bincfi.analysis.targets import CALL_CLASS
from bincfi.elf import ElfImage
from bincfi.rewrite import libffi

# libffi 3.4 and 3.5 (.so.8), 3.3 (.so.7: Debian 11, Ubuntu 20.04), 3.1 (.so.6: RHEL 8)
LIBFFI = next((p for p in map(system_lib, ("libffi.so.8", "libffi.so.7", "libffi.so.6")) if p.exists()), system_lib("libffi.so.8"))


@pytest.mark.skipif(not LIBFFI.exists(), reason="needs libffi")
def test_system_libffi_is_recognised():
    a = analyze(ElfImage.from_path(LIBFFI))
    f = libffi.find(a)
    assert f is not None
    # ffi_closure_unix64, its SSE variant, and (3.4) the Windows-ABI entry
    assert 1 <= len(f.entries) <= libffi.MAX_ENTRIES
    assert all(a.targets.classes[e] & CALL_CLASS for e in f.entries)
    sites = [i for i in a.dis if i.indirect and i.rip_ref in f.mmap_slots]
    assert sites, "libffi reaches mmap through its GOT"


def test_other_modules_are_not_libffi():
    a = analyze(ElfImage.from_path(system_lib("libc.so.6")))
    assert libffi.find(a) is None


# libffi 3.5's shape: ffi_prep_closure_loc takes the template's entries (stored after the
# template) and, for its static trampolines, `_alt` entries that take the closure from the
# stack. The alt entries are never listed (docs/cases.md LDR-12).
FAKE_LIBFFI_35 = r"""
    .text
    .globl ffi_prep_closure_loc
    .type ffi_prep_closure_loc, @function
ffi_prep_closure_loc:
    lea unix64(%rip), %rax
    lea unix64_sse(%rip), %rcx
    lea unix64_alt(%rip), %rdx
    lea unix64_sse_alt(%rip), %rsi
    call *mmap@GOTPCREL(%rip)
    ret
    .size ffi_prep_closure_loc, .-ffi_prep_closure_loc
unix64:
    endbr64
    ret
unix64_sse:
    endbr64
    ret
unix64_alt:
    endbr64
    mov 8(%rsp), %r10
    add $16, %rsp
    jmp unix64
unix64_sse_alt:
    mov 8(%rsp), %r10
    add $16, %rsp
    jmp unix64_sse
    .section .rodata
template:
    .byte 0xf3, 0x0f, 0x1e, 0xfa, 0x4c, 0x8d, 0x15, 0xf5, 0xff, 0xff, 0xff, 0xff, 0x25, 0x07, 0x00, 0x00
"""


def test_static_trampoline_entries_are_not_listed(assemble):
    f = libffi.find(analyze(ElfImage.from_path(assemble(FAKE_LIBFFI_35))))
    assert f is not None
    image_syms = {s.name: s.value for s in ElfImage.from_path(assemble(FAKE_LIBFFI_35)).static_symbols}
    assert set(f.entries) == {image_syms["unix64"], image_syms["unix64_sse"]}


# libffi before 3.3 (3.1 in RHEL 8): ffi_prep_closure_loc stores the trampoline's halfwords
# (`movabs $ffi_closure_unix64,%r11; movabs $codeloc,%r10; clc|stc; jmp *%r11`) and
# ffi_closure_unix64 takes the carry flag (docs/cases.md LDR-14).
FAKE_LIBFFI_31 = r"""
    .text
    .globl ffi_prep_closure_loc
    .type ffi_prep_closure_loc, @function
ffi_prep_closure_loc:
    mov $0xffffbb49, %eax
    mov $0xffffba49, %r9d
    mov $0xffffe3ff, %r10d
    mov %ax, (%rdi)
    mov ffi_closure_unix64@GOTPCREL(%rip), %rax
    mov %rax, 2(%rdi)
    mov %r9w, 10(%rdi)
    mov %r8, 12(%rdi)
    xor %eax, %eax
    testb $8, 0x1d(%rsi)
    setne %al
    add $0x49f8, %ax
    mov %ax, 20(%rdi)
    mov %r10w, 22(%rdi)
    call *mmap@GOTPCREL(%rip)
    ret
    .size ffi_prep_closure_loc, .-ffi_prep_closure_loc
    .globl ffi_closure_unix64
    .type ffi_closure_unix64, @function
ffi_closure_unix64:
    jb 1f
    mov %r10, %rax
1:  ret
    .size ffi_closure_unix64, .-ffi_closure_unix64
"""


def test_libffi_before_3_3_gets_carry_stubs(assemble, tmp_path):
    from bincfi.rewrite.emit import FLAG_FFI, FLAG_FFI_CARRY
    from bincfi.rewrite.rewriter import rewrite
    from bincfi.rewrite.sites import RewrittenModule

    path = assemble(FAKE_LIBFFI_31)
    a = analyze(ElfImage.from_path(path))
    f = libffi.find(a)
    entry = next(s.value for s in a.image.dynamic_symbols if s.name == "ffi_closure_unix64")
    assert f is not None and f.carry and f.entries == (entry,) and f.mmap_slots
    rewrite(path, tmp_path / "ffi.cfi")
    m = RewrittenModule.from_path(tmp_path / "ffi.cfi")
    assert m.header_u32(12) & (FLAG_FFI | FLAG_FFI_CARRY) == FLAG_FFI | FLAG_FFI_CARRY
    assert m.header_u32(84) == entry
    # ffi[1] sets the carry flag, ffi[2] clears it; each then jumps to the entry's translation.
    assert m.image.read(m.header_u32(88), 1) == b"\xf9" and m.image.read(m.header_u32(92), 1) == b"\xf8"


def test_template_libffi_has_no_carry_stubs(assemble):
    f = libffi.find(analyze(ElfImage.from_path(assemble(FAKE_LIBFFI_35))))
    assert f is not None and not f.carry

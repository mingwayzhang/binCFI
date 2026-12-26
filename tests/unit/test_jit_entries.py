# SPDX-License-Identifier: BSD-2-Clause
"""The entry rule (jit/core.py plan_entries; docs/design.md "JIT engines" item 2): which
members of an engine module's allowed set get a 5-byte entry, on assembled shapes, one per
case (docs/cases.md JIT-8 to JIT-12)."""

from __future__ import annotations

import pytest

from bincfi.analysis.module import analyze
from bincfi.analysis.targets import scanned_code_pointers
from bincfi.elf import ElfImage
from bincfi.jit import core

# Each function is aligned (as GCC does at -O2), so the padding after a short one is nops.
SHAPES = r"""
    .text
    .globl f_tiny, f_loop, f_fwd, f_target, f_plain, f_vm, f_cramped, f_next, f_lone, f_after
    .p2align 4
    .type f_tiny, @function
f_tiny:                         # 3 bytes, then padding (JIT-8)
    .cfi_startproc
    xor %eax, %eax
    ret
    .cfi_endproc
    .size f_tiny, .-f_tiny

    .p2align 4
    .type f_loop, @function
f_loop:                         # a direct branch target 2 bytes in (JIT-9)
    .cfi_startproc
    xor %eax, %eax
1:  inc %eax
    cmp $3, %eax
    jb 1b
    ret
    .cfi_endproc
    .size f_loop, .-f_loop

    .p2align 4
    .type f_fwd, @function
f_fwd:                          # a 2-byte jmp, the next FDE right after it (JIT-11)
    .cfi_startproc
    jmp .Ltarget
    .cfi_endproc
    .size f_fwd, .-f_fwd
    .type f_target, @function
f_target:
.Ltarget:
    .cfi_startproc
    endbr64
    push %rbp
    .cfi_adjust_cfa_offset 8
    pop %rbp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size f_target, .-f_target

    .p2align 4
    .type f_plain, @function
f_plain:                        # a word in the data equals f_plain+4 (JIT-10)
    .cfi_startproc
    endbr64
    push %rbp
    .cfi_adjust_cfa_offset 8
    mov %rsp, %rbp
    pop %rbp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size f_plain, .-f_plain

    .p2align 4
    .type f_vm, @function
f_vm:                           # computed-goto labels 4 bytes apart (JIT-12)
    .cfi_startproc
    lea .Lh1(%rip), %rax
    lea .Lh2(%rip), %rcx
    jmp *%rax
.Lh1:
    add $1, %rbx
.Lh2:
    mov %rbx, %rsi
    xor %eax, %eax
    ret
    .cfi_endproc
    .size f_vm, .-f_vm

    .p2align 4
    .type f_cramped, @function
f_cramped:                      # 3 bytes, and the next FDE right after: no room
    .cfi_startproc
    xor %eax, %eax
    ret
    .cfi_endproc
    .size f_cramped, .-f_cramped
    .type f_next, @function
f_next:
    .cfi_startproc
    endbr64
    xor %eax, %eax
    ret
    .cfi_endproc
    .size f_next, .-f_next

    .p2align 4
    .type f_lone, @function
f_lone:                         # a lone ret, the next FDE right after it (JIT-15)
    .cfi_startproc
    ret
    .cfi_endproc
    .size f_lone, .-f_lone
    .type f_after, @function
f_after:
    .cfi_startproc
    push %rbx
    .cfi_adjust_cfa_offset 8
    pop %rbx
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size f_after, .-f_after

    .data
    .globl word
word:
    .quad {word}
    .section .data.rel.ro, "aw"
    .quad .Lh1                  # the labels are code pointers the module materializes
    .quad .Lh2
"""


@pytest.fixture(scope="module")
def shapes(tmp_path_factory):
    """The library, its analysis and its symbols. `word` holds f_plain+4 (an instruction
    boundary, as binCFI's word scan requires) as a plain number: the library is linked twice,
    the second time with the address the first one gave."""
    import subprocess

    work = tmp_path_factory.mktemp("entries")

    def build(word: int):
        src, obj, out = work / "s.s", work / "s.o", work / "s.so"
        src.write_text(SHAPES.replace("{word}", f"{word:#x}"))
        subprocess.run(["as", "--64", "-o", obj, src], check=True)
        subprocess.run(["ld", "-shared", "--eh-frame-hdr", "-z", "noexecstack", "-o", out, obj], check=True)
        return out

    path = build(0)
    syms = {s.name: s.value for s in ElfImage.from_path(path).dynamic_symbols if s.defined}
    path = build(syms["f_plain"] + 4)
    image = ElfImage.from_path(path)
    syms = {s.name: s.value for s in image.dynamic_symbols if s.defined}
    assert syms["f_plain"] + 4 == int.from_bytes(image.read(syms["word"], 8), "little")
    a = analyze(image)
    assert syms["f_plain"] + 4 in scanned_code_pointers(image, a.dis)  # what v1 counted as a pointer
    lea = sorted(i.rip_ref for i in a.dis.insns if i.mnemonic == "lea" and syms["f_vm"] <= i.addr < syms["f_cramped"])
    return a, syms, lea


def plan(a, functions=(), labels=()):
    ep = core.plan_entries(a, core.Allowed((), tuple(functions), tuple(labels)))
    return ep.functions, ep.labels, ep.forwarded, ep.unentered


def test_tiny_function_takes_the_padding_after_it(shapes):
    """docs/cases.md JIT-8"""
    a, syms, _ = shapes
    functions, labels, forwarded, unentered = plan(a, [syms["f_tiny"]])
    assert functions == (syms["f_tiny"],) and not labels and not forwarded and not unentered


def test_direct_branch_target_inside_the_entry_does_not_matter(shapes):
    """docs/cases.md JIT-9"""
    a, syms, _ = shapes
    assert plan(a, [syms["f_loop"]])[0] == (syms["f_loop"],)


def test_number_in_the_data_of_a_pic_module_is_no_pointer(shapes):
    """docs/cases.md JIT-10: `word` equals f_plain+4 but has no relocation."""
    a, syms, _ = shapes
    assert plan(a, [syms["f_plain"]])[0] == (syms["f_plain"],)


def test_two_byte_jump_forwards_to_its_target(shapes):
    """docs/cases.md JIT-11"""
    a, syms, _ = shapes
    functions, _, forwarded, _ = plan(a, [syms["f_fwd"]])
    assert forwarded == ((syms["f_fwd"], syms["f_target"]),) and functions == (syms["f_target"],)
    jm = core.JitModule(None, (), functions, (), forwarded)
    assert syms["f_fwd"] in jm.opened  # its own jump runs natively: its page is opened


def test_labels_too_close_for_two_entries(shapes):
    """docs/cases.md JIT-12: the second label gets its entry; the first is reported."""
    a, syms, (h1, h2) = shapes
    assert h2 == h1 + 4
    functions, labels, _, unentered = plan(a, [], [h1, h2])
    assert labels == (h2,) and not functions
    assert [t for t, _ in unentered] == [h1]


def test_lone_return_runs_natively(shapes):
    """docs/cases.md JIT-15"""
    a, syms, _ = shapes
    ep = core.plan_entries(a, core.Allowed((), (syms["f_lone"],)))
    assert ep.native == (syms["f_lone"],) and not ep.functions
    jm = core.JitModule(None, (), ep.functions, ep.labels, ep.forwarded, ep.unentered, ep.native)
    assert syms["f_lone"] in jm.opened


def test_function_without_room_makes_the_module_unsupported(shapes):
    a, syms, _ = shapes
    with pytest.raises(core.JitError, match="leave its FDE"):
        plan(a, [syms["f_cramped"]])


def test_relocated_pointer_into_the_entry(shapes):
    """A relocated pointer to h2 lies in h1's first 5 bytes: a function there would be refused;
    a label is reported."""
    a, syms, (h1, h2) = shapes
    _, labels, _, unentered = plan(a, [], [h1])
    assert labels == () and unentered[0][0] == h1


def test_not_a_code_pointer(shapes):
    a, syms, _ = shapes
    with pytest.raises(core.JitError, match="no code-pointer constant"):
        plan(a, [syms["f_tiny"] + 1])

# SPDX-License-Identifier: BSD-2-Clause
"""Indirect targets by class, jump tables, and branch-site classification."""

from __future__ import annotations

import bisect
import os
from pathlib import Path

import pytest
from tests.system import resolver_jumps, system_lib

from bincfi.analysis.module import analyze
from bincfi.analysis.targets import CALL_CLASS, RET_CLASS, BranchKind, TargetClass
from bincfi.disasm import Flow
from bincfi.elf import ElfImage

LIBC = system_lib("libc.so.6")
LDSO = Path(os.path.realpath("/lib64/ld-linux-x86-64.so.2"))


def sym(img: ElfImage, name: str) -> int:
    for s in list(img.dynamic_symbols) + list(img.static_symbols):
        if s.name == name:
            return s.value
    raise KeyError(name)


def labels(*names: str) -> str:
    """Hidden NOTYPE labels: in .symtab for the test, but not exported, preemptible, or
    function anchors."""
    return "".join(f"    .globl {n}\n    .hidden {n}\n" for n in names)


FUNC = "    .globl {0}\n    .type {0},@function\n{0}:\n    .cfi_startproc\n"
END = "    .cfi_endproc\n"
CASES = """
case0: mov $10, %eax
    ret
case1: mov $11, %eax
    ret
case2: mov $12, %eax
    ret
case3: mov $13, %eax
    ret
"""
REL_TABLE = """
    .section .rodata
    .p2align 2
{0}: .long case0-{0}, case1-{0}, case2-{0}, case3-{0}
    .text
"""


def cases(img: ElfImage) -> set[int]:
    return {sym(img, f"case{i}") for i in range(4)}


def test_pie_relative_table_with_bound(assemble):
    src = (
        "    .text\n"
        + labels("case0", "case1", "case2", "case3")
        + FUNC.format("f_switch")
        + """
    cmp $3, %edi
    ja .Ldef
    lea .Ltab(%rip), %rdx
    movslq (%rdx,%rdi,4), %rax
    add %rdx, %rax
    notrack jmp *%rax
.Ldef: xor %eax, %eax
    ret
"""
        + CASES
        + END
        + REL_TABLE.format(".Ltab")
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    (jt,) = a.jump_tables
    assert jt.form.bound == 4 and jt.form.size == 4 and jt.form.signed
    assert jt.form.table == jt.form.base
    assert set(jt.targets) == cases(a.image)
    assert cases(a.image) <= a.targets.of_class(TargetClass.CC)
    assert a.branches[jt.site] is BranchKind.JTAB


def test_dispatch_reached_only_through_another_table(assemble):
    """docs/cases.md JT-11: libgcc 8 and 10's execute_stack_op loads both table bases in its
    prologue, and the second switch's dispatch is reached only as a case of the first. Its
    targets are CC (found with the first table's jump as an edge); the site keeps its label
    (IJ: CALL, then RET), as such a walk may cross calls that do not return."""
    src = (
        "    .text\n"
        + labels("case0", "case1", "case2", "case3", "inner0", "inner1", "inner2", "inner3", "outer_dispatch")
        + FUNC.format("f_two_switches")
        + """
    push %r12
    .cfi_adjust_cfa_offset 8
    push %r13
    .cfi_adjust_cfa_offset 8
    lea .Louter(%rip), %r12
    lea .Linner(%rip), %r13
    call helper@PLT  # SUSE's as emits PC32 for a bare call (docs/cases.md TC-5)
    cmp $3, %edi
    ja .Ldef
    movslq (%r12,%rdi,4), %rax
    add %r12, %rax
outer_dispatch:
    notrack jmp *%rax
.Ldef: xor %eax, %eax
    lea .Louter(%rip), %r13  # another value: %r13 holds no constant for the whole function (JT-18)
    .cfi_remember_state
    pop %r13
    .cfi_adjust_cfa_offset -8
    pop %r12
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_restore_state
case0: mov $10, %eax
    jmp .Lout
case1: mov $11, %eax
    jmp .Lout
case2: mov $12, %eax
    jmp .Lout
case3:
    sub $1, %esi
    cmp $3, %sil
    ja .Ldef
    movzbl %sil, %esi
    movslq (%r13,%rsi,4), %rax
    add %r13, %rax
    jmp *%rax
inner0: mov $20, %eax
    jmp .Lout
inner1: mov $21, %eax
    jmp .Lout
inner2: mov $22, %eax
    jmp .Lout
inner3: mov $23, %eax
.Lout:
    pop %r13
    pop %r12
    ret
"""
        + END
        + FUNC.format("helper")
        + "    ret\n"
        + END
        + REL_TABLE.format(".Louter")
        + """
    .section .rodata
    .p2align 2
.Linner: .long inner0-.Linner, inner1-.Linner, inner2-.Linner, inner3-.Linner
    .text
"""
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    img = a.image
    inner = {sym(img, f"inner{i}") for i in range(4)}
    assert inner <= a.targets.of_class(TargetClass.CC)
    outer = next(jt for jt in a.jump_tables if jt.site == sym(img, "outer_dispatch"))
    assert set(outer.targets) == cases(img) and not outer.through_tables
    assert a.branches[outer.site] is BranchKind.JTAB
    (second,) = [jt for jt in a.jump_tables if jt.site != outer.site]
    assert set(second.targets) == inner and second.through_tables
    assert a.branches[second.site] is BranchKind.IJ



def test_table_base_held_for_the_whole_function(assemble):
    """docs/cases.md JT-18: PHP 8.0's execute_ex (RHEL 9) loads a switch table's base into a
    callee-saved register once, at its start, and dispatches through it inside a VM handler
    that only the function's own computed goto reaches: no backward path finds the `lea`. The
    register is written nowhere else in the function but by the `pop` of its epilogue, so it
    holds that base everywhere."""
    src = (
        "    .text\n"
        + labels("handler", "switch_dispatch", "case0", "case1", "case2", "case3")
        + FUNC.format("f_interp")
        + """
    push %r13
    .cfi_adjust_cfa_offset 8
    lea .Lsw(%rip), %r13
    mov (%rdx), %rax             # the next handler, from the interpreter's data: unknown here
    jmp *%rax
handler:                         # reached only by that jump (its address is in .Lhandlers)
    cmp $3, %esi
    ja .Ldone
    movslq (%r13,%rsi,4), %rax
    add %r13, %rax
switch_dispatch:
    notrack jmp *%rax
case0: mov $10, %eax
    jmp .Ldone
case1: mov $11, %eax
    jmp .Ldone
case2: mov $12, %eax
    jmp .Ldone
case3: mov $13, %eax
.Ldone:
    pop %r13
    .cfi_adjust_cfa_offset -8
    ret
"""
        + END
        + """
    .section .data.rel.ro
    .p2align 3
.Lhandlers: .quad handler
    .section .rodata
    .p2align 2
.Lsw: .long case0-.Lsw, case1-.Lsw, case2-.Lsw, case3-.Lsw
    .text
"""
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    img = a.image
    site = sym(img, "switch_dispatch")
    (jt,) = [jt for jt in a.jump_tables if jt.site == site]
    assert set(jt.targets) == cases(img) and a.branches[site] is BranchKind.JTAB


@pytest.mark.parametrize("copy", ["rep movsq", "movsq", "rep stosq", "rep cmpsb", "repne scasb"])
def test_string_instruction_between_base_and_dispatch(assemble, copy):
    """docs/cases.md JT-19: Oniguruma's matcher (libonig.so.5.4.0, Ubuntu 24.04) loads a
    switch table's base into %rax, copies its state with `rep movsq`, and dispatches through
    %rax. A string instruction writes its own pointers (and %rcx under rep), never %rax: the
    base is still there. (`stos` and `scas` read %rax; `lods` writes it.)"""
    src = (
        "    .text\n"
        + labels("switch_dispatch", "case0", "case1", "case2", "case3")
        + FUNC.format("f_match")
        + f"""
    lea .Lsw(%rip), %rax
    mov %rdx, %rsi
    mov $4, %ecx
    {copy}
    cmpl $3, (%r12)
    ja .Lout
    mov (%r12), %ecx
    movslq (%rax,%rcx,4), %rcx
    add %rax, %rcx
switch_dispatch:
    notrack jmp *%rcx
.Lout:
    xor %eax, %eax
    ret
"""
        + CASES
        + END
        + REL_TABLE.format(".Lsw")
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    img = a.image
    site = sym(img, "switch_dispatch")
    (jt,) = [jt for jt in a.jump_tables if jt.site == site]
    assert set(jt.targets) == cases(img) and a.branches[site] is BranchKind.JTAB


def test_jump_through_the_register_a_table_set(assemble):
    """docs/cases.md JT-16: glibc 2.28 to 2.35's __memmove_ssse3 enters each shl_N block
    through a table with %r9 = the block's own address, adds the offset of the block's loop
    to %r9, subtracts 7 more for the prefetching loop when the copy is large, and jumps
    through %r9 (also at each loop's end). Each such jump's targets are its own block's two
    loops."""
    src = (
        "    .text\n"
        + labels("dispatch", "blk0", "blk1", "blk2", "jmp1", "jmp2", "back1", "back2",
                 "loop1_a", "loop1_b", "loop2_a", "loop2_b")
        + FUNC.format("f_shl")
        + """
    lea .Lshl(%rip), %r11
    cmp $2, %edi
    ja .Lret
    movslq (%r11,%rdi,4), %r9
    lea (%r11,%r9), %r9
dispatch:
    jmp *%r9
.Lret: ret
blk0: mov $1, %eax
    ret
"""
        + "".join(f"""
blk{n}:
    lea loop{n}_a-blk{n}(%r9), %r9
    cmp %rcx, %rdx
    jb 1f
    lea loop{n}_b-loop{n}_a(%r9), %r9
1:
jmp{n}:
    jmp *%r9
    ud2
loop{n}_b: prefetchnta 0x1c0(%rsi)
loop{n}_a: sub $0x40, %rdx
    movaps 0x{n}f(%rsi), %xmm1
    lea 0x40(%rsi), %rsi
    movaps %xmm1, (%rdi)
    lea 0x40(%rdi), %rdi
    jb .Ldone{n}
back{n}:
    jmp *%r9
.Ldone{n}: ret
""" for n in (1, 2))
        + END
        + """
    .section .rodata
    .p2align 2
.Lshl: .long blk0-.Lshl, blk1-.Lshl, blk2-.Lshl
    .text
"""
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    img = a.image
    for n in (1, 2):
        loops = {sym(img, f"loop{n}_a"), sym(img, f"loop{n}_b")}
        for site in (f"jmp{n}", f"back{n}"):
            found = {t for jt in a.jump_tables if jt.site == sym(img, site) for t in jt.targets}
            assert found == loops, site
        assert loops <= a.targets.of_class(TargetClass.CC)


def test_index_normalised_before_the_load(assemble):
    # glibc: `sub $3,%edx; cmp $0xa,%edx; ja; lea; movsxd; add; jmp`. The table base must not
    # absorb the -3; the bound applies to the normalised index.
    src = (
        "    .text\n"
        + labels("case0", "case1", "case2", "case3")
        + FUNC.format("f_switch")
        + """
    sub $3, %edi
    cmp $3, %edi
    ja .Ldef
    lea .Ltab(%rip), %rdx
    movslq (%rdx,%rdi,4), %rax
    add %rdx, %rax
    jmp *%rax
.Ldef: xor %eax, %eax
    ret
"""
        + CASES
        + END
        + REL_TABLE.format(".Ltab")
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    (jt,) = a.jump_tables
    assert jt.form.bound == 4
    assert set(jt.targets) == cases(a.image)


@pytest.mark.parametrize(
    "check, index",
    [("cmp $3, %edi", "%r8"), ("cmp $3, %r8d", "%rdi")],
    ids=["check-on-source", "check-on-copy"],
)
def test_bound_checked_on_a_copy_of_the_index(assemble, check, index):
    # perl's sv_upgrade: `mov %ebx,%r8d; ...; cmp $0x10,%ebx; ja; ...; (%rdx,%r8,4)`. Walking
    # back, the check comes before the copy that shows it is about the index.
    src = (
        "    .text\n"
        + labels("case0", "case1", "case2", "case3")
        + FUNC.format("f_switch")
        + f"""
    mov %edi, %r8d
    {check}
    ja .Ldef
    lea .Ltab(%rip), %rdx
    movslq (%rdx,{index},4), %rax
    add %rdx, %rax
    jmp *%rax
.Ldef: xor %eax, %eax
    ret
"""
        + CASES
        + END
        + REL_TABLE.format(".Ltab")
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    (jt,) = a.jump_tables
    assert jt.form.bound == 4
    assert set(jt.targets) == cases(a.image)


@pytest.mark.parametrize(
    "first, second",
    [("cmp $1, %eax\n    ja .Ldisp", "cmp $3, %eax\n    ja .Ldef"),
     ("cmp $3, %eax\n    jbe .Ldisp", "cmp $9, %eax\n    ja .Ldef")],
    ids=["lower-bound-edge", "two-checks"],
)
def test_bound_does_not_depend_on_the_edge_or_hash_order(assemble, first, second):
    # readelf 2.38 (Ubuntu 22.04): `mov %eax,%ecx; cmp $1,%eax; ja dispatch; ...; dispatch:
    # cmp $0x12,%eax; ja; ...(%r11,%rcx,4)`. The first check, reached through its taken edge,
    # says eax > 1; it was taken for "2 entries", and which check bounded the copy depended
    # on the hash seed (docs/cases.md JT-17). Each seed runs in its own interpreter.
    import subprocess
    import sys

    src = (
        "    .text\n"
        + labels("case0", "case1", "case2", "case3")
        + FUNC.format("f_switch")
        + f"""
    mov %edi, %eax
    cmp $3, %eax
    ja .Ldef
    mov %eax, %ecx
    {first}
    xor %eax, %eax
    ret
.Ldisp:
    {second}
    lea .Ltab(%rip), %rdx
    movslq (%rdx,%rcx,4), %rax
    add %rdx, %rax
    jmp *%rax
.Ldef: xor %eax, %eax
    ret
"""
        + CASES
        + END
        + REL_TABLE.format(".Ltab")
    )
    path = assemble(src)
    probe = (
        "import sys\n"
        "from bincfi.analysis.module import analyze\n"
        "from bincfi.elf import ElfImage\n"
        "a = analyze(ElfImage.from_path(sys.argv[1]))\n"
        "print([(jt.form.bound, sorted(set(jt.targets))) for jt in a.jump_tables])\n"
    )
    img = ElfImage.from_path(path)
    want = repr([(4, sorted(cases(img)))])
    for seed in range(6):
        out = subprocess.run([sys.executable, "-c", probe, str(path)], capture_output=True, text=True,
                             env={**os.environ, "PYTHONHASHSEED": str(seed)}, check=True).stdout.strip()
        assert out == want, f"PYTHONHASHSEED={seed}"


@pytest.mark.parametrize(
    "reach",
    ["    mov $3, %edi\n    call visit\n", "    lea visit(%rip), %rax\n    mov $3, %edi\n    call *%rax\n"],
    ids=["direct-call", "address-taken"],
)
def test_bound_not_borrowed_from_a_tail_caller(assemble, reach):
    # std::format's _M_visit (gcc 13): a switch on a byte-sized enum has no check of its own.
    # One caller checks a narrower range and tail-jumps in; others call it with any value, so
    # the walk back must stop at the function's entry instead of taking the tail caller's check.
    src = (
        "    .text\n"
        + labels("case0", "case1", "case2", "case3")
        + "    .hidden visit\n"
        + FUNC.format("narrow")
        + """
    cmp $1, %dil
    ja .Lno
    jmp visit
.Lno: xor %eax, %eax
    ret
"""
        + END
        + FUNC.format("wide")
        + reach
        + "    ret\n"
        + END
        + FUNC.format("visit")
        + """
    lea .Ltab(%rip), %rcx
    movzbl %dil, %edi
    movslq (%rcx,%rdi,4), %rax
    add %rcx, %rax
    notrack jmp *%rax
"""
        + CASES
        + END
        + REL_TABLE.format(".Ltab")
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    (jt,) = a.jump_tables
    assert jt.form.bound is None
    assert set(jt.targets) == cases(a.image)


def test_bound_checked_before_a_jump_to_the_cold_part(assemble):
    # gcc's hot/cold splitting: the dispatch sits in `f.cold`, a separate FDE entered only by
    # jumps from `f`, where the check is. The walk back crosses into `f`.
    src = (
        "    .text\n"
        + labels("case0", "case1", "case2", "case3")
        + FUNC.format("hot")
        + """
    cmp $3, %edi
    ja .Lout
    jmp hot_cold
.Lout: xor %eax, %eax
    ret
"""
        + END
        + "    .type hot_cold,@function\nhot_cold:\n    .cfi_startproc\n"
        + """
    lea .Ltab(%rip), %rdx
    movslq (%rdx,%rdi,4), %rax
    add %rdx, %rax
    jmp *%rax
"""
        + CASES
        + END
        + REL_TABLE.format(".Ltab")
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    (jt,) = a.jump_tables
    assert jt.form.bound == 4
    assert set(jt.targets) == cases(a.image)


def test_table_entry_spilled_to_the_stack(assemble):
    # perl: the entry is loaded at the top of the function, kept in a stack slot, and
    # reloaded right before the jump.
    src = (
        "    .text\n"
        + labels("case0", "case1", "case2", "case3")
        + FUNC.format("f_switch")
        + """
    push %rbp
    mov %rsp, %rbp
    sub $32, %rsp
    cmp $3, %edi
    ja .Ldef
    lea .Ltab(%rip), %rdx
    movslq (%rdx,%rdi,4), %rax
    mov %rax, -24(%rbp)
    movq $0, -16(%rbp)
    mov %rsi, -8(%rbp)
    mov -24(%rbp), %rsi
    lea .Ltab(%rip), %rax
    add %rsi, %rax
    jmp *%rax
.Ldef: xor %eax, %eax
    leave
    ret
"""
        + CASES
        + END
        + REL_TABLE.format(".Ltab")
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    (jt,) = a.jump_tables
    assert jt.form.bound == 4
    assert set(jt.targets) == cases(a.image)
    assert a.branches[jt.site] is BranchKind.JTAB


def test_jump_into_code_at_a_fixed_stride(assemble):
    # libffi's return-type dispatch: the index comes from memory, the check is separated from
    # its jcc by flag-neutral instructions, and the jump goes to base + 16 * index.
    stubs = "".join(f"    .p2align 4\nstub{i}: mov ${i}, %eax\n    ret\n" for i in range(4))
    src = (
        "    .text\n"
        + labels("stub0", "stub1", "stub2", "stub3")
        + FUNC.format("f_dispatch")
        + """
    mov (%rdi), %rcx
    cmp $3, %cl
    movzbl %cl, %r10d
    lea stub0(%rip), %r11
    ja .Ldef
    add %r10d, %r10d
    lea (%r11,%r10,8), %r10
    jmp *%r10
.Ldef: xor %eax, %eax
    ret
"""
        + stubs
        + END
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    (jt,) = a.jump_tables
    assert (jt.form.table, jt.form.scale, jt.form.bound) == (None, 16, 4)
    assert set(jt.targets) == {sym(a.image, f"stub{i}") for i in range(4)}
    assert a.branches[jt.site] is BranchKind.JTAB


def test_dispatch_across_basic_blocks(assemble):
    # vfprintf-style: the target is computed in one block and jumped to from another, with
    # a code label (not the table) as the base, and no bound check.
    src = (
        "    .text\n"
        + labels("case0", "case1", "case2", "case3")
        + FUNC.format("f_goto")
        + """
    lea .Ltab(%rip), %rcx
    lea case0(%rip), %rdx
    movslq (%rcx,%rdi,4), %rax
    add %rdx, %rax
    test %esi, %esi
    jne .Lx
    jmp .Ljoin
.Lx: inc %esi
.Ljoin:
    jmp *%rax
"""
        + CASES
        + END
        + """
    .section .rodata
    .p2align 2
.Ltab: .long case0-case0, case1-case0, case2-case0, case3-case0
.Lother: .long 0x7fffffff
    .text
    .globl use_other
    .type use_other,@function
use_other:
    lea .Lother(%rip), %rax
    ret
"""
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    (jt,) = a.jump_tables
    assert jt.form.bound is None
    assert jt.form.base == sym(a.image, "case0") != jt.form.table
    assert set(jt.targets) == cases(a.image)


def test_unbounded_table_stops_at_the_next_referenced_object(assemble):
    # The second table's entries, read relative to the first table, would still be valid
    # targets here (same base): only the reference to .Ltab2 ends the first table.
    src = (
        "    .text\n"
        + labels("case0", "case1", "case2", "case3")
        + FUNC.format("f_a")
        + """
    lea .Ltab(%rip), %rdx
    movslq (%rdx,%rdi,4), %rax
    add %rdx, %rax
    jmp *%rax
"""
        + CASES
        + END
        + FUNC.format("f_b")
        + """
    lea .Ltab2(%rip), %rdx
    movslq (%rdx,%rdi,4), %rax
    add %rdx, %rax
    jmp *%rax
"""
        + END
        + """
    .section .rodata
    .p2align 2
.Ltab: .long case0-.Ltab, case1-.Ltab
.Ltab2: .long case2-.Ltab2, case3-.Ltab2
    .text
"""
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    by_site = {jt.site: set(jt.targets) for jt in a.jump_tables}
    c = [sym(a.image, f"case{i}") for i in range(4)]
    assert sorted(by_site.values(), key=min) == [{c[0], c[1]}, {c[2], c[3]}]


def test_non_pie_absolute_table(assemble):
    src = (
        "    .text\n"
        + labels("case0", "case1", "case2", "case3")
        + FUNC.format("_start")
        + """
    cmp $3, %rdi
    ja .Ldef
    jmp *.Ltab(,%rdi,8)
.Ldef: hlt
"""
        + CASES
        + END
        + """
    .section .rodata
    .p2align 3
.Ltab: .quad case0, case1, case2, case3
"""
    )
    a = analyze(ElfImage.from_path(assemble(src, kind="exec")))
    assert a.image.kind == "exec"
    (jt,) = a.jump_tables
    assert jt.form.size == 8 and jt.form.bound == 4 and jt.form.base == 0
    assert set(jt.targets) == cases(a.image)
    # Position-dependent code: the table entries are also found by the data scan.
    assert cases(a.image) <= a.targets.of_class(TargetClass.CK)


def test_biased_lookup_does_not_end_an_unbounded_table(assemble):
    """docs/cases.md JT-12: a load from a lookup array whose index starts at 1 names the
    address 8 bytes before the array, here the last entry of the unbounded table before it
    (clang 7, Fedora 29). That entry is still read."""
    src = (
        "    .text\n"
        + labels("case0", "case1", "case2", "case3")
        + FUNC.format("_start")
        + """
    mov %edi, %eax
    and $0x7fffffff, %eax
    jmp *.Ltab(,%rax,8)
"""
        + CASES
        + END
        + FUNC.format("lookup")
        + """
    mov .Ltab+24(,%rdi,8), %rax
    ret
"""
        + END
        + """
    .section .rodata
    .p2align 3
.Ltab: .quad case0, case1, case2, case3
.Lstrings: .quad .Lone, .Ltwo
.Lone: .asciz "one"
.Ltwo: .asciz "two"
"""
    )
    a = analyze(ElfImage.from_path(assemble(src, kind="exec")))
    (jt,) = a.jump_tables
    assert jt.form.bound is None
    assert set(jt.targets) == cases(a.image)
    assert cases(a.image) <= a.targets.of_class(TargetClass.CC)


def test_noreturn_call_does_not_fall_through_to_a_dispatch(assemble):
    """docs/cases.md JT-13: the table base lives in a callee-saved register set once before
    the loop, out of the walk's window (the loop body is long); an error path reuses the
    register and ends in `call die`, after which the compiler placed the loop (RHEL 8's
    perl, Perl_yylex). `die` never returns: another function ends with a call to it.
    Without that, the fall-through made the reused register reach the dispatch, and the
    long-range search for the base found two values."""
    body = """
    test %esi, %esi
    jnz .Lerr
    lea .Ltab(%rip), %r13
    jmp .Lloop
.Lerr:
    mov %rsi, %r13
    call die@PLT  # SUSE's as emits PC32 for a bare call (docs/cases.md TC-5)
.Lloop:
    .rept 60
    add $1, %ecx
    .endr
    cmp $3, %edi
    ja .Ldone
    mov %edi, %eax
    movslq (%r13,%rax,4), %rax
    add %r13, %rax
    notrack jmp *%rax
.Ldone:
    ret
"""
    die = FUNC.format("die") + "    mov $60, %eax\n    syscall\n    hlt\n" + END
    ends_in_die = FUNC.format("fatal") + "    xor %edi, %edi\n    call die@PLT\n" + END
    src = (
        "    .text\n" + labels("case0", "case1", "case2", "case3")
        + FUNC.format("f_lexer") + body + CASES + END + die + "{fatal}" + REL_TABLE.format(".Ltab")
    )
    a = analyze(ElfImage.from_path(assemble(src.replace("{fatal}", ends_in_die))))
    (jt,) = a.jump_tables
    assert set(jt.targets) == cases(a.image) and a.branches[jt.site] is BranchKind.JTAB
    # The evidence is what makes the difference: without a function that ends in `call die`,
    # die may return, and the table stays unknown.
    a = analyze(ElfImage.from_path(assemble(src.replace("{fatal}", ""))))
    assert not a.jump_tables


def test_table_and_cases_in_a_gap_after_the_jump(assemble):
    """docs/cases.md JT-14: hand-written code puts the table right after its jump and reaches
    the cases only through it (libffi 3.1's ffi_call_unix64, RHEL 8 and Fedora 29-35: every
    ctypes call returning a value takes it). Table and cases first decode as one gap; the
    cases inside the jump's own .eh_frame range become anchors, and only the table stays
    data."""
    src = (
        "    .text\n"
        + labels("case0", "case1", "case2", "case3")
        + FUNC.format("f_store")
        + """
    movzbl %dil, %r10d
    lea .Ltab(%rip), %r11
    movslq (%r11,%r10,4), %r10
    add %r11, %r10
    jmp *%r10
    .p2align 2
.Ltab: .long case0-.Ltab, case1-.Ltab, case2-.Ltab, case3-.Ltab
"""
        + CASES
        + END
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    (jt,) = a.jump_tables
    assert set(jt.targets) == cases(a.image) and a.branches[jt.site] is BranchKind.JTAB
    assert cases(a.image) <= a.targets.of_class(TargetClass.CC)
    assert a.dis.in_gap(jt.form.table) and not a.dis.is_boundary(jt.form.table)


def test_table_base_kept_across_a_tls_descriptor_call(assemble):
    """docs/cases.md JT-15: a TLS descriptor call preserves every register but %rax, so the
    compiler keeps the table base and the index in caller-saved registers across it, and
    schedules other instructions between its `lea` and the call (Python 3.15 built by GCC 16,
    Fedora 45: every module that uses TLS)."""
    src = (
        "    .section .tbss,\"awT\",@nobits\n    .p2align 3\ntv: .zero 8\n"
        "    .text\n"
        + labels("case0", "case1", "case2", "case3")
        + FUNC.format("f_dispatch")
        + """
    cmp $3, %edi
    ja .Ldone
    lea .Ltab(%rip), %rsi
    mov %edi, %edx
    lea tv@TLSDESC(%rip), %rax
    mov %r14, -16(%rsp)
    call *tv@TLSCALL(%rax)
    mov %rax, %r14
    movslq (%rsi,%rdx,4), %rax
    add %rsi, %rax
    notrack jmp *%rax
.Ldone:
    ret
"""
        + CASES + END + REL_TABLE.format(".Ltab")
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    (jt,) = a.jump_tables
    assert set(jt.targets) == cases(a.image) and a.branches[jt.site] is BranchKind.JTAB
    # An ordinary indirect call clobbers %rsi and %rdx: no table
    a = analyze(ElfImage.from_path(assemble(src.replace("call *tv@TLSCALL(%rax)", "call *%rax"))))
    assert not a.jump_tables


def test_target_classes(assemble):
    src = (
        "    .text\n"
        + FUNC.format("exported")
        + """
    lea helper(%rip), %rax
    call *%rax
    call helper
after_call:
    jmp *ext@GOTPCREL(%rip)
"""
        + END
        + labels("after_call")
        + """
    .type helper,@function
helper:
    .cfi_startproc
    ret
    .cfi_endproc
"""
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    img = a.image
    exported, helper, after = sym(img, "exported"), sym(img, "helper"), sym(img, "after_call")
    cls = a.targets.classes
    assert cls[exported] & TargetClass.ES
    assert cls[helper] == TargetClass.CK  # address taken with lea, not exported
    assert cls[after] & TargetClass.RA
    icall = a.dis.at(exported + 7)
    assert icall.flow is Flow.CALL and a.branches[icall.addr] is BranchKind.IC
    got_jmp = a.dis.at(after)
    assert a.branches[got_jmp.addr] is BranchKind.PLT  # -fno-plt style tail call through the GOT
    ret = a.dis.at(helper)
    assert a.branches[ret.addr] is BranchKind.RET
    assert BranchKind.RET.target_class == RET_CLASS and BranchKind.PLT.target_class == CALL_CLASS


# -- system modules ----------------------------------------------------------------------


@pytest.fixture(scope="module")
def libc():
    return analyze(ElfImage.from_path(LIBC))


def test_libc_targets(libc):
    t = libc.targets
    assert not t.misaligned  # every relocation, export, landing pad and table entry aligns
    names = {s.name: s.value for s in libc.image.exported_functions}
    for f in ("printf", "qsort", "system", "dlopen"):
        if f in names or f != "dlopen":  # libc exports dlopen from glibc 2.34 on (before: libdl)
            assert t.classes[names[f]] & TargetClass.ES
    # glibc 2.28 to 2.44 (M5e roots): CC 966 (RHEL 10's x86-64-v3 build, without the SSE2 and
    # SSSE3 string variants) to 2500, bounded tables 76 (RHEL 8, GCC 8) to 116
    assert t.count(TargetClass.EH) > 0 and t.count(TargetClass.CC) > 600
    bounded = [jt for jt in libc.jump_tables if jt.form.bound is not None]
    assert len(bounded) > 50


def test_ldso_resolver_jumps_are_plt_class():
    a = analyze(ElfImage.from_path(LDSO))
    r11 = [addr for addr, k in a.branches.items() if k is BranchKind.PLT and a.dis.at(addr).reg_ops == ("r11",)]
    assert len(r11) == resolver_jumps(LDSO) >= 4
    # glibc < 2.35's `lea . - _dl_tlsdesc_resolve_hold(%rip),%rsi` (docs/cases.md, explained
    # residue): the displacement is the lea's offset from its function's (aligned) entry,
    # which lies at or after the FDE's start; a value never called
    starts = sorted(a.eh.function_starts)

    def resolve_hold_slip(i, target):
        entry = i.addr - (target - i.end)
        return i.mnemonic == "lea" and i.rip_ref == target and entry % 16 == 0 and starts[bisect.bisect_right(starts, i.addr) - 1] <= entry <= i.addr

    for target in a.targets.misaligned:
        assert any(resolve_hold_slip(i, target) for i in a.dis.insns), hex(target)


# -- labelling indirect jumps --------------------------------------------------------------


JUMP_SHAPES = (
    "    .text\n    .globl _start\n_start:\n    ret\n"
    + FUNC.format("frameless_tail")
    + """
    mov (%rdi), %rax
    jmp *%rax
"""
    + END
    + FUNC.format("epilogue_tail")
    + """
    push %rbx
    .cfi_adjust_cfa_offset 8
    .cfi_offset %rbx, -16
    mov %rdi, %rbx
    call *(%rbx)
    mov 8(%rbx), %rax
    pop %rbx
    .cfi_adjust_cfa_offset -8
    .cfi_restore %rbx
    jmp *%rax
"""
    + END
    + FUNC.format("in_frame")
    + """
    push %rbx
    .cfi_adjust_cfa_offset 8
    jmp *(%rdi)
"""
    + END
    + FUNC.format("pop_jmp")
    + """
    pop %rcx
    .cfi_adjust_cfa_offset -8
    jmp *%rcx
"""
    + END
    + FUNC.format("switch_stack")
    + """
    mov 8(%rdi), %rsp
    jmp *(%rdi)
"""
    + END
    + FUNC.format("unread_table")
    + """
    notrack jmp *%rax
"""
    + END
    + FUNC.format("header_load")
    + """
    mov 0x18(%rdi), %rax
    jmp *%rax
"""
    + END
    + FUNC.format("args_size_tail")
    + """
    push %rbx
    .cfi_adjust_cfa_offset 8
    push $0
    .cfi_adjust_cfa_offset 8
    .cfi_escape 0x2e, 0x08
    call *(%rdi)
    .cfi_escape 0x2e, 0x00
    add $8, %rsp
    .cfi_adjust_cfa_offset -8
    pop %rbx
    .cfi_adjust_cfa_offset -8
    jmp *%rax
"""
    + END
    + "    .globl no_fde\nno_fde:\n    jmp *%rax\n"
)


def _jump_in(a, name: str) -> int:
    start = sym(a.image, name)
    for insn in a.dis.insns[a.dis.index_of(start) :]:
        if insn.flow is Flow.JMP and insn.indirect:
            return insn.addr
    raise AssertionError(f"no indirect jump in {name}")


def test_jump_labels(assemble):
    from bincfi.analysis.targets import JumpEvidence as E

    # static-pie: the ELF header is mapped at 0 and e_entry is a code address, as in libc.
    a = analyze(ElfImage.from_path(assemble(JUMP_SHAPES, kind="static-pie")))
    want = {
        "frameless_tail": (BranchKind.TAIL, E.ENTRY_HEIGHT),
        "epilogue_tail": (BranchKind.TAIL, E.ENTRY_HEIGHT),
        "in_frame": (BranchKind.IJ, E(0)),  # CFA = %rsp+16: the function still has a frame
        "pop_jmp": (BranchKind.IJ, E(0)),  # a return split into pop and jmp: CFA = %rsp
        "switch_stack": (BranchKind.IJ, E.ENTRY_HEIGHT | E.STACK_SWITCH),  # stale CFI, as in swapcontext
        "unread_table": (BranchKind.IJ, E.ENTRY_HEIGHT | E.NOTRACK),
        "header_load": (BranchKind.TAIL, E.ENTRY_HEIGHT),  # glibc's __overflow shape: not a table at 0x18
        # DW_CFA_GNU_args_size (arguments pushed for a call), which pyelftools 0.33 cannot decode:
        # 70 functions in libstdc++, among them virtual tail calls.
        "args_size_tail": (BranchKind.TAIL, E.ENTRY_HEIGHT),
        "no_fde": (BranchKind.IJ, E.NO_FDE),
    }
    got = {name: (a.branches[_jump_in(a, name)], a.jump_evidence[_jump_in(a, name)]) for name in want}
    assert got == want
    assert not a.jump_tables
    assert BranchKind.TAIL.target_class == BranchKind.JTAB.target_class == CALL_CLASS
    assert BranchKind.IJ.target_class == RET_CLASS | CALL_CLASS


def test_ldso_tail_call_into_libc_is_labelled():
    """The jump that broke Figure 2 at every start: ld.so tail-calls __libc_early_init through
    a pointer from its own symbol lookup."""
    from tests.groundtruth import debug_file_for, function_ranges

    a = analyze(ElfImage.from_path(LDSO))
    dbg = debug_file_for(a.image)
    if dbg is None:
        pytest.skip("libc6-dbg not installed")
    lo, hi = function_ranges(dbg)["_dl_call_libc_early_init"]
    (site,) = [x for x, k in a.branches.items() if lo <= x < hi and a.dis.at(x).flow is Flow.JMP]
    assert a.branches[site] is BranchKind.TAIL


def test_non_pie_personality_and_canonical_plt_entries(tmp_path):
    """In a position-dependent C++ program the CIE names the personality routine with an
    absolute 4-byte pointer to the program's PLT entry, and that PLT entry, like the one of
    any function whose address the program takes, is the function's address in the whole
    process (libstdc++'s vtables resolve to it). Neither is found by scanning data."""
    import subprocess

    src = tmp_path / "x.cc"
    src.write_text(
        "#include <cstdio>\n#include <stdexcept>\n"
        "int main(int argc, char **) {\n"
        '  try { if (argc > 5) throw std::runtime_error("x"); }\n'
        "  catch (const std::exception &e) { std::puts(e.what()); }\n"
        "}\n"
    )
    exe = tmp_path / "x"
    subprocess.run(["g++", "-O2", "-fno-pie", "-no-pie", "-o", exe, src], check=True)
    image = ElfImage.from_path(exe)
    plt = {s.name: s.value for s in image.canonical_plt_entries}
    assert "__gxx_personality_v0" in plt, plt
    a = analyze(image)
    assert a.targets.classes[plt["__gxx_personality_v0"]] & TargetClass.CK
    for name, addr in plt.items():
        assert a.targets.classes[addr] & TargetClass.ES, name


def test_constant_table_in_code_used_long_after_its_address_is_loaded(assemble):
    # libgcrypt's SHA-512 AVX2 code loads its round constants' address 115 instructions before
    # the first load from it; the table follows the function's `ret` in .text and must stay
    # data (not a target, not reachable code).
    filler = "".join(f"    rorx ${k % 63 + 1}, %rdx, %r13\n    xor %r13, %r14\n" for k in range(40))
    src = (
        "    .text\n"
        + labels("k_table")
        + FUNC.format("f_rounds")
        + "    lea k_table(%rip), %rbp\n"
        + filler
        + "    add 0(%rbp), %r14\n    add 8(%rbp), %r14\n    mov %r14, %rax\n    ret\n"
        + END
        + "    .p2align 4\nk_table: .quad 0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f\n"
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    table = sym(a.image, "k_table")
    assert table not in a.targets.classes
    assert table not in a.reachable


def test_code_pointer_followed_by_padding_nop(assemble):
    # docs/cases.md TGT-8: glibc 2.35's static strncmp resolver (GCC 11) loads an
    # implementation's address and branches away; alignment padding follows, a multi-byte nop
    # whose memory operand names the register. It is not a dereference: the address stays a
    # code pointer (the IFUNC PLT jumps there).
    src = (
        "    .text\n"
        + labels("impl")
        + "impl:\n    xor %eax, %eax\n    ret\n"
        + FUNC.format("resolver")
        + "    lea impl(%rip), %rax\n    test %edi, %edi\n    je 1f\n"
        + "    .byte 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00\n"  # cs nopw 0x0(%rax,%rax,1)
        + "1:  ret\n"
        + END
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    impl = sym(a.image, "impl")
    assert a.targets.classes.get(impl, 0) & TargetClass.CK


def test_tlsdesc_plt_stub_is_a_code_pointer(tmp_path):
    """docs/cases.md TGT-9: glibc before 2.35 binds TLS descriptors lazily: ld.so puts the
    module's DT_TLSDESC_PLT stub in each descriptor, and the first `call *(%rax)` reaches it."""
    import shutil
    import subprocess

    if shutil.which("gcc") is None:
        pytest.skip("needs gcc")
    (tmp_path / "t.c").write_text("__thread int v = 3;\nint get(void) { return v; }\n")
    lib = tmp_path / "libt.so"
    subprocess.run(
        ["gcc", "-O2", "-shared", "-fPIC", "-mtls-dialect=gnu2", "-Wl,-z,lazy", "-o", lib, tmp_path / "t.c"], check=True
    )
    img = ElfImage.from_path(lib)
    stub = img.dynamic_value("DT_TLSDESC_PLT")
    if not stub:
        pytest.skip("the linker made no DT_TLSDESC_PLT")
    assert analyze(img).targets.classes.get(stub, 0) & TargetClass.CK

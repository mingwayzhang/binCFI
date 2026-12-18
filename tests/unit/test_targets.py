"""Indirect targets by class, jump tables, and branch-site classification."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from bincfi.analysis.module import analyze
from bincfi.analysis.targets import CALL_CLASS, RET_CLASS, BranchKind, TargetClass
from bincfi.disasm import Flow
from bincfi.elf import ElfImage

LIBC = Path("/lib/x86_64-linux-gnu/libc.so.6")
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
    assert a.branches[jt.site] is BranchKind.IJ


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
        assert t.classes[names[f]] & TargetClass.ES
    assert t.count(TargetClass.EH) > 0 and t.count(TargetClass.CC) > 1000
    bounded = [jt for jt in libc.jump_tables if jt.form.bound is not None]
    assert len(bounded) > 80


def test_ldso_resolver_jumps_are_plt_class():
    a = analyze(ElfImage.from_path(LDSO))
    r11 = [addr for addr, k in a.branches.items() if k is BranchKind.PLT and a.dis.at(addr).reg_ops == ("r11",)]
    assert len(r11) == 6
    assert not a.targets.misaligned

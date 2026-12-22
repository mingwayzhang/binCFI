# SPDX-License-Identifier: BSD-2-Clause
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
    assert a.branches[jt.site] is BranchKind.JTAB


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


def test_switch_returns(assemble):
    # M5c: returns the shadow stack checks leniently (runtime/lookup.s __bincfi_ret_sw):
    # in a function that loads %rsp (setcontext), also when the `ret` is under the next FDE
    # and reached by falling through (glibc's setcontext, docs/cases.md SS-1), and in code
    # without unwind information. Ordinary returns stay strict.
    from bincfi.analysis.targets import switch_returns

    src = (
        FUNC.format("sw1")
        + "    mov 8(%rdi), %rsp\n    push %rcx\n    ret\n"
        + END
        + FUNC.format("sw2")
        + "    mov 8(%rdi), %rsp\n    push %rcx\n"
        + END
        + "    .cfi_startproc\n    xor %eax, %eax\n    ret\n"
        + END
        + FUNC.format("plain")
        + "    push %rbx\n    pop %rbx\n    ret\n"
        + END
        + "    .globl nofde\n    .type nofde,@function\nnofde:\n    ret\n"
    )
    img = ElfImage.from_path(assemble(src))
    a = analyze(img)
    rets = sorted(addr for addr, kind in a.branches.items() if kind is BranchKind.RET)
    assert len(rets) == 4
    assert switch_returns(a.dis, a.eh, a.branches) == {rets[0], rets[1], rets[3]}

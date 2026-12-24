# SPDX-License-Identifier: BSD-2-Clause
"""Translated unwind tables (rewrite/ehframe.py; docs/cases.md LDR-17, LDR-20).

Every original FDE gets a translated FDE whose row at each instruction's translation is the
original row there. The checks read the written copy the way libgcc does: the FDE comes from
a binary search of the copy's own .eh_frame_hdr (PT_GNU_EH_FRAME), not from the rewriter's
in-memory plan, so an FDE left out of the table fails here too. Translated LSDAs keep their
landing pads original; binCFI's lookup routines have FDEs; .bincfi.map is in no PT_LOAD.
"""

from __future__ import annotations

import bisect
import struct
from pathlib import Path

import pytest
from elftools.elf.elffile import ELFFile

from bincfi.analysis.eh import parse_lsda
from bincfi.disasm import Flow
from bincfi.elf import ElfImage
from bincfi.rewrite import ehframe
from bincfi.rewrite.ehframe import RSP, rows, rsp_offset, reads_rip
from bincfi.rewrite.rewriter import rewrite
from tests.conftest import SYSTEM_LIBC, SYSTEM_LOADER
from tests.system import system_lib, system_prog

SHAPES = r"""
    .text
    .globl f_frame
    .type f_frame, @function
f_frame:                        # saved registers, an early return, calls through a register,
    .cfi_startproc              # through the stack and to a global function (PLT)
    push %rbx
    .cfi_adjust_cfa_offset 8
    .cfi_offset %rbx, -16
    push %rbp
    .cfi_adjust_cfa_offset 8
    .cfi_offset %rbp, -24
    sub $8, %rsp
    .cfi_adjust_cfa_offset 8
    mov %rdi, %rbx
    test %rdi, %rdi
    jz 1f
    call *%rbx
    call g_leaf@PLT             # @PLT: SUSE's as (docs/cases.md TC-5)
    .cfi_remember_state
    add $8, %rsp
    .cfi_adjust_cfa_offset -8
    pop %rbp
    .cfi_adjust_cfa_offset -8
    pop %rbx
    .cfi_adjust_cfa_offset -8
ret_after_pops:
    ret                         # %rbx and %rbp were saved below %rsp: "same value" here
    .cfi_restore_state
1:  mov %rsi, (%rsp)
    call *(%rsp)
    add $8, %rsp
    .cfi_adjust_cfa_offset -8
    pop %rbp
    .cfi_adjust_cfa_offset -8
    pop %rbx
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc

    .globl g_leaf
    .type g_leaf, @function
g_leaf:
    .cfi_startproc
    ret
    .cfi_endproc

    .globl h_rbp
    .type h_rbp, @function
h_rbp:                          # an %rbp frame, `leave`, then a tail call through memory
    .cfi_startproc
    push %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    mov %rsp, %rbp
    .cfi_def_cfa_register %rbp
    sub $32, %rsp
    mov %rdi, -8(%rbp)
    call *-8(%rbp)
    leave
    .cfi_def_cfa %rsp, 8
    jmp *table(%rip)
    .cfi_endproc

    .data
table: .quad g_leaf
"""


class CopyTables:
    """A copy's unwind tables, searched as libgcc searches them."""

    def __init__(self, path: Path):
        self.image = ElfImage.from_path(path)
        read = self.image.read
        hdr = next(s for s in self.image.segments if s.type == "PT_GNU_EH_FRAME").vaddr
        assert tuple(read(hdr, 4)) == (1, 0x1B, 0x03, 0x3B), "eh_frame_hdr encodings"
        (n,) = struct.unpack("<I", read(hdr + 8, 4))
        table = [struct.unpack("<ii", read(hdr + 12 + 8 * i, 8)) for i in range(n)]
        self.starts = [hdr + s for s, _ in table]
        self.fdes = [hdr + f for _, f in table]
        assert self.starts == sorted(self.starts), "the table is sorted"
        self._parsed: dict[int, tuple] = {}

    def fde_at(self, pc: int):
        """The FDE covering pc and its rows, or None."""
        i = bisect.bisect_right(self.starts, pc) - 1
        if i < 0:
            return None
        at = self.fdes[i]
        if at not in self._parsed:
            (length,) = struct.unpack("<I", self.image.read(at, 4))
            f = ehframe.parse_eh_frame(self.image.read, at, at + 4 + length)[0]
            self._parsed[at] = (f, rows(f.cie, f.start, f.program))
        f, r = self._parsed[at]
        return (f, r) if f.start <= pc < f.end else None


def symbols(path: Path) -> dict[str, int]:
    with open(path, "rb") as fh:
        return {s.name: s["st_value"] for s in ELFFile(fh).get_section_by_name(".symtab").iter_symbols()}


def row_at(table: list, pc: int) -> tuple:
    return table[bisect.bisect_right([loc for loc, _ in table], pc) - 1][1]


def expected(row: tuple, insn) -> tuple:
    """The original row as the translation states it: a CFA that reads %rip (lazy PLT
    entries) evaluated at the instruction, and the dead slots at a `ret`."""
    cfa = row[0]
    if cfa[0] == "expr" and reads_rip(cfa[1]):
        row = (("reg", RSP, rsp_offset(cfa[1], insn.addr)), *row[1:])
    if insn.flow is Flow.RET and (dead := ehframe._dead_regs(row[0], row[1])):
        row = (row[0], tuple(sorted((dict(row[1]) | {r: ("same",) for r in dead}).items())), row[2])
    return row


def original_fdes(path: Path) -> tuple[ElfImage, list]:
    image = ElfImage.from_path(path)
    sec = image.section(".eh_frame")
    return image, [f for f in ehframe.parse_eh_frame(image.read, sec.addr, sec.addr + sec.size) if f.end > f.start]


def check_rows(original: Path, copy: Path, result) -> CopyTables:
    """At every instruction an original FDE covers (the last one to start, for nested
    FDEs), the copy's table finds a translated FDE whose row is the original row."""
    image, fdes = original_fdes(original)
    tables = CopyTables(copy)
    insns = result.analysis.dis.insns
    addrs = [i.addr for i in insns]
    owner: dict[int, tuple] = {}
    for f in sorted(fdes, key=lambda f: f.start):
        r = rows(f.cie, f.start, f.program)
        for k in range(bisect.bisect_left(addrs, f.start), bisect.bisect_left(addrs, f.end)):
            owner[k] = r
    checked = 0
    for k, r in owner.items():
        insn = insns[k]
        t = result.translation[insn.addr]
        found = tables.fde_at(t)
        assert found is not None, f"no translated FDE covers {insn.addr:#x} (at {t:#x})"
        got = row_at(found[1], t)
        assert got == expected(row_at(r, insn.addr), insn), f"rows differ at {insn.addr:#x}: {insn}"
        checked += 1
    assert checked > 0
    return tables


def test_translated_rows_equal_the_original(assemble, tmp_path):
    original = assemble(SHAPES, kind="shared")
    copy = tmp_path / "shapes.cfi"
    result = rewrite(original, copy)
    assert result.fdes_skipped == {}
    assert result.fdes_translated >= 3
    tables = check_rows(original, copy, result)
    # The dead slots: the original row still names %rbx's and %rbp's slots, now below %rsp
    ret = symbols(original)["ret_after_pops"]
    _, fdes = original_fdes(original)
    f = next(f for f in fdes if f.start <= ret < f.end)
    before = dict(row_at(rows(f.cie, f.start, f.program), ret)[1])
    after = dict(row_at(tables.fde_at(result.translation[ret])[1], result.translation[ret])[1])
    assert before[3] == ("offset", -16) and before[6] == ("offset", -24)
    assert after[3] == after[6] == ("same",)


def test_a_wrong_row_leaves_the_fde_out(assemble, tmp_path, monkeypatch):
    """verify() compares the assembled rows with the original ones: an FDE whose rows differ
    is reported and left out of the table, so an unwinder finds nothing rather than a wrong
    rule."""
    original = assemble(SHAPES, kind="shared")
    sym = symbols(original)
    init = ehframe.FramePlan.__init__

    def broken(self, analysis):
        init(self, analysis)
        # drop the row change at h_rbp's `mov %rsp,%rbp` (.cfi_def_cfa_register %rbp)
        start = sym["h_rbp"]
        at = sorted(a for a in self.lines if start < a < start + 16)
        del self.lines[at[1]]

    monkeypatch.setattr(ehframe.FramePlan, "__init__", broken)
    copy = tmp_path / "broken.cfi"
    result = rewrite(original, copy)
    assert sum(result.fdes_skipped.values()) == 1, result.fdes_skipped
    tables = CopyTables(copy)
    assert tables.fde_at(result.translation[sym["h_rbp"]]) is None
    assert tables.fde_at(result.translation[sym["f_frame"]]) is not None


MODULES = {
    "ld.so": SYSTEM_LOADER,
    "libc": SYSTEM_LIBC,
    "libstdc++": system_lib("libstdc++.so.6"),
    "python3.12": system_prog("python3.12"),
}


@pytest.mark.parametrize("name", list(MODULES))
def test_real_modules(name, tmp_path):
    path = MODULES[name]
    if not path.is_file():
        pytest.skip(f"{path} not installed")
    copy = tmp_path / f"{name}.cfi"
    result = rewrite(path, copy)
    assert result.fdes_skipped == {}, result.fdes_skipped
    tables = check_rows(path, copy, result)
    img = tables.image

    # binCFI's lookup routines have FDEs (the binCFI header's routine fields)
    text = img.section(".bincfi.text").addr
    fields = struct.unpack("<4I", img.read(text + 48, 16)) + struct.unpack("<2I", img.read(text + 72, 8))
    for routine in fields:
        assert tables.fde_at(routine) is not None, f"lookup routine at {routine:#x} has no FDE"

    # .bincfi.map is for tools: in the file, never mapped
    m = img.section(".bincfi.map")
    assert m is not None and not m.flags & 2  # SHF_ALLOC
    for s in img.load_segments:
        assert not (s.offset < m.offset + m.size and m.offset < s.offset + s.filesz), ".bincfi.map is loaded"

    # Translated LSDAs: call sites at the translations, landing pads unchanged
    image, fdes = original_fdes(path)
    for f in fdes:
        if f.lsda is None:
            continue
        nf, _ = tables.fde_at(result.translation[f.start])
        assert nf.lsda is not None
        before = parse_lsda(image, f.lsda, f.start)
        after = parse_lsda(img, nf.lsda, nf.start)
        assert [s.landing_pad for s in after] == [s.landing_pad for s in before], f"landing pads of {f.start:#x}"
        for b, a in zip(before, after):
            if b.start in result.translation:
                assert a.start == result.translation[b.start], f"call site {b.start:#x}"

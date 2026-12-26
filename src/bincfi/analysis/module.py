# SPDX-License-Identifier: BSD-2-Clause
"""Whole-module analysis: disassembly, indirect targets by class, and indirect branch sites."""

from __future__ import annotations

import time
from dataclasses import dataclass

from bincfi.analysis.eh import EhInfo
from bincfi.analysis.jumptables import JumpTable, find_jump_tables, gap_table_targets
from bincfi.analysis.kcfi import find_kcfi_checks
from bincfi.analysis.noreturn import noreturn_callees
from bincfi.analysis.targets import (
    BranchKind,
    JumpEvidence,
    Targets,
    TargetClass,
    classify_branches,
    instruction_code_pointers,
    label_jumps,
    relocation_code_pointers,
    scanned_code_pointers,
)
from bincfi.disasm import Disassembly, Flow, disassemble
from bincfi.elf import ElfImage


@dataclass
class Analysis:
    image: ElfImage
    eh: EhInfo
    dis: Disassembly
    reachable: set[int]  # instructions reachable from anchors and indirect targets
    targets: Targets
    branches: dict[int, BranchKind]
    jump_tables: list[JumpTable]
    seconds: float
    kcfi_checks: list[int]  # clang kCFI check sites; such binaries are not supported
    jump_evidence: dict[int, JumpEvidence]  # per indirect jump (IJ, TAIL, JTAB): why it got its label


def _first_at_or_after(dis: Disassembly, addr: int) -> int:
    import bisect

    return bisect.bisect_left(dis._addrs, addr)


def entry_points(image: ElfImage) -> set[int]:
    """Code that the kernel or the dynamic loader enters directly: the entry point, DT_INIT,
    DT_FINI, the init/fini arrays, and DT_TLSDESC_PLT, the stub that glibc before 2.35 puts
    in every TLS descriptor until its first use (lazy binding; docs/cases.md TGT-9). They are
    code-pointer constants (CK) whether or not they also start an .eh_frame range."""
    out = set(image.init_array) | set(image.fini_array) | set(image.preinit_array)
    if image.entry:
        out.add(image.entry)
    for tag in ("DT_INIT", "DT_FINI", "DT_TLSDESC_PLT"):
        v = image.dynamic_value(tag)
        if v:
            out.add(v)
    return {a for a in out if image.in_code(a)}


def strong_anchors(image: ElfImage, eh: EhInfo) -> set[int]:
    """Addresses known to start an instruction."""
    out = set(eh.function_starts) | {s.value for s in image.exported_functions} | entry_points(image)
    return {a for a in out if image.in_code(a)}


def analyze(image: ElfImage, extra_anchors: frozenset[int] = frozenset()) -> Analysis:
    """`extra_anchors`: case code found through a table in a gap (JT-14), from a first pass."""
    t0 = time.monotonic()
    eh = EhInfo(image)
    anchors = strong_anchors(image, eh) | extra_anchors
    reloc_ptrs = relocation_code_pointers(image)
    dis = disassemble(image, anchors, reloc_ptrs)

    targets = Targets()
    exported = [*image.exported_functions, *image.canonical_plt_entries]
    targets.add(dis, (s.value for s in exported if image.in_code(s.value)), TargetClass.ES)
    targets.add(dis, eh.landing_pads, TargetClass.EH)
    ck = reloc_ptrs | entry_points(image) | eh.personality_routines
    if not image.is_position_independent:
        ck |= scanned_code_pointers(image, dis)
    targets.add(dis, ck, TargetClass.CK)

    branches = classify_branches(image, dis)
    ij_sites = [i for i in dis if branches.get(i.addr) is BranchKind.IJ]

    call_targets = {i.target for i in dis if i.flow is Flow.CALL and i.target is not None}
    # New code pointers make more code reachable, which may hold more `lea`s and tables.
    tables: list[JumpTable] = []
    done: set[int] = set()
    reachable: set[int] = set()
    # Everything inside an .eh_frame range is code (compilers emit no data inside
    # functions; measured: no gap byte falls inside an FDE). Treating it as reachable keeps
    # one missed jump table from hiding the code behind it.
    fde_code = {
        i.addr
        for f in eh.frame_entries
        if f.end > f.code_start
        for i in dis.insns[_first_at_or_after(dis, f.code_start) : _first_at_or_after(dis, f.end)]
    }
    noreturn = noreturn_callees(dis, eh.frame_entries)
    frames = tuple(sorted((f.code_start, f.end) for f in eh.frame_entries if f.end > f.code_start))
    while True:
        roots = set(dis.anchors) | set(targets.classes) | fde_code
        new_reach = dis.reachable_from(roots)
        if new_reach == reachable:
            break
        reachable = new_reach
        code_ptrs, data_ptrs = instruction_code_pointers(image, dis, reachable)
        targets.add(dis, code_ptrs, TargetClass.CK)
        targets.data_refs |= data_ptrs
        todo = [i for i in ij_sites if i.addr in reachable and i.addr not in done]
        done.update(i.addr for i in todo)
        entries = frozenset(call_targets | targets.of_class(TargetClass.ES | TargetClass.CK))
        new_tables = find_jump_tables(image, dis, todo, entries, noreturn, frames)
        tables += new_tables
        targets.add(dis, (t for jt in new_tables for t in jt.targets), TargetClass.CC)

    if not extra_anchors:
        resolved = {jt.site for jt in tables}
        left = [i for i in ij_sites if i.addr in reachable and i.addr not in resolved]
        more = gap_table_targets(image, dis, left, frames, entries, noreturn) if left else set()
        if more:
            return analyze(image, frozenset(more))

    calls = (i for i in dis if i.flow is Flow.CALL and i.addr in reachable)
    targets.add(dis, (i.end for i in calls), TargetClass.RA)
    kcfi = find_kcfi_checks(dis, reachable)
    evidence = label_jumps(dis, eh, branches, tables)
    return Analysis(image, eh, dis, reachable, targets, branches, tables, time.monotonic() - t0, kcfi, evidence)

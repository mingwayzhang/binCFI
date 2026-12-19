"""Indirect control-flow targets and indirect branch sites (paper §3, Figure 2).

Target classes, per module:

    RA  return addresses: the instruction after every call
    EH  exception landing pads (.gcc_except_table)
    ES  exported functions (.dynsym)
    CK  code-pointer constants: relocations, RIP-relative `lea`s, and in non-PIE code
        absolute immediates and pointer-sized values in data
    CC  computed code pointers: jump-table entries

Policy: RET and indirect JMP may reach RA | EH | CK | CC; PLT jumps and indirect CALL may
reach ES | CK | CC. Every target must be an instruction boundary of the disassembly.
"""

from __future__ import annotations

import enum
from collections.abc import Iterable
from dataclasses import dataclass, field

from bincfi.analysis.jumptables import _dest, reg64
from bincfi.disasm import Disassembly, Flow, Insn
from bincfi.elf import ElfImage
from bincfi.elf import constants as C


class TargetClass(enum.IntFlag):
    RA = 1
    EH = 2
    ES = 4
    CK = 8
    CC = 16


RET_CLASS = TargetClass.RA | TargetClass.EH | TargetClass.CK | TargetClass.CC
CALL_CLASS = TargetClass.ES | TargetClass.CK | TargetClass.CC


class BranchKind(enum.Enum):
    RET = "ret"  # checked against RET_CLASS
    IJ = "ijmp"  # indirect jump: RET_CLASS
    IC = "icall"  # indirect call: CALL_CLASS
    PLT = "plt"  # PLT-style jump to another function's entry: CALL_CLASS

    @property
    def target_class(self) -> TargetClass:
        return CALL_CLASS if self in (BranchKind.IC, BranchKind.PLT) else RET_CLASS


PLT_SECTIONS = (".plt", ".plt.sec", ".plt.got")
GOT_RELOCS = frozenset({C.R_X86_64_GLOB_DAT, C.R_X86_64_JUMP_SLOT, C.R_X86_64_64})


@dataclass
class Targets:
    classes: dict[int, TargetClass] = field(default_factory=dict)
    # Candidates that are not instruction boundaries, by why. Only `misaligned` (inside
    # decoded code, between instruction starts) points at a possible analysis error.
    misaligned: dict[int, TargetClass] = field(default_factory=dict)
    data_refs: set[int] = field(default_factory=set)  # into a gap: data inside code
    outside: set[int] = field(default_factory=set)  # not in code, e.g. after a final noreturn call

    def add(self, dis: Disassembly, addrs: Iterable[int], cls: TargetClass) -> None:
        for a in addrs:
            if dis.is_boundary(a):
                self.classes[a] = self.classes.get(a, TargetClass(0)) | cls
            elif not dis.image.in_code(a):
                self.outside.add(a)
            elif dis.in_gap(a):
                self.data_refs.add(a)
            else:
                self.misaligned[a] = self.misaligned.get(a, TargetClass(0)) | cls

    def of_class(self, cls: TargetClass) -> set[int]:
        return {a for a, c in self.classes.items() if c & cls}

    def count(self, cls: TargetClass) -> int:
        return sum(1 for c in self.classes.values() if c & cls)


# -- code pointer constants --------------------------------------------------------------


def relocation_code_pointers(image: ElfImage) -> set[int]:
    """Code addresses that relocations store into memory."""
    out = set()
    lazy = not image.bind_now
    for r in image.relocations:
        if lazy and r.type == C.R_X86_64_JUMP_SLOT:
            # Lazy binding: until the first call resolves it, the GOT slot holds (relocated by
            # the load base) the address of the PLT entry's `push n; jmp PLT0` tail, and the
            # PLT jump goes there.
            initial = image.read_u64(r.offset)
            if image.in_code(initial):
                out.add(initial)
        if r.type in C.LOCAL_ADDRESS_RELOCS:
            value = r.addend
        elif r.type in GOT_RELOCS and r.symbol is not None and r.symbol.defined and r.symbol.value:
            # Resolves to this module's definition unless interposed.
            value = r.symbol.value + (r.addend if r.type == C.R_X86_64_64 else 0)
        else:
            continue
        if image.in_code(value):
            out.add(value)
    return out


DATA_USE_WINDOW = 16


def _points_to_data(dis: Disassembly, insn: Insn, reg: str | None) -> bool:
    """`insn` loads a code address into `reg`. True only if the straight-line code after it
    dereferences `reg` (as a memory base or index) and does nothing else with it before it
    is redefined: a pointer to data inside code (a table after a `ret`), not a code pointer.
    Any other use (stored, copied, passed to a call, branched through) counts as a code
    pointer, which is the safe side for CFI. Data pointers must not become targets or roots
    of reachability, or the overlay would overwrite data the program reads."""
    if reg is None:
        return False
    deref = False
    k = dis.index_of(insn.addr)
    for _ in range(DATA_USE_WINDOW):
        k += 1
        if k >= len(dis.insns) or dis.insns[k].addr != dis.insns[k - 1].end:
            break
        nxt = dis.insns[k]
        m = nxt.mem
        in_mem = m is not None and reg in (reg64(m.base), reg64(m.index))
        redefined = _dest(nxt) == reg
        if in_mem and nxt.mnemonic != "lea":
            deref = True
        elif in_mem or (reg in {reg64(r) for r in nxt.reg_ops} and not redefined):
            return False  # escapes: stored, copied, compared, offset, branched through
        if nxt.flow is Flow.CALL:
            return deref  # arguments escape into the callee; caller-saved registers die
        if redefined or nxt.flow in (Flow.JMP, Flow.RET, Flow.HALT):
            break
    return deref


def instruction_code_pointers(image: ElfImage, dis: Disassembly, reachable: set[int]) -> tuple[set[int], set[int]]:
    """Code addresses computed by instructions: RIP-relative `lea`, and absolute immediates in
    position-dependent code. Returns (code pointers, pointers to data inside code)."""
    absolute = not image.is_position_independent
    code, data = set(), set()
    for insn in dis:
        if insn.addr not in reachable:
            continue
        if insn.mnemonic == "lea" and insn.rip_ref is not None and image.in_code(insn.rip_ref):
            reg = reg64(insn.reg_ops[0]) if insn.reg_ops else None
            (data if _points_to_data(dis, insn, reg) else code).add(insn.rip_ref)
        if absolute:
            for imm in insn.imms:
                v = imm & 0xFFFFFFFFFFFFFFFF
                if image.in_code(v):
                    (data if _points_to_data(dis, insn, _dest(insn)) else code).add(v)
    return code, data


def scanned_code_pointers(image: ElfImage, dis: Disassembly) -> set[int]:
    """Position-dependent modules: 8-byte values at any offset of non-executable data, and of
    gaps (data inside code), that point at an instruction boundary."""
    blobs: list[bytes] = []
    for s in image.sections:
        if s.allocated and not s.executable and s.type != "SHT_NOBITS" and s.size:
            blobs.append(image.read(s.addr, s.size))
    for g in dis.gaps:
        blobs.append(image.read(g.start, g.end - g.start))
    lo = min(r.start for r in image.code_ranges)
    hi = max(r.end for r in image.code_ranges)
    out = set()
    for blob in blobs:
        for k in range(8):  # every byte offset: one aligned view per phase
            n = (len(blob) - k) // 8 * 8
            if n <= 0:
                continue
            for v in memoryview(blob[k : k + n]).cast("Q"):
                if lo <= v < hi and dis.is_boundary(v):
                    out.add(v)
    return out


# -- branch sites ------------------------------------------------------------------------


def classify_branches(image: ElfImage, dis: Disassembly) -> dict[int, BranchKind]:
    plt_ranges = [(s.addr, s.end) for name in PLT_SECTIONS if (s := image.section(name)) is not None]
    got_slots = {r.offset for r in image.relocations if r.type in GOT_RELOCS}
    # ld.so's lazy-binding trampolines (_dl_runtime_resolve_*, _dl_runtime_profile_*) end in
    # `jmp *%r11` to the resolved function: a PLT-style transfer (the paper replaced the
    # 32-bit `ret` there with such a jump).
    is_ldso = (image.soname or "").startswith("ld-linux")
    kinds = {}
    for insn in dis:
        if insn.flow is Flow.RET:
            kinds[insn.addr] = BranchKind.RET
        elif insn.flow is Flow.CALL and insn.indirect:
            kinds[insn.addr] = BranchKind.IC
        elif insn.flow is Flow.JMP and insn.indirect:
            if any(lo <= insn.addr < hi for lo, hi in plt_ranges):
                kinds[insn.addr] = BranchKind.PLT
            elif insn.rip_ref is not None and insn.rip_ref in got_slots:
                kinds[insn.addr] = BranchKind.PLT  # jmp *foo@GOTPCREL(%rip): -fno-plt tail call
            elif is_ldso and insn.reg_ops == ("r11",):
                kinds[insn.addr] = BranchKind.PLT
            else:
                kinds[insn.addr] = BranchKind.IJ
    return kinds

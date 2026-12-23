# SPDX-License-Identifier: BSD-2-Clause
"""Indirect control-flow targets and indirect branch sites (paper §3, Figure 2).

Target classes, per module:

    RA  return addresses: the instruction after every call
    EH  exception landing pads (.gcc_except_table)
    ES  exported functions (.dynsym), and an executable's canonical PLT entries
    CK  code-pointer constants: relocations, RIP-relative `lea`s, and in non-PIE code
        absolute immediates and pointer-sized values in data
    CC  computed code pointers: jump-table entries

Policy (docs/design.md, "Policy"): RET may reach RA | EH | CK | CC; PLT jumps and indirect
CALL may reach ES | CK | CC. Indirect jumps are labelled by what they do (`label_jumps`):

    jump-table dispatch     the analysis found an indexed table there  ES | CK | CC
    tail call               the frame is gone (.eh_frame), no stack    ES | CK | CC
                            switch in the function
    any other               a return split into pop + jmp, longjmp,    either class
                            a context switch, no unwind information

Every target must be an instruction boundary of the disassembly.
"""

from __future__ import annotations

import enum
from collections.abc import Iterable
from dataclasses import dataclass, field

from bincfi.analysis.eh import EhInfo
from bincfi.analysis.jumptables import JumpTable, _dest, reg64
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
    IJ = "ijmp"  # indirect jump that is neither of the two below: either class
    IC = "icall"  # indirect call: CALL_CLASS
    PLT = "plt"  # PLT-style jump to another function's entry: CALL_CLASS
    TAIL = "tail"  # indirect jump that is a tail call: CALL_CLASS
    JTAB = "jtab"  # jump-table dispatch: CALL_CLASS (its targets are CC)

    @property
    def target_class(self) -> TargetClass:
        if self is BranchKind.RET:
            return RET_CLASS
        if self is BranchKind.IJ:
            return RET_CLASS | CALL_CLASS
        return CALL_CLASS


class JumpEvidence(enum.IntFlag):
    """What the analysis knows about an indirect jump (recorded per site in .bincfi.sites)."""

    ENTRY_HEIGHT = 1  # .eh_frame: CFA = %rsp + 8, return address at CFA - 8 (frame gone)
    NOTRACK = 2  # CET `notrack` prefix: the compiler's mark for a jump-table dispatch
    NO_FDE = 4  # no .eh_frame entry covers the jump
    STACK_SWITCH = 8  # the function loads %rsp from somewhere other than its own frame
    JUMP_TABLE = 16  # the jump-table analysis found an indexed table for this jump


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


# How far `_points_to_data` follows straight-line code for the uses of a loaded address.
# Unrolled crypto loads its constant table's address long before the first use (libgcrypt's
# SHA-512 AVX2 code: 115 instructions); any use other than a load still ends the search as a
# code pointer.
DATA_USE_WINDOW = 256


def _points_to_data(dis: Disassembly, insn: Insn, reg: str | None) -> bool:
    """`insn` loads a code address into `reg`. True only if the straight-line code after it
    dereferences `reg` (as a memory base or index) and does nothing else with it before it
    is redefined: a pointer to data inside code (a table after a `ret`), not a code pointer.
    Any other use (stored, copied, passed to a call, branched through) counts as a code
    pointer, which is the safe side for CFI. Data pointers must not become targets or roots
    of reachability: their bytes would be decoded as code and given translations."""
    if reg is None:
        return False
    deref = False
    k = dis.index_of(insn.addr)
    for _ in range(DATA_USE_WINDOW):
        k += 1
        if k >= len(dis.insns) or dis.insns[k].addr != dis.insns[k - 1].end:
            break
        nxt = dis.insns[k]
        if nxt.mnemonic == "nop":
            continue  # a multi-byte nop's memory operand is never accessed (docs/cases.md TGT-8)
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


# Allocated sections that hold linking and unwinding metadata, not program data: their
# values are not pointers the program loads and branches through. The code addresses in
# them that are reached are taken from their meaning instead: exported functions and
# canonical PLT entries (ES, from .dynsym), personality routines (CK, from the CIEs), and the
# loader's DT_INIT/DT_FINI and init arrays (CK, entry_points).
METADATA_SECTION_TYPES = frozenset(
    {
        "SHT_DYNSYM",
        "SHT_SYMTAB",
        "SHT_STRTAB",
        "SHT_HASH",
        "SHT_GNU_HASH",
        "SHT_GNU_versym",
        "SHT_GNU_verdef",
        "SHT_GNU_verneed",
        "SHT_RELA",
        "SHT_REL",
        "SHT_RELR",
        "SHT_NOTE",
        "SHT_DYNAMIC",
    }
)
METADATA_SECTION_NAMES = frozenset({".interp", ".eh_frame", ".eh_frame_hdr", ".gnu.hash", ".relr.dyn"})


def scanned_code_pointers(image: ElfImage, dis: Disassembly) -> set[int]:
    """Position-dependent modules: 8-byte values at any offset of non-executable program data
    (not linking or unwinding metadata), and of gaps (data inside code), that point at an
    instruction boundary."""
    blobs: list[bytes] = []
    for s in image.sections:
        if s.type in METADATA_SECTION_TYPES or s.name in METADATA_SECTION_NAMES:
            continue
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


# -- labelling indirect jumps ------------------------------------------------------------


def _moves_stack(insn: Insn) -> bool:
    """`insn` sets %rsp to something other than an adjustment of the current frame: a load
    from memory, a copy of another register (other than %rbp), an exchange, `pop %rsp`. This
    is how longjmp, setcontext and an unwinder's context install switch stacks; their unwind
    information may not follow (glibc's swapcontext keeps saying CFA = %rsp + 8)."""
    if insn.mnemonic == "xchg":
        return "rsp" in insn.reg_ops
    first = insn.op_str.split(",", 1)[0].strip()
    if first not in ("rsp", "esp", "sp", "spl"):
        return False
    mn = insn.mnemonic
    if mn in ("cmp", "test", "push", "bt"):
        return False
    if mn in ("add", "sub") and (insn.imms or (len(insn.reg_ops) == 2 and insn.mem is None)):
        return False  # constant adjustment or alloca
    if mn == "and" and insn.imms:
        return False  # realignment, CFA kept in %rbp
    if mn == "lea" and insn.mem is not None and insn.mem.base in ("rsp", "rbp") and insn.mem.index is None:
        return False
    if mn == "mov" and insn.reg_ops == ("rsp", "rbp"):
        return False
    return True


def switch_returns(dis: Disassembly, eh: EhInfo, branches: dict[int, BranchKind]) -> set[int]:
    """Returns whose return address may be one the function put on a new stack itself: in a
    function that loads %rsp from elsewhere (setcontext, swapcontext, coroutine switches:
    `mov ..., %rsp; push target; ret`), or in code without unwind information. The shadow
    stack checks them leniently (runtime/lookup.s __bincfi_ret_sw); every other return must
    match its call exactly (docs/design.md, M5c).

    Also the returns that code after a stack move reaches, by falling through or by direct
    branches, in another FDE: glibc's setcontext ends in `xor %eax,%eax; ret` under the FDE
    that PSEUDO_END opens for its error path (docs/cases.md SS-1)."""
    out: set[int] = set()
    switches: dict[int, bool] = {}
    for addr, kind in branches.items():
        if kind is not BranchKind.RET:
            continue
        frames = eh.frame_entries_containing(addr)
        if not frames:
            out.add(addr)
            continue
        frame = max(frames, key=lambda f: f.start)
        if frame.start not in switches:
            switches[frame.start] = any(_moves_stack(i) for i in dis.between(frame.code_start, frame.end))
        if switches[frame.start]:
            out.add(addr)
    for insn in dis.insns:
        if "sp" in insn.op_str and _moves_stack(insn):
            out |= {a for a in _returns_after(dis, insn) if branches.get(a) is BranchKind.RET}
    return out


def _returns_after(dis: Disassembly, start: Insn, limit: int = 256) -> set[int]:
    """The `ret`s reached from `start` by falling through and by direct branches, in its
    first `limit` instructions; calls are assumed to return."""
    seen: set[int] = set()
    out: set[int] = set()
    work = [start.end]
    while work and len(seen) < limit:
        a = work.pop()
        if a in seen:
            continue
        seen.add(a)
        i = dis.at(a)
        if i is None:
            continue
        if i.flow is Flow.RET:
            out.add(a)
            continue
        if i.flow in (Flow.JMP, Flow.JCC) and i.target is not None:
            work.append(i.target)
        if not i.is_terminator:
            work.append(i.end)
    return out


def label_jumps(
    dis: Disassembly, eh: EhInfo, branches: dict[int, BranchKind], tables: list[JumpTable]
) -> dict[int, JumpEvidence]:
    """Turn indirect jumps (`BranchKind.IJ`) into jump-table dispatches (JTAB) and tail calls
    (TAIL) where the evidence says so, in place; the rest stay IJ and may reach either class.
    Returns the evidence for every indirect jump that was considered.

    A tail call is a jump where the function's frame is gone (CFA = %rsp + 8 with the return
    address at CFA - 8: the callee will return to our caller), in a function that never
    loads %rsp from elsewhere, without a `notrack` prefix (which marks a jump table the
    analysis could not read). Measured against libc6-dbg's DW_AT_call_tail_call records on
    glibc 2.39: every tail call through a pointer in ld.so (13) and libc (86) is found, and
    no other jump is taken for one."""
    indexed = {jt.site for jt in tables if jt.form.indexed and not jt.through_tables}
    switches: dict[int, bool] = {}
    evidence: dict[int, JumpEvidence] = {}
    for addr, kind in list(branches.items()):
        if kind is not BranchKind.IJ:
            continue
        insn = dis.at(addr)
        ev = JumpEvidence(0)
        if addr in indexed:
            ev |= JumpEvidence.JUMP_TABLE
        if insn is not None and "notrack" in insn.prefixes.split():
            ev |= JumpEvidence.NOTRACK
        frames = eh.frame_entries_containing(addr)
        state = eh.frame_state(addr) if frames else None
        if state is None:
            ev |= JumpEvidence.NO_FDE
        else:
            if state.at_entry_height:
                ev |= JumpEvidence.ENTRY_HEIGHT
            frame = max(frames, key=lambda f: f.start)
            if frame.start not in switches:
                switches[frame.start] = any(_moves_stack(i) for i in dis.between(frame.code_start, frame.end))
            if switches[frame.start]:
                ev |= JumpEvidence.STACK_SWITCH
        if ev & JumpEvidence.JUMP_TABLE:
            branches[addr] = BranchKind.JTAB
        elif ev & JumpEvidence.ENTRY_HEIGHT and not ev & (JumpEvidence.NOTRACK | JumpEvidence.STACK_SWITCH):
            branches[addr] = BranchKind.TAIL
        evidence[addr] = ev
    return evidence

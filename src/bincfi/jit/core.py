# SPDX-License-Identifier: BSD-2-Clause
"""The general JIT mechanism, the same for every engine (docs/design.md, "JIT engines").

- `exec_requests`: every request of executable memory a module makes: calls to mmap, mmap64,
  mprotect and pkey_mprotect through the PLT or the GOT, and raw `syscall`s 9, 10 and 329,
  with a constant protection holding PROT_EXEC or a computed one. For any module a report
  only; an engine's facts (jit/engines/) pick its allocation sites among them.
- `check`: an engine module's allowed set A must hold code-pointer constants only, and each
  member must take a 5-byte entry (`entry_problem`).
- `with_entries`: the copy's bytes with `jmp G_T` over the first 5 bytes of each T in A: the
  only change to a copy's original code.

Engines and their facts are in jit/catalog.py and jit/engines/; nothing here names one.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from bincfi.analysis.module import Analysis
from bincfi.analysis.targets import TargetClass, instruction_code_pointers, relocation_code_pointers, scanned_code_pointers
from bincfi.disasm import Flow
from bincfi.elf import constants as C

PROT_WRITE = 2
PROT_EXEC = 4
ENTRY_SIZE = 5  # jmp rel32
REQUESTERS = {"mmap": "mmap", "mmap64": "mmap", "mprotect": "mprotect", "pkey_mprotect": "mprotect"}
RAW_REQUESTERS = {9: "mmap", 10: "mprotect", 329: "mprotect"}
EDX = frozenset({"edx", "rdx", "dx", "dl", "dh"})
EAX = frozenset({"eax", "rax", "ax", "al", "ah"})
# instructions that write %rdx without naming it as their destination
IMPLICIT_RDX = frozenset({"cdq", "cqo", "cwd", "mul", "div", "idiv", "rdtsc", "rdtscp", "cpuid", "xgetbv", "rdpkru", "syscall"})


class JitError(Exception):
    """A listed module whose engine facts do not hold: it is rewritten strictly."""


@dataclass(frozen=True)
class ExecRequest:
    site: int  # the call (or jump, or syscall) instruction
    ret: int | None  # its return address, for a call
    func: str  # "mmap" or "mprotect"
    prot: int | None  # the protection, if it is a constant
    raw: bool = False  # a `syscall` instruction

    @property
    def constant_exec(self) -> bool:
        return self.prot is not None and bool(self.prot & PROT_EXEC)


# An engine's facts: (the module's analysis, its requests of executable memory) -> (the
# return addresses of its verified allocation calls, the allowed set A); JitError if a fact
# does not hold.
Facts = Callable[[Analysis, list[ExecRequest]], tuple[tuple[int, ...], tuple[int, ...]]]


@dataclass(frozen=True)
class Engine:
    id: int  # the header's jit_engine; bit (id - 1) of jit_engines
    name: str
    sonames: str | None  # a regular expression, matched in full
    programs: str | None  # executables' file names, likewise
    rwx: bool  # memory may be writable and executable at once
    facts: Facts


@dataclass(frozen=True)
class JitModule:
    engine: Engine
    requesters: tuple[int, ...]  # return addresses of the verified allocation calls
    entries: tuple[int, ...]  # the allowed set A, sorted

    @property
    def pages(self) -> tuple[int, ...]:
        """The pages the entries' bytes are on (an entry may cross into the next page)."""
        return tuple(sorted({p for t in self.entries for p in (t & ~0xFFF, (t + ENTRY_SIZE - 1) & ~0xFFF)}))


# -- requests of executable memory --------------------------------------------------------


def _requester_slots(a: Analysis) -> dict[int, str]:
    """GOT slots of the mmap family: slot address -> "mmap" or "mprotect"."""
    return {
        r.offset: REQUESTERS[r.symbol.name]
        for r in a.image.relocations
        if r.type in (C.R_X86_64_JUMP_SLOT, C.R_X86_64_GLOB_DAT) and r.symbol is not None and r.symbol.name in REQUESTERS
    }


def _plt_entries(a: Analysis, slots: dict[int, str]) -> dict[int, str]:
    """PLT entries that jump through those slots: the `jmp *slot(%rip)`, and an `endbr64`
    right before it (.plt.sec)."""
    out: dict[int, str] = {}
    insns = a.dis.insns
    for k, insn in enumerate(insns):
        if insn.flow == Flow.JMP and insn.indirect and insn.rip_ref in slots:
            out[insn.addr] = slots[insn.rip_ref]
            if k and insns[k - 1].mnemonic == "endbr64" and insns[k - 1].end == insn.addr:
                out[insns[k - 1].addr] = slots[insn.rip_ref]
    return out


def _constant_before(a: Analysis, k: int, regs: frozenset[str], landing: set[int]) -> int | None:
    """The constant a `mov $imm` (or `xor r,r`) puts in `regs` in the straight-line run before
    instruction k, with nothing in between writing it or landing there; None otherwise."""
    insns = a.dis.insns
    for j in range(k - 1, max(k - 24, -1), -1):
        p = insns[j]
        if p.end != insns[j + 1].addr or p.flow != Flow.NONE or insns[j + 1].addr in landing:
            return None
        if p.mnemonic in IMPLICIT_RDX and regs is EDX:
            return None
        if p.mnemonic in ("xchg", "xadd", "cmpxchg") and regs & set(p.reg_ops):
            return None
        if p.reg_ops and p.reg_ops[0] in regs:
            if p.mnemonic == "mov" and p.imms and p.mem is None and len(p.reg_ops) == 1:
                return p.imms[0] & 0xFFFFFFFF
            if p.mnemonic == "xor" and p.mem is None and len(p.reg_ops) == 2 and p.reg_ops[0] == p.reg_ops[1]:
                return 0
            return None
    return None


def exec_requests(a: Analysis) -> list[ExecRequest]:
    """Calls and jumps to the mmap family (PLT or GOT) and raw `syscall`s 9, 10 and 329 whose
    protection (%edx) is a constant with PROT_EXEC or is computed."""
    slots = _requester_slots(a)
    plt = _plt_entries(a, slots)
    landing = set(a.targets.classes)
    landing.update(i.target for i in a.dis.insns if i.target is not None)
    out = []
    for k, insn in enumerate(a.dis.insns):
        if insn.addr not in a.reachable or insn.addr in plt:
            continue
        func = None
        if insn.flow in (Flow.CALL, Flow.JMP):
            if insn.indirect and insn.rip_ref in slots:
                func = slots[insn.rip_ref]
            elif not insn.indirect and insn.target in plt:
                func = plt[insn.target]
            raw = False
        elif insn.mnemonic == "syscall":
            nr = _constant_before(a, k, EAX, landing)
            func = RAW_REQUESTERS.get(nr) if nr is not None else None
            raw = True
        if func is None:
            continue
        prot = _constant_before(a, k, EDX, landing)
        if prot is not None and not prot & PROT_EXEC:
            continue
        ret = insn.end if insn.flow == Flow.CALL else None
        out.append(ExecRequest(insn.addr, ret, func, prot, raw))
    return out


def request_summary(requests: list[ExecRequest]) -> str | None:
    """A line for modules that ask for executable memory, or None."""
    if not requests:
        return None
    const = sum(1 for r in requests if r.constant_exec)
    return f"asks for executable memory: {const} site(s) with a constant PROT_EXEC, {len(requests) - const} with a computed protection"


# -- helpers for the engines' facts --------------------------------------------------------


def export(a: Analysis, name: str) -> int | None:
    """The address of a defined dynamic symbol, or None."""
    s = next((s for s in a.image.dynamic_symbols if s.name == name and s.defined), None)
    return s.value if s is not None else None


def found(requests: list[ExecRequest]) -> str:
    """The requests with a constant PROT_EXEC, for a JitError's text."""
    return ", ".join(f"{r.func}(prot={r.prot}) at {r.site:#x}" for r in requests if r.constant_exec) or "none"


def function_of(a: Analysis, addr: int) -> tuple[int, int]:
    """The range of the FDE holding addr (a function, or one of its parts)."""
    fde = next((f for f in a.eh.frame_entries if f.code_start <= addr < f.end), None)
    return (fde.code_start, fde.end) if fde is not None else (addr, addr + 1)


def taken_functions(a: Analysis) -> tuple[int, ...]:
    """The functions whose address the module itself takes, by a relocation or an
    instruction (and by a scanned word in position-dependent code): code-pointer constants
    that start an FDE. Not every CK target: the loader's entry points are CK too, and ld 2.38
    and older set a library's e_entry to the start of .text, a cold part in Debian 11's and
    Rocky 9's builds (docs/cases.md JIT-6)."""
    taken = relocation_code_pointers(a.image) | instruction_code_pointers(a.image, a.dis, a.reachable)[0]
    if not a.image.is_position_independent:
        taken |= scanned_code_pointers(a.image, a.dis)
    starts = a.eh.function_starts
    return tuple(sorted(t for t, c in a.targets.classes.items() if c & TargetClass.CK and t in starts and t in taken))


# -- the allowed set and its entries ------------------------------------------------------


def entry_problem(a: Analysis, t: int, data_refs: set[int], rip_refs: dict[int, list], landing: set[int]) -> str | None:
    """Why a 5-byte entry cannot be written over the first bytes of t, or None: the bytes
    must be decoded instructions of t's FDE that nothing transfers into (`landing`: targets
    of every class and of direct branches) or reads (`data_refs`, `rip_refs`)."""
    fde = next((f for f in a.eh.frame_entries if f.code_start == t and f.end > t), None)
    if fde is None:
        return "not the start of an FDE"
    k = a.dis.index_of(t) if a.dis.is_boundary(t) else -1
    if k < 0 or t not in a.reachable:
        return "not a decoded instruction"
    insns, end = a.dis.insns, t
    while end < t + ENTRY_SIZE:
        if k >= len(insns) or insns[k].addr != end or insns[k].addr not in a.reachable:
            return "its first 5 bytes are not decoded instructions"
        end = insns[k].end
        k += 1
    if t + ENTRY_SIZE > fde.end:
        return "its first 5 bytes leave its FDE"
    inside = range(t + 1, t + ENTRY_SIZE)
    if any(x in landing for x in inside):
        return "a branch target lies in its first 5 bytes"
    if any(x in data_refs for x in inside):
        return "a data pointer points into its first 5 bytes"
    for x in range(t, t + ENTRY_SIZE):
        for insn in rip_refs.get(x, ()):
            if x != t or insn.mnemonic != "lea":
                return f"the instruction at {insn.addr:#x} reads its first 5 bytes"
    return None


def check(a: Analysis, allowed: tuple[int, ...]) -> None:
    """JitError unless every member of A is a code-pointer constant that takes an entry."""
    if not allowed:
        raise JitError("no allowed target")
    base = a.targets.of_class(TargetClass.CK)
    outside = [t for t in allowed if t not in base]
    if outside:
        raise JitError(f"allowed target {outside[0]:#x} is no code-pointer constant")
    data_refs = relocation_code_pointers(a.image) | scanned_code_pointers(a.image, a.dis)
    rip_refs: dict[int, list] = {}
    landing = set(a.targets.classes)  # and direct branch targets, below (docs/cases.md JIT-1)
    lo, hi = allowed[0], allowed[-1] + ENTRY_SIZE
    for insn in a.dis.insns:
        if insn.rip_ref is not None and lo <= insn.rip_ref < hi:
            rip_refs.setdefault(insn.rip_ref, []).append(insn)
        if insn.target is not None and lo <= insn.target < hi:
            landing.add(insn.target)
    for t in allowed:
        why = entry_problem(a, t, data_refs, rip_refs, landing)
        if why is not None:
            raise JitError(f"no entry at {t:#x}: {why}")


def with_entries(image, data: bytes, stubs: dict[int, int]) -> bytes:
    """The file's bytes with `jmp stub` (e9 rel32) over the first 5 bytes of each allowed
    target: the only change to a copy's original code (`stubs`: target -> its gate stub)."""
    out = bytearray(data)
    for t, stub in sorted(stubs.items()):
        off = image.vaddr_to_offset(t)
        end = image.vaddr_to_offset(t + ENTRY_SIZE - 1)
        rel = stub - (t + ENTRY_SIZE)
        if off is None or end != off + ENTRY_SIZE - 1 or not -(1 << 31) <= rel < 1 << 31:
            raise JitError(f"no room for an entry at {t:#x}")
        out[off : off + ENTRY_SIZE] = b"\xe9" + rel.to_bytes(4, "little", signed=True)
    return bytes(out)

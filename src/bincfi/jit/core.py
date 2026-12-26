# SPDX-License-Identifier: BSD-2-Clause
"""The general JIT mechanism, the same for every engine (docs/design.md, "JIT engines").

- `exec_requests`: every request of executable memory a module makes: calls to mmap, mmap64,
  mprotect and pkey_mprotect through the PLT or the GOT, and raw `syscall`s 9, 10 and 329,
  with a constant protection holding PROT_EXEC or a computed one. For any module a report
  only; an engine's facts (jit/engines/) pick its allocation sites among them.
- `plan_entries`: which members of an engine module's allowed set A get a 5-byte entry, and
  how (functions through a gate, labels straight to their translation); docs/design.md "JIT
  engines" item 2 and cases.md JIT-8 to JIT-12 for the rule.
- `with_entries`: the copy's bytes with a `jmp` over the first 5 bytes of each entry: the only
  change to a copy's original code.

Engines and their facts are in jit/catalog.py and jit/engines/; nothing here names one.
"""

from __future__ import annotations

import bisect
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


@dataclass(frozen=True)
class Allowed:
    """An engine's facts for one module: its verified allocation calls and its allowed set A."""

    requesters: tuple[int, ...]  # return addresses of the allocation calls
    functions: tuple[int, ...]  # members of A that JIT code calls (FDE starts): entries with a gate
    labels: tuple[int, ...] = ()  # members of A that JIT code jumps to (inside a function)


# An engine's facts: (the module's analysis, its requests of executable memory) -> Allowed;
# JitError if a fact does not hold.
Facts = Callable[[Analysis, list[ExecRequest]], Allowed]


@dataclass(frozen=True)
class Engine:
    id: int  # the header's jit_engine; bit (id - 1) of jit_engines
    name: str
    sonames: str | None  # a regular expression, matched in full
    programs: str | None  # executables' file names, likewise
    rwx: bool  # memory may be writable and executable at once
    facts: Facts
    # modules the engine names by other facts than a soname or a program's name (an image ->
    # bool; jit/engines/<engine>.py)
    member: Callable[[object], bool] | None = None


@dataclass(frozen=True)
class JitModule:
    engine: Engine
    requesters: tuple[int, ...]  # return addresses of the verified allocation calls
    entries: tuple[int, ...]  # function entries (a gate): A's functions and forwarded targets, sorted
    labels: tuple[int, ...] = ()  # label entries (a jump to the translation), sorted
    forwarded: tuple[tuple[int, int], ...] = ()  # (T, X): T's own 2-byte jmp goes to X's entry
    unentered: tuple[tuple[int, str], ...] = ()  # labels of A left without an entry, and why
    native: tuple[int, ...] = ()  # members of A that are a lone `ret`, run natively

    @property
    def opened(self) -> tuple[int, ...]:
        """The addresses whose bytes run natively: the entries, the forwarded targets (their own
        short jump) and the lone returns."""
        return tuple(sorted({*self.entries, *self.labels, *(t for t, _ in self.forwarded), *self.native}))

    @property
    def pages(self) -> tuple[int, ...]:
        """The pages those bytes are on (an entry may cross into the next page)."""
        return tuple(sorted({p for t in self.opened for p in (t & ~0xFFF, (t + ENTRY_SIZE - 1) & ~0xFFF)}))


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


def exported_functions(a: Analysis) -> tuple[int, ...]:
    """The module's exported functions that start an FDE: the addresses any other module can
    take (by a GOT slot read as a value)."""
    starts = a.eh.function_starts
    return tuple(sorted({s.value for s in a.image.dynamic_symbols if s.defined and s.is_function and s.value in starts}))


def code_labels(a: Analysis) -> tuple[int, ...]:
    """Code-pointer constants the module materializes itself that lie inside a function, not
    at its start: computed-goto labels (an interpreter's handlers), and the like."""
    taken = relocation_code_pointers(a.image) | instruction_code_pointers(a.image, a.dis, a.reachable)[0]
    if not a.image.is_position_independent:
        taken |= scanned_code_pointers(a.image, a.dis)
    fdes = sorted((f.code_start, f.end) for f in a.eh.frame_entries if f.end > f.code_start)
    starts = [lo for lo, _ in fdes]
    out = []
    for t, c in a.targets.classes.items():
        if not c & TargetClass.CK or t not in taken:
            continue
        k = bisect.bisect_right(starts, t) - 1
        if k >= 0 and fdes[k][0] < t < fdes[k][1]:
            out.append(t)
    return tuple(sorted(out))


# -- the entries --------------------------------------------------------------------------


PADDING = frozenset({"nop", "int3"})


class _Rules:
    """The entry rule (docs/design.md "JIT engines" item 2). An entry over T needs:
    1. known bytes: [T, T+5) are reachable decoded instructions of T's FDE; where the FDE ends
       sooner, the rest is alignment padding: nop or int3, in no FDE, never reached
       (functions of 1 to 4 bytes in builds without endbr64; cases.md JIT-8);
    2. no other entry starting in T+1..T+4. Direct branch targets and targets of other classes
       there do not matter: only translated code transfers to them, and translated code never
       runs original bytes (cases.md JIT-9);
    3. nothing reading the bytes: no relocated data pointer into T+1..T+4 (in a
       position-independent module a word without a relocation is not an address, cases.md
       JIT-10; scanned words count in position-dependent modules), no RIP-relative operand
       reading [T, T+5) but a `lea T`;
    4. forwarding: T starting with a 2-byte `jmp X` that fails rule 1 gets no bytes; X gets the
       entry instead, with T's kind, and T's own jump runs natively (cases.md JIT-11);
    5. a lone return: T starting with a `ret` that fails rule 1 (a 1-byte function with the next
       FDE right after it) gets no bytes and runs natively: it returns to its caller as the
       original does, and touches no shadow stack entry (cases.md JIT-15)."""

    def __init__(self, a: Analysis):
        self.a = a
        self.fdes = sorted((f.code_start, f.end) for f in a.eh.frame_entries if f.end > f.code_start)
        self.starts = [lo for lo, _ in self.fdes]
        self.refs = set(relocation_code_pointers(a.image))
        if not a.image.is_position_independent:
            self.refs |= scanned_code_pointers(a.image, a.dis)
        self.rip: dict[int, list] = {}
        for insn in a.dis.insns:
            if insn.rip_ref is not None:
                self.rip.setdefault(insn.rip_ref, []).append(insn)

    def fde(self, x: int) -> tuple[int, int] | None:
        k = bisect.bisect_right(self.starts, x) - 1
        return self.fdes[k] if k >= 0 and self.fdes[k][0] <= x < self.fdes[k][1] else None

    def known_bytes(self, t: int) -> str | None:
        """Rule 1: None if [t, t+5) is code of t's FDE or padding after it, else why."""
        a, f = self.a, self.fde(t)
        if f is None:
            return "not inside an FDE"
        if not a.dis.is_boundary(t) or t not in a.reachable:
            return "not a decoded instruction"
        k, end, insns = a.dis.index_of(t), t, a.dis.insns
        while end < t + ENTRY_SIZE and end < f[1]:
            if k >= len(insns) or insns[k].addr != end or end not in a.reachable:
                return "its first 5 bytes are not decoded instructions"
            end = insns[k].end
            k += 1
        if end > f[1]:
            return "an instruction crosses its FDE's end"
        while end < t + ENTRY_SIZE:  # alignment padding after the FDE
            if self.fde(end) is not None:
                return f"its first 5 bytes leave its FDE (another starts at {end:#x})"
            insn = a.dis.at(end)
            if insn is None or insn.mnemonic not in PADDING or end in a.reachable:
                return f"the bytes after its FDE are not padding ({insn.mnemonic if insn else 'not decoded'})"
            end = insn.end
        return None

    def read(self, t: int) -> str | None:
        """Rule 3: None if nothing reads [t, t+5), else why."""
        for x in range(t + 1, t + ENTRY_SIZE):
            if x in self.refs:
                return f"a data pointer points into its first 5 bytes ({x:#x})"
        for x in range(t, t + ENTRY_SIZE):
            for insn in self.rip.get(x, ()):
                if x != t or insn.mnemonic != "lea":
                    return f"the instruction at {insn.addr:#x} reads its first 5 bytes ({x:#x})"
        return None

    def returns(self, t: int) -> bool:
        """Rule 5: t starts with a `ret`."""
        insn = self.a.dis.at(t)
        return insn is not None and insn.flow == Flow.RET and insn.mnemonic == "ret" and t in self.a.reachable

    def forward(self, t: int) -> int | None:
        """Rule 4: X if t starts with a 2-byte `jmp X`."""
        insn = self.a.dis.at(t)
        if insn is not None and insn.flow == Flow.JMP and not insn.indirect and insn.size == 2 and insn.target is not None:
            return insn.target
        return None


@dataclass(frozen=True)
class EntryPlan:
    functions: tuple[int, ...]  # entries with a gate
    labels: tuple[int, ...]  # entries jumping straight to the translation
    forwarded: tuple[tuple[int, int], ...]  # (T, X): rule 4
    unentered: tuple[tuple[int, str], ...]  # labels without an entry, and why
    native: tuple[int, ...]  # rule 5


def plan_entries(a: Analysis, allowed: Allowed) -> EntryPlan:
    """How each member of A is entered; JitError if a function of A can take no entry (the
    module is then no engine module). Every member of A must be a code-pointer constant or an
    exported function."""
    if not allowed.functions and not allowed.labels:
        raise JitError("no allowed target")
    base = a.targets.of_class(TargetClass.CK) | set(exported_functions(a))
    outside = [t for t in (*allowed.functions, *allowed.labels) if t not in base]
    if outside:
        raise JitError(f"allowed target {outside[0]:#x} is no code-pointer constant")
    rules = _Rules(a)
    kind: dict[int, str] = {}  # entry -> "function" or "label"
    forwarded: dict[int, int] = {}
    unentered: dict[int, str] = {}
    native: set[int] = set()

    def fail(t: int, k: str, why: str) -> None:
        if k == "function":
            raise JitError(f"no entry at {t:#x}: {why}")
        unentered[t] = why

    for k, ts in (("function", allowed.functions), ("label", allowed.labels)):
        for t in ts:
            why = rules.known_bytes(t)
            if why is None:
                kind[t] = "function" if k == "function" or kind.get(t) == "function" else k
                continue
            x = rules.forward(t)
            if x is not None:
                forwarded[t] = x
                continue
            if rules.returns(t):
                native.add(t)
                continue
            fail(t, k, why)
    for t, x in forwarded.items():
        k = "function" if t in allowed.functions else "label"
        why = rules.known_bytes(x)
        if why is not None:
            fail(t, k, f"forwarded to {x:#x}, which fails: {why}")
            continue
        kind[x] = "function" if k == "function" or kind.get(x) == "function" else kind.get(x, k)
    entries = sorted(kind)
    taken: set[int] = set(entries)
    for t in entries:
        why = rules.read(t)
        if why is None and any(y in taken for y in range(t + 1, t + ENTRY_SIZE)):
            why = "another entry starts in its first 5 bytes"
        if why is not None:
            sources = [s for s, x in forwarded.items() if x == t] or [t]
            for src in sources:
                fail(src, "function" if src in allowed.functions or kind[t] == "function" else "label", why)
            taken.discard(t)
            del kind[t]
            for src in [s for s, x in forwarded.items() if x == t]:
                del forwarded[src]
    functions = tuple(t for t in sorted(kind) if kind[t] == "function")
    labels = tuple(t for t in sorted(kind) if kind[t] == "label")
    return EntryPlan(functions, labels, tuple(sorted(forwarded.items())), tuple(sorted(unentered.items())), tuple(sorted(native)))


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

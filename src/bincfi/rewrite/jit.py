# SPDX-License-Identifier: BSD-2-Clause
"""JIT engines (docs/design.md, "JIT engines").

A JIT engine writes code into memory it makes executable itself. binCFI lets a few engines
do so, in the programs a user opts in (`bincfi jit enable PROGRAM`), and nowhere else:

  - a name list (ENGINES, reviewed code) says which modules get the JIT-style rewrite:
    libraries by DT_SONAME, executables by file name. Sonames come from upstream and are
    the same on every distribution, unlike package names;
  - the rewriter then verifies the engine's facts on the binary: its exports, its
    allocator's calls that ask for executable memory (each identified exactly; any other
    such call stays denied), and an entry for every member of its allowed set. A listed
    module that fails is rewritten strictly, as any other module, and the summary says
    which fact failed;
  - the allowed set A: the static functions the engine's JIT code may call. JIT code can
    only reach addresses its engine materializes (constants the compiler embeds, pointers
    it is passed), so A is enumerated here, with no profile;
  - the copy gets a 5-byte `jmp G_T` over the first bytes of each member T of A, and no
    other byte of its original code changes. G_T, in the binCFI segment, checks the return
    address and pushes a shadow stack entry (lookup.s __bincfi_jit_gate), then jumps to
    T's translation. The pages holding entries become executable only in opted-in processes
    (rt.c), so everywhere else the entries are inert.

Every module is also scanned for requests of executable memory (`exec_requests`): calls to
mmap, mmap64, mprotect and pkey_mprotect through the PLT or the GOT, and raw `syscall`s 9,
10 and 329, with a constant protection or a computed one. It is a report only.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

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
class Engine:
    id: int  # the header's jit_engine; bit (id - 1) of jit_engines
    name: str
    sonames: str | None  # a regular expression, matched in full
    programs: str | None  # executables' file names, likewise
    rwx: bool  # memory may be writable and executable at once


ENGINES = (
    Engine(1, "pcre2", r"libpcre2-(8|16|32)\.so\.0", None, rwx=True),  # its 8-, 16- and 32-bit libraries
    Engine(2, "cpython-perf", r"libpython3\.1[2-9]\.so\.1\.0", r"python3\.1[2-9]", rwx=False),
)
ENGINE_BY_NAME = {e.name: e for e in ENGINES}

# Programs known to need an engine, for prewarm and audit: (file name, engine, what happens
# without `bincfi jit enable`). A note never enables anything. Programs whose libraries fall
# back to an interpreter when JIT memory is refused (grep -P, git grep -P, GLib's GRegex)
# need nothing and get no note.
NOTES = (
    (r"haproxy", "pcre2", "a regex in its configuration (path_reg, map_reg, ...) is a fatal error"),
    (r"php(-fpm|-cgi)?[0-9.]*", "pcre2", "preg_* functions warn once, then run without JIT, several times slower"),
    (r"python3\.1[2-9]", "cpython-perf", "`python3 -X perf` and PYTHONPERFSUPPORT=1 fail at start-up"),
)


def engine_word(names) -> int:
    """The header's jit_engines for these engine names."""
    word = 0
    for n in names:
        word |= 1 << (ENGINE_BY_NAME[n].id - 1)
    return word


def note_for(program: str | os.PathLike) -> tuple[str, str] | None:
    """(engine, what fails) if `program` is known to need a JIT engine."""
    name = Path(os.path.realpath(program)).name
    for pattern, engine, what in NOTES:
        if re.fullmatch(pattern, name):
            return engine, what
    return None


@dataclass(frozen=True)
class JitModule:
    engine: Engine
    requesters: tuple[int, ...]  # return addresses of the verified allocation calls
    entries: tuple[int, ...]  # the allowed set A, sorted

    @property
    def pages(self) -> tuple[int, ...]:
        """The pages the entries' bytes are on (an entry may cross into the next page)."""
        return tuple(sorted({p for t in self.entries for p in (t & ~0xFFF, (t + ENTRY_SIZE - 1) & ~0xFFF)}))


def listed(image) -> Engine | None:
    """The engine whose name list names this module (an ElfImage): its DT_SONAME, or the file
    name of an executable (symbolic links resolved) that does not load the engine's library
    (Fedora's and RHEL's python3.12 is a launcher linked to libpython3.12.so, the engine;
    Debian's and Ubuntu's holds the interpreter itself; docs/cases.md JIT-5)."""
    soname = image.soname
    name = Path(os.path.realpath(image.path)).name if image.path else None
    for e in ENGINES:
        if soname is not None and e.sonames and re.fullmatch(e.sonames, soname):
            return e
        if soname is None and image.interp is not None and name and e.programs and re.fullmatch(e.programs, name):
            if not any(re.fullmatch(e.sonames, n) for n in image.needed):
                return e
    return None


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


# -- the engines' facts ---------------------------------------------------------------------


def _export(a: Analysis, name: str) -> int | None:
    s = next((s for s in a.image.dynamic_symbols if s.name == name and s.defined), None)
    return s.value if s is not None else None


def _found(requests: list[ExecRequest]) -> str:
    return ", ".join(f"{r.func}(prot={r.prot}) at {r.site:#x}" for r in requests if r.constant_exec) or "none"


def _function(a: Analysis, addr: int) -> tuple[int, int]:
    """The range of the FDE holding addr (a function, or one of its parts)."""
    fde = next((f for f in a.eh.frame_entries if f.code_start <= addr < f.end), None)
    return (fde.code_start, fde.end) if fde is not None else (addr, addr + 1)


def _pcre2(a: Analysis, requests: list[ExecRequest]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    width = re.fullmatch(r"libpcre2-(8|16|32)\.so\.0", a.image.soname or "").group(1)
    for name in (f"pcre2_jit_compile_{width}", f"pcre2_jit_match_{width}"):
        if _export(a, name) is None:
            raise JitError(f"no export {name}")
    match = next(s for s in a.image.dynamic_symbols if s.name == f"pcre2_jit_match_{width}" and s.defined)
    if not any(i.flow == Flow.CALL and i.indirect for i in a.dis.between(match.value, match.value + max(match.size, 1))):
        raise JitError(f"{match.name} makes no indirect call (its call into JIT code)")
    # sljit's alloc_chunk: mmap(RWX); in PCRE2 10.34 to 10.39 (Ubuntu 20.04 and 22.04, Debian 11) it
    # then calls mprotect(RWX) on the same chunk, in the same function (docs/cases.md JIT-3).
    exact = [r for r in requests if r.constant_exec]
    mmaps = [r for r in exact if r.func == "mmap" and r.prot == 7 and r.ret is not None]
    mprotects = [r for r in exact if r.func == "mprotect" and r.prot == 7 and r.ret is not None]
    if len(mmaps) != 1 or len(mprotects) > 1 or len(mmaps) + len(mprotects) != len(exact):
        raise JitError(f"expected one call to mmap with constant prot 7, and at most one to mprotect after it; found {_found(requests)}")
    if mprotects and _function(a, mprotects[0].site) != _function(a, mmaps[0].site):
        raise JitError(f"its mprotect(prot=7) at {mprotects[0].site:#x} is not in the function of its mmap")
    # A: the functions whose address the module itself takes, by a relocation or an instruction.
    # Not every CK target: the loader's entry points are CK too, and ld 2.38 and older set a
    # library's e_entry to the start of .text, a cold part in Debian 11's and Rocky 9's builds
    # (docs/cases.md JIT-6).
    taken = relocation_code_pointers(a.image) | instruction_code_pointers(a.image, a.dis, a.reachable)[0]
    if not a.image.is_position_independent:
        taken |= scanned_code_pointers(a.image, a.dis)
    starts = a.eh.function_starts
    allowed = tuple(sorted(t for t, c in a.targets.classes.items() if c & TargetClass.CK and t in starts and t in taken))
    return tuple(r.ret for r in mmaps + mprotects), allowed


def _cpython(a: Analysis, requests: list[ExecRequest]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    for name in ("_Py_trampoline_func_start", "_Py_trampoline_func_end"):
        if _export(a, name) is None:
            raise JitError(f"no export {name}")
    # The trampoline arena (perf_trampoline.c new_code_arena) copies the trampoline's code from
    # _Py_trampoline_func_start into memory mapped RW, then makes it R|X: the requester is the
    # mprotect(R|X) in the function that takes that address (directly, from its GOT slot, or as an
    # immediate in a fixed-address program).
    # 3.13 and later have other such sites (perf_jit's jitdump mapping, the experimental JIT):
    # they stay denied (docs/cases.md JIT-4).
    start = _export(a, "_Py_trampoline_func_start")
    got = {
        r.offset
        for r in a.image.relocations
        if r.type == C.R_X86_64_GLOB_DAT and r.symbol is not None and r.symbol.name == "_Py_trampoline_func_start"
    }
    takers = {
        _function(a, i.addr)
        for i in a.dis.insns
        if (i.rip_ref is not None and (i.rip_ref == start or i.rip_ref in got)) or start in i.imms  # an immediate: non-PIE
    }
    for lo, hi in list(takers):  # and their parts that direct jumps enter (GCC's .cold parts: Debian's PGO build)
        takers |= {_function(a, i.target) for i in a.dis.between(lo, hi) if i.flow in (Flow.JMP, Flow.JCC) and i.target is not None}
    reqs = [
        r for r in requests
        if r.func == "mprotect" and r.prot == 5 and r.ret is not None and _function(a, r.site) in takers
    ]
    if len(reqs) != 1:
        raise JitError(f"expected one call to mprotect with constant prot 5 where the trampoline is copied; found {_found(requests)}")
    req = reqs[0]
    evaluator = _export(a, "_PyEval_EvalFrameDefault")
    if evaluator is None:
        raise JitError("no export _PyEval_EvalFrameDefault")
    return (req.ret,), (evaluator,)


FACTS = {"pcre2": _pcre2, "cpython-perf": _cpython}


def _entry_problem(a: Analysis, t: int, data_refs: set[int], rip_refs: dict[int, list], landing: set[int]) -> str | None:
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


def identify(a: Analysis) -> tuple[JitModule | None, str | None]:
    """(the module's engine data, a line for the rewrite summary): (None, None) for a module
    no name names; (None, why) for a listed module whose facts do not hold."""
    engine = listed(a.image)
    if engine is None:
        return None, None
    try:
        if a.image.interp is None and a.image.kind != "shared":
            raise JitError("a static program")
        requesters, allowed = FACTS[engine.name](a, exec_requests(a))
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
            why = _entry_problem(a, t, data_refs, rip_refs, landing)
            if why is not None:
                raise JitError(f"no entry at {t:#x}: {why}")
    except JitError as e:
        return None, f"{engine.name} engine not supported here ({e}); its JIT stays denied"
    jm = JitModule(engine, tuple(requesters), tuple(allowed))
    return jm, f"{engine.name} engine: {len(allowed)} entries on {len(jm.pages)} pages, {len(requesters)} allocation site{'s' if len(requesters) > 1 else ''}"


def request_summary(requests: list[ExecRequest]) -> str | None:
    """A line for modules that ask for executable memory, or None."""
    if not requests:
        return None
    const = sum(1 for r in requests if r.constant_exec)
    return f"asks for executable memory: {const} site(s) with a constant PROT_EXEC, {len(requests) - const} with a computed protection"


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


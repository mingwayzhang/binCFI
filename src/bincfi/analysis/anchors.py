# SPDX-License-Identifier: BSD-2-Clause
"""Where the M5d shadow stack hooks a module: binCFI's own versions of glibc's, libgcc's and
the kernel's CET logic, anchored on exported entry points, public structure layouts and a few
code patterns (docs/design.md M5d; the patterns P1 to P12 in docs/compat.md).

Hooks are calls into the module's lookup routines (runtime/lookup.s), placed at original
instructions; the emitter (rewrite/emit.py) inserts them into the instruction's translation:

    P1  setjmp:           at every exit of a setjmp function (`ret`, or a jump out of it):
                          __bincfi_ss_setjmp writes the shadow stack pointer to jmp_buf+0x60
    P2  longjmp:          at the entry of glibc's internal longjmp (P8's signature):
                          __bincfi_ss_jmp records jmp_buf; at its final jump
                          __bincfi_ss_commit pops to the saved shadow stack pointer, or
                          switches shadow stacks through a restore token
    P4  getcontext:       at its entry (__bincfi_ss_getctx)
    P5  setcontext,       at their entries (__bincfi_ss_setctx, __bincfi_ss_swapctx); their
        swapcontext       context returns (`push; ret`) call __bincfi_ret_ctx
    P6  makecontext:      at its entry (__bincfi_ss_mkctx) and its exits (__bincfi_ss_mkctx_exit)
    P9  eh_return:        right after libgcc's `mov REG, %rsp` that installs a landing pad's
                          context (__bincfi_ss_eh); its `ret` form calls __bincfi_ret_jump

A `ret` right after a `push` in the same function (`push REG; ret`) jumps to the value pushed:
it is checked as an indirect jump (__bincfi_ret_jump), not on the shadow stack.

binCFI's slot is jmp_buf+0x60, not CET's +0x58: ld.so's and a static libc's setjmp store
`rdssp`'s result at +0x58 without a CET check (0 without CET), and their longjmp runs its CET
code (a restore-token search on the shadow stack, rstorssp, incssp) whenever +0x58 differs
from `rdssp`'s 0 (docs/cases.md SS-4). +0x60 is unused in a jmp_buf (inside __saved_mask, of
which the signal mask takes 8 bytes) and in a pthread cancellation buffer (its pad[3]).
Setjmp is hooked at its exits: every exit of a setjmp function has the caller's shadow-stack
entry on top, as `rdssp` inside it sees, and the last exit to run (the outermost function's)
writes last.

What is found is reported (`Anchors.found`); a hook whose anchor is missing is "not followed":
the module is admitted, and such a control transfer fails closed at run time (a violation).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from bincfi.disasm import Flow, Insn

SETJMP = ("__sigsetjmp", "setjmp", "_setjmp", "sigsetjmp", "__sigsetjmp_cancel")
LONGJMP_ENTRIES = ("longjmp", "_longjmp", "siglongjmp", "__longjmp_chk")
CET_INSNS = frozenset({"rdsspq", "rdsspd", "incsspq", "incsspd", "rstorssp", "saveprevssp", "wrssq", "wrussq"})
UNWIND = ("_Unwind_RaiseException", "_Unwind_ForcedUnwind", "_Unwind_Resume", "_Unwind_Resume_or_Rethrow")

HOOK_SETJMP = "__bincfi_ss_setjmp"
HOOK_JMP = "__bincfi_ss_jmp"
HOOK_COMMIT = "__bincfi_ss_commit"
HOOK_GETCTX = "__bincfi_ss_getctx"
HOOK_SETCTX = "__bincfi_ss_setctx"
HOOK_SWAPCTX = "__bincfi_ss_swapctx"
HOOK_MKCTX = "__bincfi_ss_mkctx"
HOOK_MKCTX_EXIT = "__bincfi_ss_mkctx_exit"
HOOK_EH = "__bincfi_ss_eh"
RET_CTX = "__bincfi_ret_ctx"
RET_JUMP = "__bincfi_ret_jump"


@dataclass
class Anchors:
    before: dict[int, list[str]] = field(default_factory=dict)  # hooks before the instruction
    after: dict[int, list[str]] = field(default_factory=dict)  # hooks after it (P9)
    rets: dict[int, str] = field(default_factory=dict)  # `ret` -> RET_CTX or RET_JUMP
    found: dict[str, list[int]] = field(default_factory=dict)  # what was found, for the summary
    missing: list[str] = field(default_factory=list)  # anchors looked for and not found
    switches: list[int] = field(default_factory=list)  # %rsp loads binCFI does not follow (D7)

    def _add(self, where: dict[int, list[str]], addr: int, hook: str, what: str) -> None:
        if hook not in where.setdefault(addr, []):
            where[addr].append(hook)
        self.found.setdefault(what, []).append(addr)


def loads_rsp(i: Insn) -> bool:
    """`mov SRC, %rsp` from a register or memory other than %rsp itself."""
    return i.mnemonic == "mov" and i.op_str.split(",", 1)[0].strip() == "rsp" and i.reg_ops[1:2] != ("rsp",)


def _guard(i: Insn, prev: list[Insn]) -> bool:
    """A `xor` with glibc's pointer guard: %fs:0x30 (libc up to 2.43), a RIP-relative global
    (ld.so), or `__pointer_chk_guard` through the GOT (`mov guard@GOT(%rip),%r11; xor
    (%r11),REG`: libc in glibc 2.44)."""
    if i.mnemonic != "xor" or i.mem is None:
        return False
    if i.mem.segment == "fs" and i.mem.disp == 0x30 and i.mem.base is None:
        return True
    if i.mem.base == "rip":
        return True
    if i.mem.base and not i.mem.index and i.mem.disp == 0:
        load = next((x for x in reversed(prev) if x.reg_ops[:1] == (i.mem.base,)), None)
        return load is not None and load.mnemonic == "mov" and load.rip_ref is not None
    return False


def _guarded(code: list[Insn]) -> bool:
    return any(_guard(i, code[max(0, k - 3) : k]) for k, i in enumerate(code))


def longjmp_final_jump(code: list[Insn]) -> int | None:
    """P8: glibc's longjmp (`ror $0x11; xor GUARD` demangling jmp_buf's %rsp and %rip, then a
    load of %rsp and `jmp *REG`): the address of that final jump."""
    ror = next((k for k, i in enumerate(code) if i.mnemonic == "ror" and 0x11 in i.imms), None)
    if ror is None or not _guarded(code):
        return None
    rest = code[ror:]
    jumps = [i.addr for i in rest if i.flow is Flow.JMP and i.indirect and i.mem is None]
    if jumps and any(loads_rsp(i) for i in rest):
        return jumps[-1]
    return None


def is_setjmp_shape(code: list[Insn]) -> bool:
    """P8: glibc's setjmp, without symbols (ld.so's private one, stripped static programs):
    mangled stores of %rsp+8 and the return address to jmp_buf (JB_RSP 0x30, JB_PC 0x38),
    `rol $0x11` with the pointer guard, %rdi never written."""
    if sum(1 for i in code if i.mnemonic == "rol" and 0x11 in i.imms) < 2 or not _guarded(code):
        return False
    stores = {i.mem.disp for i in code if i.mnemonic == "mov" and i.mem is not None and i.mem.base == "rdi" and i.mem.index is None
              and i.reg_ops and i.op_str.lstrip().startswith("qword ptr [rdi")}
    takes_rsp = any(i.mnemonic == "lea" and i.mem is not None and i.mem.base == "rsp" and i.mem.disp == 8 for i in code)
    return {0x30, 0x38} <= stores and takes_rsp and not _writes(code, "rdi")


def _writes(code: list[Insn], reg: str) -> bool:
    """Whether any instruction writes `reg` (or one of its parts) as its first operand, or
    calls (a callee may clobber it)."""
    names = _PARTS[reg]
    for i in code:
        if i.flow is Flow.CALL:
            return True
        if i.flow in (Flow.JMP, Flow.RET, Flow.JCC):
            continue
        first = i.op_str.split(",", 1)[0].strip()
        if first in names and i.mnemonic not in ("cmp", "test", "push", "bt"):
            return True
        if i.mnemonic in ("pop", "xchg") and any(r in names for r in i.reg_ops):
            return True
    return False


_PARTS = {
    **{r: (r, "e" + r[1:], r[1:], r[1:2] + "l") for r in ("rax", "rbx", "rcx", "rdx")},
    **{r: (r, "e" + r[1:], r[1:], r[1:] + "l") for r in ("rsi", "rdi", "rbp", "rsp")},
    **{f"r{n}": (f"r{n}", f"r{n}d", f"r{n}w", f"r{n}b") for n in range(8, 16)},
}

_MOVES_RSP = frozenset({"pop", "popf", "popfq", "leave", "enter", "ret", "call"})


def context_returns(code: list[Insn], targets: frozenset[int] = frozenset()) -> list[int]:
    """`ret`s whose return address the same function pushed (`push REG; ret`, in one basic
    block, with nothing between that moves %rsp): setcontext's and swapcontext's context
    returns (P5), and `push; ret` used as an indirect jump. `targets`: addresses control can
    reach other than by falling through (direct branch targets, table entries).

    Not a function that pops its own return address at entry and pushes it back unchanged:
    an ordinary return (glibc 2.28 to 2.33's vfork, `pop %rdi; syscall; ... push %rdi; ret`;
    docs/cases.md SS-9)."""
    body = [i for i in code if i.mnemonic not in ("endbr64", "nop")]
    ra = body[0] if body and body[0].mnemonic == "pop" and body[0].mem is None and len(body[0].reg_ops) == 1 else None
    out, pushed = [], None
    for i in code:
        if i.addr in targets:
            pushed = None
        if i.mnemonic == "push":
            pushed = i
        elif i.flow is Flow.RET:
            if pushed is not None and i.op_str.strip() == "" and not _returns_own(code, ra, pushed):
                out.append(i.addr)
            pushed = None
        elif (i.flow is not Flow.NONE or i.mnemonic in _MOVES_RSP or i.reg_ops[:1] == ("rsp",)
              or i.op_str.split(",", 1)[0].strip() in ("rsp", "esp")):
            pushed = None
    return out


def _returns_own(code: list[Insn], ra: Insn | None, push: Insn) -> bool:
    """`push` pushes back the return address `ra` (`pop REG` at the function's entry) popped,
    with nothing between writing REG."""
    if ra is None or push.mem is not None or push.reg_ops != ra.reg_ops or ra.reg_ops[0] not in _PARTS:
        return False
    return not _writes([i for i in code if ra.addr < i.addr < push.addr], ra.reg_ops[0])


def eh_return_exits(code: list[Insn]) -> list[tuple[int, int | None]]:
    """P9: libgcc's exit of a function that uses __builtin_eh_return: `mov REG, %rsp`, then
    `pop %rcx; jmp *%rcx` (with -fcf-protection) or `ret`. Returns (the mov, the ret in the
    second form, else None)."""
    out = []
    for k, i in enumerate(code):
        if loads_rsp(i) and i.mem is None:
            rest = code[k + 1 : k + 3]
            if (len(rest) == 2 and rest[0].mnemonic == "pop" and rest[1].flow is Flow.JMP and rest[1].indirect
                    and rest[1].mem is None and rest[0].reg_ops == rest[1].reg_ops):
                out.append((i.addr, None))
            elif rest and rest[0].flow is Flow.RET and rest[0].op_str.strip() == "":
                out.append((i.addr, rest[0].addr))
    return out


def _functions(analysis) -> dict[int, int]:
    """Function ranges: the FDEs, and symbols without one."""
    ranges = {f.code_start: f.end for f in analysis.eh.frame_entries if f.end > f.code_start}
    for s in [*analysis.image.dynamic_symbols, *analysis.image.static_symbols]:
        if s.defined and s.is_function and s.value and s.size and s.value not in ranges:
            ranges[s.value] = s.value + s.size
    return ranges


def _symbols(analysis) -> dict[str, int]:
    out: dict[str, int] = {}
    for s in [*analysis.image.dynamic_symbols, *analysis.image.static_symbols]:
        if s.defined and s.is_function and s.value and analysis.image.in_code(s.value):
            out.setdefault(s.name, s.value)
    return out


def _symbol_end(analysis, addr: int) -> int:
    """The end of the function at `addr`: its FDE and its symbol size, whichever goes further
    (glibc's PSEUDO_END opens a second FDE over setcontext's final `xor; ret`; docs/cases.md
    SS-1)."""
    end = 0
    for f in analysis.eh.frame_entries:
        if f.code_start == addr:
            end = max(end, f.end)
    for s in [*analysis.image.dynamic_symbols, *analysis.image.static_symbols]:
        if s.defined and s.value == addr and s.size:
            end = max(end, addr + s.size)
    return end


def find_anchors(analysis) -> Anchors:
    a = Anchors()
    dis = analysis.dis
    syms = _symbols(analysis)
    ranges = _functions(analysis)

    def code(start: int, end: int) -> list[Insn]:
        return dis.between(start, end)

    def cfa_is_rbp(addr: int) -> bool:
        st = analysis.eh.frame_state(addr)
        return st is not None and st.cfa_reg == 6  # DWARF %rbp

    entered = frozenset({i.target for i in dis.insns if i.target is not None} | set(analysis.targets.classes))

    plts = [s for s in analysis.image.sections if s.name.startswith(".plt") and s.executable]

    def forwards(start: int) -> bool:
        """It calls or jumps through a PLT entry: before glibc 2.34, libpthread's longjmp calls
        libc's (whose entry binCFI hooks); docs/cases.md SS-8."""
        return any(i.target is not None and any(p.addr <= i.target < p.addr + p.size for p in plts)
                   for i in code(start, _symbol_end(analysis, start)))

    def exits(start: int, end: int) -> list[int]:
        out = []
        for i in code(start, end):
            if i.flow is Flow.RET:
                out.append(i.addr)
            elif i.flow is Flow.JMP and (i.indirect or i.target is None or not start <= i.target < end):
                out.append(i.addr)
        return out

    followed: set[int] = set()  # functions whose %rsp loads binCFI follows
    # P1: setjmp, by name, and by shape where there are no names (ld.so, stripped static).
    setjmps = {syms[n] for n in SETJMP if n in syms}
    for start, end in ranges.items():
        if start not in setjmps and is_setjmp_shape(code(start, end)):
            setjmps.add(start)
    for start in sorted(setjmps):
        end = ranges.get(start) or _symbol_end(analysis, start)
        body = code(start, end)
        if not body or _writes(body, "rdi"):
            a.missing.append(f"setjmp at {start:#x} (writes %rdi)")
            continue
        for x in exits(start, end):
            a._add(a.before, x, HOOK_SETJMP, "setjmp")

    # P8/P2: glibc's internal longjmp functions (libc's __longjmp, ____longjmp_chk and
    # __longjmp_cancel; ld.so's private one).
    for start, end in ranges.items():
        body = code(start, end)
        if not any(i.mnemonic == "ror" and 0x11 in i.imms for i in body):
            continue
        final = longjmp_final_jump(body)
        if final is not None:
            followed.add(start)
            a._add(a.before, start, HOOK_JMP, "longjmp")
            a._add(a.before, final, HOOK_COMMIT, "longjmp_commit")
    if any(n in syms and not forwards(syms[n]) for n in LONGJMP_ENTRIES) and "longjmp" not in a.found:
        a.missing.append("longjmp (no internal longjmp with glibc's signature)")

    # P4-P6: contexts.
    if "getcontext" in syms:
        a._add(a.before, syms["getcontext"], HOOK_GETCTX, "getcontext")
    for name, hook in (("setcontext", HOOK_SETCTX), ("swapcontext", HOOK_SWAPCTX)):
        if name not in syms:
            continue
        start = syms[name]
        rets = context_returns(code(start, _symbol_end(analysis, start)), entered)
        if not rets:
            a.missing.append(f"{name} (no context return)")
            continue
        a._add(a.before, start, hook, name)
        for r in rets:
            a.rets[r] = RET_CTX
    if "makecontext" in syms:
        start = syms["makecontext"]
        rets = [i.addr for i in code(start, _symbol_end(analysis, start)) if i.flow is Flow.RET]
        if rets:
            # __start_context, whose address makecontext stores as the context function's
            # return address, loads %rsp from %rbx (as makecontext set it up): followed
            followed.update(i.rip_ref for i in code(start, _symbol_end(analysis, start)) if i.rip_ref in ranges)
            a._add(a.before, start, HOOK_MKCTX, "makecontext")
            for r in rets:
                a._add(a.before, r, HOOK_MKCTX_EXIT, "makecontext_exit")
        else:
            a.missing.append("makecontext (no ret)")

    # P9: libgcc's eh_return exits, by name, and by shape in modules without dynamic symbols.
    unwinders = [syms[n] for n in UNWIND if n in syms]
    if unwinders or not analysis.image.dynamic_symbols:
        # without the names: functions whose FDE saves %rax and %rdx, the exception data
        # registers, as every function calling __builtin_eh_return does (GCC's prologue)
        starts = unwinders or [f for f in ranges if {0, 1} <= analysis.eh.saved_registers(f)]
        for start in starts:
            for mov, ret in eh_return_exits(code(start, ranges.get(start) or _symbol_end(analysis, start))):
                a._add(a.after, mov, HOOK_EH, "eh_return")
                if ret is not None:
                    a.rets[ret] = RET_JUMP
        # glibc before 2.34 has local _Unwind_Resume and _Unwind_ForcedUnwind that call
        # libgcc_s's through a pointer: no eh_return, nothing to save (docs/cases.md SS-8)
        if any({0, 1} <= analysis.eh.saved_registers(u) for u in unwinders) and "eh_return" not in a.found:
            a.missing.append("eh_return (no exit found in libgcc's unwinder)")

    # `push; ret` used as a jump, anywhere else; and %rsp loads binCFI does not follow (D7).
    hooked_fns = {s for s in (syms.get("setcontext"), syms.get("swapcontext")) if s is not None}
    followed |= hooked_fns
    for start, end in ranges.items():
        if start in hooked_fns:
            continue
        body = code(start, end)
        for r in context_returns(body, entered):
            a.rets.setdefault(r, RET_JUMP)
        a.switches += _switches(body, cfa_is_rbp)
    eh = set(a.after)
    a.switches = sorted(x for x in set(a.switches) if x not in eh and not any(s <= x < (ranges.get(s) or _symbol_end(analysis, s)) for s in followed))
    return a


def _switches(code: list[Insn], cfa_is_rbp=lambda addr: False) -> list[int]:
    """D7: loads of %rsp whose value does not come from %rsp in the same function (a stack
    switch binCFI does not follow: admitted, failing closed if it runs), as opposed to
    restores: from a frame pointer (`mov %rbp, %rsp`, `lea N(%rbp), %rsp` where the CFA is
    %rbp-based or the function sets %rbp from %rsp), from a register the function sets from
    %rsp (`mov %rsp, REG`, `lea N(%rsp), REG`, or a load of a slot `mov %rsp, SLOT` or such
    a register wrote: VLAs), or from such a slot itself. Reported, never refused."""
    out = []
    if any(i.mnemonic in CET_INSNS for i in code):
        return []  # glibc's own CET code: runs only with hardware CET, when binCFI's is off
    frame_pointer = any(
        i.op_str.split(",", 1)[0].strip() == "rbp" and ((i.mnemonic == "mov" and i.reg_ops == ("rbp", "rsp") and i.mem is None)
                                                         or (i.mnemonic == "lea" and i.mem is not None and i.mem.base == "rsp"))
        for i in code)
    # registers set from %rsp anywhere in the function: directly, through a saved slot, or a
    # frame pointer (a VLA's restore may be laid out before its save); and the slots they or
    # %rsp are stored to (`mov %rsp, SLOT`, or `mov %rsp, REG` ... `mov REG, SLOT`: glibc
    # 2.31's ld.so, docs/cases.md SS-7)
    from_rsp: set[str] = {"rbp"} if frame_pointer else set()
    slots: set[tuple] = set()
    while True:
        before = (len(from_rsp), len(slots))
        for i in code:
            if i.mnemonic != "mov" and i.mnemonic != "lea":
                continue
            first = i.op_str.split(",", 1)[0].strip()
            if (i.mnemonic == "mov" and i.mem is not None and len(i.reg_ops) == 1 and i.reg_ops[0] in ({"rsp"} | from_rsp)
                    and i.op_str.rstrip().endswith(", " + i.reg_ops[0])):
                slots.add((i.mem.base, i.mem.disp))
            elif first in _GPR64 and (
                (i.mnemonic == "mov" and i.reg_ops[1:2] == ("rsp",) and i.mem is None)
                or (i.mnemonic == "lea" and i.mem is not None and i.mem.base == "rsp" and i.mem.index is None)
                or (i.mnemonic == "mov" and i.mem is not None and (i.mem.base, i.mem.disp) in slots)
            ):
                from_rsp.add(first)
        if (len(from_rsp), len(slots)) == before:
            break
    for i in code:
        first = i.op_str.split(",", 1)[0].strip()
        if loads_rsp(i) or (i.mnemonic == "lea" and first == "rsp" and i.mem is not None and i.mem.base not in ("rsp", None)):
            if i.mnemonic == "lea" or i.mem is None:
                src = i.mem.base if i.mnemonic == "lea" else (i.reg_ops[1] if len(i.reg_ops) > 1 else None)
                # a frame pointer also where the prologue is in another FDE (GCC's .cold parts)
                restore = src in from_rsp or (src == "rbp" and cfa_is_rbp(i.addr))
            else:
                restore = (i.mem.base, i.mem.disp) in slots
            if not restore:
                out.append(i.addr)
    return out


_GPR64 = frozenset({"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"})

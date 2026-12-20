# SPDX-License-Identifier: BSD-2-Clause
"""Computed code pointers (CC): jump tables and similar target arithmetic (paper §4.3).

For every indirect jump, walk backwards over the control-flow graph (fall-through and direct
branches, all paths, at most 50 instructions per path) and build a symbolic expression for
the jump target. The analysis succeeds on a path when the expression takes one of these
forms, where Ind is the one unknown (the index) and CE1, CE2 are constants:

    CE2 + *(CE1 + s*Ind)    PIE relative table (4-byte signed entries; CE2 is usually CE1)
    *(CE1 + s*Ind)          absolute table (8-byte entries, non-PIE)
    CE2 + s*Ind             computed jump into equally sized blocks (hand-written assembly)
    CE2                     a constant

Index values are then enumerated from 0. With a `cmp $n` / `ja` bound on the path, all n+1
entries are read and every entry that is an instruction boundary is kept. Without one,
reading stops at the first entry that is not an instruction boundary in code, or where
another referenced address begins (the next table).
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field, replace

from bincfi.disasm import Disassembly, Flow, Insn
from bincfi.elf import ElfImage

MASK = (1 << 64) - 1
MAX_PATH = 50  # instructions per backward path (the paper's window)
MAX_STEPS = 4000  # total backward steps per jump site
CONST_SEARCH = 2000  # backward steps when looking up a register's constant value long-range
MAX_ENTRIES = 4096
MAX_BLOCKS = 256  # entries for the CE2 + s*Ind form
# Instructions that do not write the flags, which may separate a bound check from its jcc.
FLAG_NEUTRAL = frozenset({"mov", "movzx", "movsx", "movsxd", "movabs", "lea", "nop", "endbr64"})
FLAG_NEUTRAL_GAP = 4
BOUND_SEARCH = 16  # instructions to keep walking back for a bound once a form resolves

CALLER_SAVED = frozenset({"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"})

_ALIASES: dict[str, str] = {}
for _r in "abcd":
    for _n in (f"e{_r}x", f"{_r}x", f"{_r}l", f"{_r}h"):
        _ALIASES[_n] = f"r{_r}x"
for _r in ("si", "di", "bp", "sp"):
    for _n in (f"e{_r}", _r, f"{_r}l"):
        _ALIASES[_n] = f"r{_r}"
for _i in range(8, 16):
    for _s in ("d", "w", "b"):
        _ALIASES[f"r{_i}{_s}"] = f"r{_i}"


def reg64(name: str | None) -> str | None:
    return _ALIASES.get(name, name) if name else name


# -- symbolic linear expressions ---------------------------------------------------------


@dataclass(frozen=True)
class Mem:
    addr: Lin
    size: int
    signed: bool


@dataclass(frozen=True)
class Lin:
    """const + sum(coeff * var) + mem, with at most one memory term (coefficient 1)."""

    const: int = 0
    terms: frozenset[tuple[str, int]] = frozenset()
    mem: Mem | None = None

    @staticmethod
    def var(name: str) -> Lin:
        return Lin(0, frozenset({(name, 1)}))

    def vars(self) -> set[str]:
        return {v for v, _ in self.terms}

    def all_vars(self) -> set[str]:
        out = self.vars()
        if self.mem is not None:
            out |= self.mem.addr.vars()
        return out

    def plus(self, other: Lin) -> Lin | None:
        if self.mem is not None and other.mem is not None:
            return None
        coeffs: dict[str, int] = dict(self.terms)
        for v, k in other.terms:
            coeffs[v] = coeffs.get(v, 0) + k
        terms = frozenset((v, k) for v, k in coeffs.items() if k)
        return Lin((self.const + other.const) & MASK, terms, self.mem or other.mem)

    def times(self, k: int) -> Lin | None:
        if self.mem is not None and k != 1:
            return None
        return Lin((self.const * k) & MASK, frozenset((v, c * k) for v, c in self.terms), self.mem)

    def subst(self, name: str, value: Lin) -> Lin | None:
        out: Lin | None = Lin(self.const, frozenset(t for t in self.terms if t[0] != name), None)
        for v, k in self.terms:
            if v == name:
                scaled = value.times(k)
                out = out.plus(scaled) if (out is not None and scaled is not None) else None
        if out is None:
            return None
        if self.mem is not None:
            addr = self.mem.addr.subst(name, value) if name in self.mem.addr.vars() else self.mem.addr
            if addr is None or addr.mem is not None:
                return None  # pointer chasing: not a table
            out = out.plus(Lin(0, frozenset(), Mem(addr, self.mem.size, self.mem.signed)))
        return out


def _signed(v: int) -> int:
    return v - (1 << 64) if v & (1 << 63) else v


# -- instruction semantics, backwards ----------------------------------------------------


def _operands(insn: Insn) -> list[str]:
    return [o.strip() for o in insn.op_str.split(", ")] if insn.op_str else []


def _mem_lin(insn: Insn) -> Lin | None:
    m = insn.mem
    if m is None:
        return None
    if m.base == "rip":
        return Lin(insn.rip_ref or 0)
    if m.base and reg64(m.base) not in _GPR:
        return None  # segment-relative or unusual base
    out = Lin(m.disp & MASK)
    if m.base:
        out = out.plus(Lin.var(reg64(m.base)))
    if m.index:
        idx = Lin.var(reg64(m.index)).times(m.scale)
        out = out.plus(idx) if (out is not None and idx is not None) else None
    return out


_GPR = frozenset(
    ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"] + [f"r{i}" for i in range(8, 16)]
)


def _implicit_writes(insn: Insn) -> set[str]:
    m = insn.mnemonic
    if insn.flow is Flow.CALL:
        return set(CALLER_SAVED)
    if insn.flow is Flow.SYSCALL:
        return {"rax", "rcx", "r11"}
    if m in ("div", "idiv", "mul", "cqo", "cdq", "rdtsc", "rdtscp"):
        return {"rax", "rdx"} | ({"rcx"} if m == "rdtscp" else set())
    if m == "cpuid":
        return {"rax", "rbx", "rcx", "rdx"}
    if m.startswith(("movs", "stos", "lods", "scas", "cmps")) and not insn.reg_ops:
        return {"rcx", "rsi", "rdi", "rax"}
    if m in ("xchg", "xadd", "cmpxchg"):
        return {reg64(r) for r in insn.reg_ops} | {"rax"}
    return set()


def _dest(insn: Insn) -> str | None:
    if insn.mnemonic in ("cmp", "test", "push", ".byte", "bt") or insn.flow is not Flow.NONE:
        return None
    if insn.mnemonic in ("cdqe", "cltq"):
        return "rax"
    ops = _operands(insn)
    if ops and ops[0] in insn.reg_ops:
        r = reg64(ops[0])
        return r if r in _GPR else None
    return None


def _dest_value(insn: Insn, dest: str) -> Lin | None:
    """The value written to `dest` by `insn`, in terms of register values before it, or None
    if it cannot be modelled (the register then becomes an unknown)."""
    m = insn.mnemonic
    ops = _operands(insn)
    src = ops[1] if len(ops) > 1 else None
    src_reg = reg64(src) if src in insn.reg_ops else None
    if m == "lea":
        return _mem_lin(insn)
    if m in ("mov", "movsxd", "movsx", "movabs"):
        if insn.mem is not None and src is not None and "[" in src:
            addr = _mem_lin(insn)
            if addr is None or insn.mem.size not in (4, 8):
                return None
            return Lin(0, frozenset(), Mem(addr, insn.mem.size, m != "mov"))
        if src_reg is not None:
            return Lin.var(src_reg)
        if insn.imms:
            return Lin(insn.imms[0] & MASK)
        return None
    if m == "movzx" and src_reg is not None:
        return Lin.var(src_reg)
    if m in ("cdqe", "cltq"):
        return Lin.var("rax")
    if m in ("add", "sub"):
        sign = 1 if m == "add" else -1
        if src_reg is not None:
            other = Lin.var(src_reg)
        elif insn.imms and insn.mem is None:
            other = Lin(insn.imms[0] & MASK)
        elif m == "add" and insn.mem is not None and src is not None and "[" in src and insn.mem.size in (4, 8):
            addr = _mem_lin(insn)
            other = Lin(0, frozenset(), Mem(addr, insn.mem.size, False)) if addr is not None else None
        else:
            return None
        if other is None:
            return None
        scaled = other.times(sign)
        return Lin.var(dest).plus(scaled) if scaled is not None else None
    if m == "xor" and src_reg is not None and src_reg == dest:
        return Lin(0)
    if m == "shl" and insn.imms and insn.mem is None:
        return Lin.var(dest).times(1 << insn.imms[0])
    if m == "imul" and len(ops) == 3 and src_reg is not None and insn.imms:
        return Lin.var(src_reg).times(insn.imms[0])
    return None


# -- the backward walk -------------------------------------------------------------------


@dataclass(frozen=True)
class Form:
    base: int  # CE2
    table: int | None  # CE1 (None for CE2 + s*Ind and for constants)
    scale: int  # s
    size: int  # entry size (4 or 8); 0 without a table
    signed: bool
    indexed: bool
    bound: int | None  # number of valid index values, from a cmp/ja check


@dataclass
class _State:
    pos: int  # index into dis.insns: the instruction *before which* `expr` holds
    expr: Lin
    depth: int
    unknowns: frozenset[str]
    aliases: frozenset[str]  # operand texts that hold the index
    bound: int | None
    pending: Form | None = None  # resolved; still looking for its cmp/ja bound
    search_left: int = 0
    sext: frozenset[str] = frozenset()  # registers sign-extended from 32 bits further on (cdqe)
    # cmp/ja checks further on of a register not (yet) known to hold the index, as
    # (register, bound): `mov %ebx,%r8d; cmp $16,%ebx; ja; ... (%rdx,%r8,4)` bounds the index
    # once the walk reaches the copy that links the two.
    candidates: frozenset[tuple[str, int]] = frozenset()


@dataclass
class Walker:
    image: ElfImage
    dis: Disassembly
    # Where callers the walk cannot see come in (direct call targets, exported and
    # address-taken code): a path back ends there. Following only the direct jumps into such
    # an entry would take a tail caller's check for the function's own (std::format's
    # _M_visit: one tail caller checks %dl < 9, the others call it with any of 21 values).
    # Cold parts are entered by jumps only, so the walk still crosses into the hot part.
    entries: frozenset[int] = frozenset()
    preds: dict[int, list[int]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for k, insn in enumerate(self.dis.insns):
            if insn.target is not None and insn.flow in (Flow.JMP, Flow.JCC):
                self.preds.setdefault(insn.target, []).append(k)

    def _predecessors(self, pos: int) -> list[int]:
        insns = self.dis.insns
        here = insns[pos]
        if here.addr in self.entries:
            return []
        out = list(self.preds.get(here.addr, ()))
        if pos > 0:
            prev = insns[pos - 1]
            if prev.end == here.addr and prev.flow not in (Flow.JMP, Flow.RET, Flow.HALT):
                out.append(pos - 1)
        return out

    def _form(self, st: _State, at_end: bool) -> Form | None:
        e = st.expr
        free = e.all_vars()
        if any(v not in st.unknowns for v in free) and not at_end:
            return None  # registers that may still be defined further back
        if e.terms:
            if e.mem is not None or len(e.terms) != 1:
                return None
            ((_, s),) = e.terms
            return Form(e.const, None, s, 0, False, True, st.bound)
        if e.mem is None:
            return Form(e.const, None, 0, 0, False, False, None)
        a = e.mem.addr
        if len(a.terms) > 1:
            return None
        s = next(iter(a.terms))[1] if a.terms else 0
        return Form(e.const, a.const, s, e.mem.size, e.mem.signed, bool(a.terms), st.bound)

    def _bound_check(self, jcc: Insn, pos: int) -> tuple[str, int] | None:
        """(operand, number of valid index values) for a `cmp $n, op` / unsigned jcc pair.
        Instructions that leave the flags alone may sit in between (`cmp $15,%cl; movzbl
        %cl,%r10d; lea stubs(%rip),%r11; ja`), if none of them writes the operand."""
        if jcc.mnemonic not in ("ja", "jae", "jbe", "jb") or pos == 0:
            return None
        k, between = pos - 1, []
        while k > 0 and len(between) < FLAG_NEUTRAL_GAP and self.dis.insns[k].mnemonic in FLAG_NEUTRAL:
            between.append(self.dis.insns[k])
            k -= 1
        cmp = self.dis.insns[k]
        chain = [cmp, *reversed(between), jcc]
        if any(x.end != y.addr for x, y in zip(chain, chain[1:])):
            return None
        if cmp.mnemonic != "cmp" or not cmp.imms:
            return None
        first = _operands(cmp)[0]
        if any(reg64(_dest(x)) == reg64(first) for x in between):
            return None
        n = cmp.imms[0]
        if not 0 <= n < MAX_ENTRIES:
            return None
        return first, (n + 1 if jcc.mnemonic in ("ja", "jbe") else n)

    def _apply_bound_check(self, jcc: Insn, pos: int, st: _State) -> None:
        check = self._bound_check(jcc, pos)
        if check is None:
            return
        op, n = check
        if reg64(op) in st.aliases or op in st.aliases:
            st.bound = n
        elif reg64(op) in _GPR:
            st.candidates = st.candidates | {(reg64(op), n)}

    @staticmethod
    def _freeze_index(value: Lin, at: int, unknowns: frozenset[str], aliases: frozenset[str]):
        """At a table load, the scaled register is the index: make it an unknown, so that
        earlier normalisation (`sub $3, %edx`) does not move the table base. Compilers make
        the index start at 0 before the load."""
        assert value.mem is not None
        for v, k in value.mem.addr.terms:
            if abs(k) != 1 and not v.startswith("?"):
                tok = f"?idx@{at:x}"
                new = value.subst(v, Lin.var(tok))
                if new is not None:
                    return new, unknowns | {tok}, aliases | {v}
        return value, unknowns, aliases

    def _step(self, insn: Insn, st: _State) -> _State | None:
        """Move `st` from after `insn` to before it. `aliases` tracks the registers or memory
        operands that hold the index value at the current point, for the bound check."""
        expr, unknowns, aliases, sext = st.expr, st.unknowns, st.aliases, st.sext
        bound, candidates = st.bound, st.candidates
        live = expr.all_vars()
        for r in _implicit_writes(insn):
            aliases -= {r}
            sext -= {r}
            candidates = frozenset(c for c in candidates if c[0] != r)
            if r in live:
                tok = f"?{r}@{insn.addr:x}"
                expr = expr.subst(r, Lin.var(tok))
                if expr is None:
                    return None
                unknowns |= {tok}
        if expr.mem is not None and insn.mnemonic == "mov" and insn.mem is not None and expr.mem.size == 8:
            # A spill: the value loaded further on from a stack slot (`mov -0x80(%rbp),%rsi`
            # before the jump) was stored here (`mov %rax,-0x80(%rbp)` after the table load).
            # Spill slots are not aliased, so the last store on the path is the value.
            ops = _operands(insn)
            if len(ops) == 2 and "[" in ops[0] and ops[1] in insn.reg_ops and insn.mem.size == 8:
                addr, src = _mem_lin(insn), reg64(ops[1])
                if addr is not None and addr == expr.mem.addr and addr.vars() <= {"rsp", "rbp"} and src in _GPR:
                    expr = Lin(expr.const, expr.terms, None).plus(Lin.var(src))
                    if expr is None:
                        return None
        d = _dest(insn)
        if d is not None:
            ops = _operands(insn)
            src = ops[1] if len(ops) > 1 else None
            src_reg = reg64(src) if src in insn.reg_ops else None
            is_copy = insn.mnemonic in ("mov", "movzx", "movsxd", "movsx") and src is not None
            if candidates and is_copy and src_reg is not None and bound is None:
                # A copy between the index and a register checked further on: the check
                # bounds the index (neither was written in between, or it would have left
                # `aliases` / `candidates`).
                for reg, n in candidates:
                    if (d in aliases and src_reg == reg) or (d == reg and src_reg in aliases):
                        bound = n
            checked_here = candidates  # checks of d further on, before this write to d
            candidates = frozenset(c for c in candidates if c[0] != d)
            if d in aliases:
                aliases -= {d}
                if is_copy:
                    aliases |= {src_reg or src}
            widened = d in sext
            sext -= {d}
            if d in live:
                value = _dest_value(insn, d)
                coeff = dict(expr.terms).get(d)
                if expr.mem is None and coeff not in (None, 1, -1) and (value is None or value.mem is not None):
                    # code base + scale * d with d loaded from memory or computed in a way
                    # we do not model: a jump into code at a fixed stride (libffi's
                    # return-type dispatch: `lea stubs(%rip),%r11; ...; lea (%r11,%r10,8)`),
                    # and d is its index from here on. A check of d further on bounds it.
                    tok = f"?idx@{insn.addr:x}"
                    value = Lin.var(tok)
                    unknowns |= {tok}
                    if bound is None:
                        bound = next((n for reg, n in checked_here if reg == d), None)
                    if src is not None and insn.mnemonic in ("movzx", "movsx", "mov"):
                        aliases |= {src_reg or src}
                elif value is None:
                    # Not modelled (movzx from memory, and, ...): from here on, an unknown.
                    tok = f"?{d}@{insn.addr:x}"
                    value = Lin.var(tok)
                    unknowns |= {tok}
                    if src is not None and insn.mnemonic in ("movzx", "movsx", "mov"):
                        aliases |= {src_reg or src}
                elif value.mem is not None and value.mem.size == 4 and widened and not value.mem.signed:
                    # mov eax, dword [table + idx*4]; cdqe: the entry is signed after all.
                    value = Lin(value.const, value.terms, Mem(value.mem.addr, 4, True))
                # The sign extension carries over to the register this one was copied from.
                if insn.mnemonic in ("cdqe", "cltq") or (insn.mnemonic == "movsxd" and src_reg):
                    sext |= {src_reg or "rax"}
                elif widened and insn.mnemonic == "mov" and src_reg:
                    sext |= {src_reg}
                expr = expr.subst(d, value)
                if expr is None:
                    return None
        if expr.mem is not None:
            # A scaled register in a load address is the index (also when the scaling was
            # done by an earlier `lea rdx, [rax*4]`): make it an unknown here.
            expr, unknowns, aliases = self._freeze_index(expr, insn.addr, unknowns, aliases)
        return _State(st.pos, expr, st.depth + 1, unknowns, aliases, bound, st.pending, st.search_left, sext, candidates)

    def _const_reg(self, pos: int, reg: str) -> int | None:
        """The constant that `reg` holds just before instruction `pos`, looked up far back
        (a table base loaded once before a loop, e.g. getopt dispatch in main). Every
        definition found on any backward path must be the same RIP-relative `lea` or
        immediate `mov`; any other definition, or a call clobbering a caller-saved `reg`,
        gives None. Paths that reach the function entry without a definition are ignored."""
        values: set[int] = set()
        seen: set[int] = set()
        work = [pos]
        steps = 0
        while work and steps < CONST_SEARCH:
            here = work.pop()
            for p in self._predecessors(here):
                if p in seen:
                    continue
                seen.add(p)
                steps += 1
                insn = self.dis.insns[p]
                if reg in _implicit_writes(insn):
                    return None
                if _dest(insn) == reg:
                    if insn.mnemonic == "lea" and insn.rip_ref is not None:
                        values.add(insn.rip_ref)
                    elif insn.mnemonic in ("mov", "movabs") and insn.imms and insn.mem is None:
                        values.add(insn.imms[0] & MASK)
                    else:
                        return None
                    continue
                work.append(p)
        return values.pop() if len(values) == 1 else None

    def _constant_bases(self, st: _State) -> Lin:
        """At the end of the window, replace registers other than the index with their
        long-range constant values where those exist."""
        expr = st.expr
        for v in sorted(expr.all_vars() - st.unknowns):
            c = self._const_reg(st.pos, v)
            if c is not None:
                new = expr.subst(v, Lin(c))
                if new is not None:
                    expr = new
        return expr

    def resolve(self, jmp: Insn) -> list[Form]:
        if jmp.mem is not None:
            addr = _mem_lin(jmp)
            if addr is None:
                return []
            start, unknowns, aliases = self._freeze_index(
                Lin(0, frozenset(), Mem(addr, 8, False)), jmp.addr, frozenset(), frozenset()
            )
        elif len(jmp.reg_ops) == 1:
            start, unknowns, aliases = Lin.var(reg64(jmp.reg_ops[0])), frozenset(), frozenset()
        else:
            return []
        pos0 = self.dis.index_of(jmp.addr)
        stack = [_State(pos0, start, 0, unknowns, aliases, None)]
        seen: set[tuple] = set()
        found: dict[Form, int | None] = {}  # form without bound -> best bound seen

        def record(form: Form, bound: int | None) -> None:
            key = replace(form, bound=None)
            old = found.get(key, "absent")
            if old == "absent" or (bound is not None and (old is None or bound > old)):
                found[key] = bound

        steps = 0
        while stack and steps < MAX_STEPS:
            st = stack.pop()
            preds = self._predecessors(st.pos) if st.depth < MAX_PATH else []
            if st.pending is None:
                if not preds:
                    st.expr = self._constant_bases(st)
                form = self._form(st, at_end=not preds)
                if form is not None:
                    if form.bound is not None or not st.aliases or not form.indexed:
                        record(form, form.bound)
                        continue
                    st.pending, st.search_left = form, BOUND_SEARCH
            if st.pending is not None:
                if st.bound is not None:
                    record(st.pending, st.bound)
                    continue
                if st.search_left <= 0 or not preds or not st.aliases:
                    record(st.pending, None)
                    continue
            for p in preds:
                steps += 1
                insn = self.dis.insns[p]
                nxt = self._step(insn, st)
                if nxt is None:
                    continue
                if nxt.bound is None and insn.flow is Flow.JCC:
                    self._apply_bound_check(insn, p, nxt)
                nxt.pos = p
                if nxt.pending is not None:
                    nxt.search_left -= 1
                key = (p, nxt.expr, nxt.bound, nxt.pending, nxt.aliases, nxt.sext, nxt.candidates)
                if key in seen:
                    continue
                seen.add(key)
                stack.append(nxt)
        # Leftover bound searches when the step budget ran out.
        for st in stack:
            if st.pending is not None:
                record(st.pending, st.bound)
        forms = [replace(f, bound=b) for f, b in found.items()]
        return sorted(forms, key=lambda f: (f.table or 0, f.base))


# -- enumeration -------------------------------------------------------------------------


@dataclass
class JumpTable:
    site: int  # the indirect jump
    form: Form
    targets: list[int]


def referenced_addresses(image: ElfImage, dis: Disassembly) -> list[int]:
    """Data addresses that code refers to: where one table ends, the next object begins."""
    out = set()
    for insn in dis:
        if insn.rip_ref is not None:
            out.add(insn.rip_ref)
        elif insn.mem is not None and insn.mem.base is None and insn.mem.disp > 0:
            out.add(insn.mem.disp & MASK)
    return sorted(out)


def enumerate_form(
    image: ElfImage, dis: Disassembly, form: Form, refs: list[int], in_gap_ok: bool = False
) -> list[int]:
    def ok(t: int) -> bool:
        return image.in_code(t) and dis.is_boundary(t)

    if not form.indexed:
        if form.table is None:
            return [form.base] if ok(form.base) else []
        v = _read(image, form.table, form.size, form.signed)
        t = (form.base + v) & MASK if v is not None else None
        return [t] if t is not None and ok(t) else []
    if form.table is None:  # CE2 + s*Ind
        out = []
        for i in range(form.bound or MAX_BLOCKS):
            t = (form.base + i * form.scale) & MASK
            if not ok(t):
                if form.bound is None:
                    break
                continue
            out.append(t)
        return out
    stride = form.scale or form.size
    limit = form.bound if form.bound is not None else MAX_ENTRIES
    k = bisect.bisect_right(refs, form.table)
    next_ref = refs[k] if k < len(refs) else None
    out = []
    for i in range(limit):
        addr = (form.table + i * stride) & MASK
        if form.bound is None and next_ref is not None and addr >= next_ref:
            break
        v = _read(image, addr, form.size, form.signed)
        if v is None:
            break
        t = (form.base + v) & MASK
        if not ok(t):
            if form.bound is None:
                break
            continue
        out.append(t)
    return out


def _read(image: ElfImage, addr: int, size: int, signed: bool) -> int | None:
    if size not in (4, 8) or not image.is_mapped(addr) or not image.is_mapped(addr + size - 1):
        return None
    if size == 8 and image.relocation_at(addr) is not None:
        return image.pointer_at(addr)  # RELA tables hold zeros in the file
    raw = int.from_bytes(image.read(addr, size), "little")
    if signed and raw & (1 << (size * 8 - 1)):
        raw -= 1 << (size * 8)
    return raw & MASK


def find_jump_tables(
    image: ElfImage, dis: Disassembly, sites: list[Insn], entries: frozenset[int] = frozenset()
) -> list[JumpTable]:
    walker = Walker(image, dis, entries)
    refs = referenced_addresses(image, dis)
    # A table lies in a section. A load through a pointer register whose origin the walk
    # cannot see (`mov 0x18(%rbx),%rax` with %rbx a FILE *) otherwise looks like a table at
    # 0x18 indexed by %rbx, inside the ELF header (glibc's __overflow: libc's e_entry).
    sections = [(s.addr, s.end) for s in image.sections if s.allocated and s.size]
    out = []
    for jmp in sites:
        for form in walker.resolve(jmp):
            if sections and form.table is not None and not any(lo <= form.table < hi for lo, hi in sections):
                continue
            targets = enumerate_form(image, dis, form, refs)
            if targets:
                out.append(JumpTable(jmp.addr, form, targets))
    return out

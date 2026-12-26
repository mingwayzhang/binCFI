# SPDX-License-Identifier: BSD-2-Clause
"""Generate the instrumented assembly for one module (GNU as, AT&T syntax).

The output is one `.text` section that becomes the module's new executable segment:

    header       the record PT_BINCFI points at (format below)
    runtime      lookup routines and the violation reporter (runtime/lookup.s)
    translation  one label `.Lo_<addr>` per original instruction, in address order
    MTTs         the RET and CALL translation tables (rewrite/mtt.py)
    sys sites    the generic-hook `syscall` sites, 16-byte entries {u32 site, u32 its
                 translation, u32 the return address of its hook call, u32 the next
                 instruction's translation}, in address order: rt.c shows a system call the
                 hook makes as made at its site (glibc 2.41's cancellation; cases.md LDR-18)

Original addresses are written as `(__bincfi_base+0x<addr>)`, where `__bincfi_base` is
defined relative to the section start, so `as` resolves every reference itself: the object
has no relocations, and the code is position independent wherever the module is loaded.

Per instruction:
  - no RIP-relative operand, not a branch: the original bytes;
  - RIP-relative operand: the original bytes with the displacement recomputed;
  - direct jmp/jcc: retargeted to the translated label (`as` picks rel8 or rel32);
  - call (direct or indirect): a real `call` to a per-site stub, so the return stack buffer
    holds the translated return address R' (the label right after the call). The stub pushes
    R and R' on the thread's shadow stack (M5d, __bincfi_ss_push), then rewrites the return
    address on the stack to the original R, so unwinding, exceptions and
    `__builtin_return_address` keep seeing original addresses, and jumps to the callee:
    directly, or for an indirect call through __bincfi_icall. Stubs are placed after the
    next instruction that does not fall through, never between a call and its continuation;
  - ret: __bincfi_ret pops the shadow stack's top entry if its R is the return address and
    replaces it by R' (any other return is a violation), then the original `ret` pops it,
    as the return stack buffer predicted. glibc's context returns (`push; ret` in setcontext
    and swapcontext) use __bincfi_ret_ctx, other returns to an address the function pushed
    itself __bincfi_ret_jump (a jump, checked as one);
  - M5d's anchors (analysis/anchors.py): calls into the shadow stack hooks at setjmp's
    exits, longjmp's entry and final jump, the context functions, libgcc's eh_return, and
    before each `%rsp` load that leaves the stack (D7: coroutine switches);
  - clone, vfork, clone3 `syscall`s: inline (lookup.s BINCFI_CLONE), so a new thread gets
    its own shadow stack before it runs anything;
  - indirect jump: through a lookup routine (see runtime/lookup.s for the protocol). An
    indirect jump calls the routine for its label (analysis.targets.label_jumps):
    __bincfi_tail, __bincfi_jtab or __bincfi_ij; a relaxed site (an override) calls
    __bincfi_ij. The routine goes to the target's translation (`ret $128`).

The original code is not touched: the copy maps it without PROT_EXEC (elf/writer.py).

Non-allocated sections, never loaded: `.bincfi.map` lists (original, translated) offsets for
every instruction, for tools (gdb, M7); the runtime never reads it. `.bincfi.sites` describes
every indirect branch site but returns (rewrite/sites.py).

Header (format 11; 10 before the JIT record, 9 before JIT engines, 8 before M5d's shadow stack, 7 before the system-call site table, 6 before the shadow stack, 5 before
the original code became non-executable, 4 before calls and returns were paired, 3 before the
system-call hooks), all offsets relative to the module's load base:
    0  "BINCFI\\0\\0"          8  u32 format, u32 flags (bit 0: position independent;
                                              bit 1: unused (was: original code kept);
                                              bit 2: a static program with the runtime;
                                              bit 3: libffi, closure entries at 84;
                                              bit 4: unused (was: writes %gs; refused now);
                                              bit 5: debug options (the runtime honours
                                                     BINCFI_DEBUG_SS);
                                              bit 6: libffi before 3.3: ffi[1] and ffi[2]
                                                     are stubs setting and clearing CF;
                                              bit 7: unused (was: JIT memory may be RWX;
                                                     in the JIT record since format 11))
   16  u32 mtt_ret, log2      24  u32 mtt_call, log2
   32  u32 code_lo, code_hi   (original executable range)
   40  u32 segment, span      (start of the binCFI area, i.e. the data segment; end of the image)
   48  u32 ret, plt, icall, ij   (lookup routine entry points)
   64  u32 link, data_size    (the link page; the data segment's size)
   72  u32 tail, jtab         (lookup routine entry points)
   80  u32 relaxed            (number of relaxed sites)
   84  u32 ffi[3]             (libffi's closure entries, 0 if unused; rewrite/libffi.py)
   96  u8 build-id length, build-id bytes (at most 31)
  128  u32 sys, sys_size      (the system-call site table, see above)
  136  u32 lp, lp_size        ({u32 start, end, pad}: call sites with a landing pad, module
                              offsets, sorted; the shadow stack's eh_return hook, M5d P9)
  144  u32 jit_engine         (the JIT engine this module belongs to, 0 for none)
  148  u32 jit_engines        (a program's opt-in: bit id-1 for each engine it enables; set by
                              `bincfi jit enable`, 0 when rewritten)
  152  u32 jit, jit_size      (the JIT record, 0 for none)
       Everything about JIT engines, these fields included, is the JIT package's: jit/emit.py.

The link page (first page of the data segment) holds three pointers that ld.so's runtime
fills when it maps the module, then makes read-only: the cross-module dispatchers for RET
(offset 0), CALL/PLT (offset 8) and IJ, which tries CALL, then RET (offset 16). A lookup whose target lies
outside the module calls the dispatcher of its class; a null pointer means the module was
not loaded by the binCFI loader: the target is let through, after a warning the first time
(the byte at offset 24 records that it was given; the page is writable in that case).
Offset 32 holds the loader's system-call handler (rt.c rt_syscall), which the module's hooked
`syscall` sites reach through __bincfi_syscall; null: a plain `syscall`. Offset 40 holds the
dispatcher of a JIT engine module's indirect calls and tail calls (runtime/jit.s; until JIT
engines: the return mode), offset 48 the handler a clone-family child runs first (rt.s
__bincfi_child_init), offsets 56, 64 and 72 the loader's code range and load base (zero in a
static program), which libc's `_dl_find_object` uses (docs/cases.md LDR-19), offset 80 the
shadow stack hooks' entry (rt.s __bincfi_ss_entry), offset 88 the dispatcher of a JIT engine
module's indirect jumps (runtime/jit.s). From offset 2048: the translated rseq
descriptors (rewrite/rseq.py), written module-relative by the rewriter; the loader adds the
load base.
"""

from __future__ import annotations

import importlib.resources
from collections import Counter
from dataclasses import dataclass, field

from bincfi.analysis.module import Analysis
from bincfi.analysis.jumptables import reg64
from bincfi.analysis.anchors import HOOK_STACK, RET_CTX, RET_JUMP, find_anchors
from bincfi.analysis.targets import CALL_CLASS, RET_CLASS, BranchKind
from bincfi.disasm import Flow, Insn
from bincfi.disasm.insn import LEGACY_PREFIXES
from bincfi.jit import emit as jit_emit
from bincfi.rewrite import rseq, sites
from bincfi.rewrite.ehframe import FramePlan
from bincfi.rewrite.ldso import GENERIC as GENERIC_HOOK
from bincfi.rewrite.libffi import MAP_FFI
from bincfi.rewrite.libffi import MAX_ENTRIES as MAX_FFI_ENTRIES
from bincfi.rewrite.mtt import HashTable, build_table

FORMAT = 11
HEADER_SIZE = 160
FLAG_PIC = 1
FLAG_STATIC = 4  # a static program carrying the loader's runtime (rewrite/ldso.py)
FLAG_FFI = 8  # libffi: closure entries listed at offset 84 (rewrite/libffi.py)
FLAG_DEBUG = 32  # the runtime in this module honours the debug variables (bincfi rewrite --debug-options)
FLAG_FFI_CARRY = 64  # libffi before 3.3: ffi[0] takes CF, ffi[1]/ffi[2] are stc/clc stubs to it
CLONE_FAMILY = frozenset({56, 58, 435})  # clone, vfork, clone3: inline at their sites (lookup.s BINCFI_CLONE)
# A call stub pushes on the shadow stack by calling the shared __bincfi_ss_push (an inline
# push was dropped for its code size: docs/design.md, M5c performance).
SUBQ_RSP_IMM32 = "\t.byte 0x48, 0x81, 0x2c, 0x24"  # subq $imm32, (%rsp): the push routine reads the imm32
# The stub writes no lower than F-40 before its body reads an indirect call's operand (F =
# %rsp at the call): R' at F-8, then __bincfi_ss_push's return address and three spills. A
# red-zone operand above F-48 is parked at F-48 first (docs/cases.md RW-7).
IC_PARK = 48
PAGE = 0x1000
PHDR_SIZE = 56
MAGIC = b"BINCFI\0\0"

LOOP_LIKE = frozenset({"loop", "loope", "loopne", "jrcxz", "jecxz", "jcxz"})
CONDITIONAL = frozenset(
    {"ja", "jae", "jb", "jbe", "je", "jg", "jge", "jl", "jle", "jne", "jno", "jnp", "jns", "jo", "jp", "js"}
)


class RewriteError(Exception):
    """The module cannot be rewritten (an instruction in reachable code is not supported)."""


def align_up(x: int, a: int) -> int:
    return (x + a - 1) // a * a


@dataclass(frozen=True)
class Layout:
    """Where the new segments go, module-relative: the data segment (link page first), then
    the code segment."""

    data: int  # page-aligned start of the read-write data segment
    data_size: int  # whole pages
    segment: int  # page-aligned start of the code PT_LOAD
    code: int  # start of the assembled section, after the program header table
    phnum: int  # program headers in the output file

    @property
    def phdr_space(self) -> int:
        return self.code - self.segment


def plan_layout(analysis: Analysis, data_pages: int = 1, extra_phdrs: int = 5) -> Layout:
    image = analysis.image
    end = max(s.vaddr + s.memsz for s in image.load_segments)
    # The writer places each new segment at file offset vaddr - delta, delta being the first
    # PT_LOAD's vaddr - offset, so that e_phoff also locates the moved program header table
    # from the ELF header in memory (elf/writer.py; docs/cases.md LDR-10). The segments must
    # then start above the end of the file as well: a file longer than its image (RHEL and
    # Fedora keep ld.so's .symtab) moves them up.
    first = image.load_segments[0]
    delta = first.vaddr - first.offset
    if delta % PAGE == 0:
        end = max(end, len(image.data) + delta)
    data = align_up(end, PAGE)
    segment = data + data_pages * PAGE
    phnum = len(image.segments) + extra_phdrs
    return Layout(data, data_pages * PAGE, segment, segment + align_up(phnum * PHDR_SIZE, 64), phnum)


NOPL_SITE = "\t.byte 0x0f, 0x1f, 0x80"  # nopl disp32(%rax), with the site as disp32 (runtime/lookup.s)


@dataclass
class EmitStats:
    instructions: int = 0
    kinds: Counter = field(default_factory=Counter)  # how each instruction was translated
    unsupported_unreachable: list[int] = field(default_factory=list)  # replaced by ud2
    bad_direct_targets: list[int] = field(default_factory=list)  # branch to a non-instruction
    fallthrough_into_data: list[int] = field(default_factory=list)


@dataclass
class EmittedModule:
    source: str
    layout: Layout
    ret_table: HashTable
    call_table: HashTable
    stats: EmitStats
    frames: FramePlan  # the translated FDEs (rewrite/ehframe.py), verified after assembly
    rseq: rseq.RseqPlan | None = None  # rseq critical sections (rewrite/rseq.py)
    anchors: object = None  # M5d's shadow stack anchors (analysis/anchors.py)


def _o(addr: int) -> str:
    """An original module-relative address as an assembler expression."""
    if addr >= 1 << 63:
        return f"(__bincfi_base-{(1 << 64) - addr:#x})"
    return f"(__bincfi_base+{addr:#x})"


def _label(addr: int) -> str:
    return f".Lo_{addr:x}"


def _bytes(raw: bytes) -> str:
    return "\t.byte " + ",".join(f"{b:#04x}" for b in raw)


def _mem_operand(insn: Insn, rsp_adjust: int = 0) -> str:
    """The memory operand of `insn` in AT&T syntax, optionally with %rsp moved by `rsp_adjust`
    bytes (the operand is evaluated after the instrumentation has moved the stack)."""
    m = insn.mem
    assert m is not None
    seg = f"%{m.segment}:" if m.segment else ""
    if m.base == "rip":
        return f"{seg}{_o(insn.rip_ref)}(%rip)"
    disp = m.disp + (rsp_adjust if m.base == "rsp" else 0)
    base = f"%{m.base}" if m.base else ""
    index = f",%{m.index},{m.scale}" if m.index else ""
    if not base and not index:
        return f"{seg}{disp:#x}"
    return f"{seg}{disp}({base}{index})"


def _branch_operand(insn: Insn, rsp_adjust: int = 0) -> str:
    if insn.mem is not None:
        return _mem_operand(insn, rsp_adjust)
    if len(insn.reg_ops) == 1:
        return f"%{insn.reg_ops[0]}"
    raise RewriteError(f"unexpected operands for an indirect branch: {insn}")


class Emitter:
    def __init__(
        self,
        analysis: Analysis,
        layout: Layout,
        annotate: bool = False,
        ldso=None,
        relax: frozenset[int] = frozenset(),
        ffi=None,
        debug_options: bool = False,
        jit=None,
    ):
        for addr in sorted(relax):
            kind = analysis.branches.get(addr)
            if kind not in sites.RELAXABLE:
                what = f"an {kind.value} site" if kind is not None else "not an indirect branch"
                raise RewriteError(f"cannot relax {addr:#x}: {what}; only indirect jumps can be relaxed")
        self.relax = relax
        self.debug_options = debug_options
        self.ffi = ffi  # rewrite.libffi.Libffi when rewriting libffi
        self.jit = jit  # jit.JitModule when rewriting a JIT engine's module (jit/emit.py)
        self.stubs: list[str] = []  # call stubs waiting for a place where flow ends
        self.site_records: list[tuple[int, BranchKind, str]] = []  # (site, kind, routine)
        self.a = analysis
        self.ldso = ldso  # rewrite.ldso.LdsoRuntime when rewriting ld.so or a static program
        if ldso is not None:
            self.sys_hooks = ldso.hooks
        else:
            from bincfi.rewrite.ldso import followed_syscalls

            self.sys_hooks = followed_syscalls(analysis)
        from bincfi.rewrite.ldso import syscall_numbers

        self.clone_sites = {a: nr for a, nr in syscall_numbers(analysis).items() if nr in CLONE_FAMILY}
        self.sys_sites: list[int] = []  # generic-hook `syscall` sites, in address order (the site table)
        self.frames = FramePlan(analysis)  # translated FDEs and LSDAs (rewrite/ehframe.py)
        # libc's `_dl_find_object` (glibc 2.35 and later; docs/cases.md LDR-19): rtld's link
        # map ends at ld.so's link-time `_end`, below the loader copy's code, so ld.so finds no
        # object for a pc there, and libgcc 12 and later look FDEs up only through this
        # function. Its translated entry replaces such a pc with ld.so's base, which is in
        # rtld's map; the loader writes its range into the link page.
        self.dlfo_entry = next(
            (s.value for s in analysis.image.dynamic_symbols if s.name == "_dl_find_object" and s.defined and s.is_function),
            None,
        )
        # M5d's hooks: setjmp, longjmp, contexts, libgcc's eh_return (analysis/anchors.py)
        self.anchors = find_anchors(analysis)
        self.stack_switches = frozenset(self.anchors.switches)
        # rseq critical sections: translated descriptors in the link page (docs/cases.md LDR-25)
        try:
            self.rseq = rseq.plan(analysis)
        except rseq.RseqError as e:
            raise RewriteError(str(e)) from None
        self.rseq_aborts = {s.abort for s in self.rseq.sections} if self.rseq else set()
        self.rseq_ends = {s.end: s.start for s in self.rseq.sections} if self.rseq else {}
        self.gs_writes = [
            i.addr
            for i in analysis.dis.insns
            if i.addr in analysis.reachable
            and (i.mnemonic == "wrgsbase" or (i.mnemonic in ("mov", "lgs") and i.op_str.split(",", 1)[0].strip() == "gs"))
        ]
        if self.gs_writes:
            # %gs holds every thread's shadow stack header (M5d D7)
            raise RewriteError(f"writes %gs at {self.gs_writes[0]:#x}, where binCFI keeps the shadow stack: not supported")
        self.image = analysis.image
        self.dis = analysis.dis
        self.layout = layout
        self.annotate = annotate
        self.pic = self.image.is_position_independent
        self.stats = EmitStats()
        self.out: list[str] = []

    # -- helpers ---------------------------------------------------------------------------

    def _target(self, insn: Insn) -> str:
        t = insn.target
        if t is not None and self.dis.is_boundary(t):
            return _label(t)
        self.stats.bad_direct_targets.append(insn.addr)
        return ".Lbincfi_bad_direct"

    def _unsupported(self, insn: Insn, why: str) -> None:
        if insn.addr in self.a.reachable:
            raise RewriteError(f"{why}: {insn}")
        self.stats.unsupported_unreachable.append(insn.addr)
        self.stats.kinds["ud2"] += 1
        self.out.append("\tud2")

    def _call_with_stub(self, insn: Insn, body: list[str]) -> None:
        """A paired call: `call` the site's stub, which pushes on the shadow stack, sets the
        original return address and then runs `body` (the transfer to the callee).
        The call pushes R', the label right after it, which is the translation of R when the
        next instruction is at R. The flags are dead at a call."""
        a = insn.addr
        self.out.append(f"\tcall .Lk_{a:x}\n.Lr_{a:x}:")
        delta = f"(.Lr_{a:x}-{_o(insn.end)})"  # R' - R: both fixed offsets from the load base
        stub = [f".Lk_{a:x}:", "\tcall __bincfi_ss_push", SUBQ_RSP_IMM32, f"\t.long {delta}"]
        self.stubs += [*stub, *body]

    def _site(self, insn: Insn) -> list[str]:
        """The nop after a lookup call that carries the site for a violation report."""
        return [NOPL_SITE, f"\t.long {insn.addr:#x}"]

    def _lookup_call(self, insn: Insn, kind: BranchKind, routine: str) -> list[str]:
        """The call into a lookup routine, labelled so .bincfi.sites can locate it."""
        self.site_records.append((insn.addr, kind, routine))
        return [f".Ls_{insn.addr:x}:\n\tcall __bincfi_{routine}", *self._site(insn)]

    # -- one instruction -------------------------------------------------------------------

    def _raw(self, insn: Insn) -> None:
        raw = self.image.read(insn.addr, insn.size)
        if self.rseq is not None and insn.addr in self.rseq.refs:
            # the address of an rseq descriptor: its translation's, in the link page
            d, where = self.rseq.refs[insn.addr]
            new = self.layout.data + self.rseq.link_offset(d)
            self.stats.kinds["rseq_descriptor"] += 1
            if where == "rip":
                field_at = insn.disp_offset
                self.out.append(_bytes(raw[:field_at]))
                self.out.append(f"\t.long __bincfi_base+{new:#x}-.-{insn.size - field_at}")
                if insn.size - field_at - 4:
                    self.out.append(_bytes(raw[field_at + 4 :]))
                return
            # position-dependent: an absolute immediate or displacement
            at, n = (insn.imm_offset, insn.imm_size) if where == "imm" else (insn.disp_offset, insn.disp_size)
            if n < 8 and new >= 1 << (8 * n - 1):  # 32-bit fields are sign-extended
                raise RewriteError(f"rseq: the translated descriptor at {new:#x} does not fit the field of {insn}")
            raw = raw[:at] + new.to_bytes(n, "little") + raw[at + n :]
            if insn.rip_ref is None:
                self.out.append(_bytes(raw))
                return
            # an operand of its own is rip-relative: relocated below, with the patched bytes
        if insn.mnemonic in ("ud0", "ud1"):
            # the same trap; librseq's carries the rseq signature in its operand (rewrite/rseq.py)
            self.stats.kinds["ud2"] += 1
            self.out.append("\tud2")
            return
        if insn.rip_ref is None:
            if insn.mnemonic == "mov" and insn.imms == (rseq.RSEQ_SIG,) and insn.mem is None and len(insn.reg_ops) == 1:
                # RSEQ_SIG appears in the executable segment only before abort handlers
                # (rewrite/rseq.py). lea leaves the flags as the mov does.
                reg = insn.reg_ops[0]
                full = reg64(reg)
                self.stats.kinds["rseq_signature"] += 1
                self.out += [f"\tmov ${rseq.RSEQ_SIG - 1:#x}, %{reg}", f"\tlea 1(%{full}), %{reg}"]
                return
            self.out.append(_bytes(raw))
            return
        disp = (insn.rip_ref - insn.end + (1 << 31)) % (1 << 32) - (1 << 31)
        field_at = insn.disp_offset
        if not (0 < field_at <= insn.size - 4 and int.from_bytes(raw[field_at : field_at + 4], "little", signed=True) == disp):
            want = disp.to_bytes(4, "little", signed=True)
            hits = [k for k in range(1, insn.size - 3) if raw[k : k + 4] == want]
            if len(hits) != 1:
                self._unsupported(insn, "cannot locate the RIP-relative displacement")
                return
            field_at = hits[0]
        tail = insn.size - field_at - 4
        self.stats.kinds["riprel"] += 1
        self.out.append(_bytes(raw[:field_at]))
        self.out.append(f"\t.long {_o(insn.rip_ref)}-.-{4 + tail}")
        if tail:
            self.out.append(_bytes(raw[field_at + 4 :]))

    def _direct(self, insn: Insn) -> None:
        # bnd and branch-hint prefixes are dropped. An operand-size prefix would truncate
        # the target to 16 bits (on AMD), unless REX.W follows: the TLS general-dynamic call
        # `data16 data16 rex.W call __tls_get_addr@plt` keeps its padding for the linker's
        # relaxation, and REX.W makes the operand size 64 bits on every implementation.
        raw = self.image.read(insn.addr, insn.size)
        k = 0
        while k < len(raw) and raw[k] in LEGACY_PREFIXES:
            k += 1
        rex_w = k < len(raw) and raw[k] & 0xF8 == 0x48
        if 0x66 in raw[:k] and not rex_w:
            self._unsupported(insn, "16-bit direct branch")
            return
        target = self._target(insn)
        mn = insn.mnemonic
        if insn.flow is Flow.CALL:
            self.stats.kinds["call"] += 1
            self._call_with_stub(insn, [f"\tjmp {target}"])
        elif insn.flow is Flow.JMP:
            if mn != "jmp":
                self._unsupported(insn, "far jump")
                return
            self.stats.kinds["jmp"] += 1
            self.out.append(f"\tjmp {target}")
        elif mn in CONDITIONAL:
            self.stats.kinds["jcc"] += 1
            self.out.append(f"\t{mn} {target}")
        elif mn in LOOP_LIKE:
            # rel8 only: branch to a nearby jmp that can reach anywhere.
            self.stats.kinds["loop"] += 1
            t, n = f".Lt_{insn.addr:x}", f".Ln_{insn.addr:x}"
            self.out.append(f"\t{mn} {t}\n\tjmp {n}\n{t}:\n\tjmp {target}\n{n}:")
        elif mn == "xbegin":
            self.stats.kinds["xbegin"] += 1
            self.out.append(f"\txbegin {target}")
        else:
            self._unsupported(insn, "unknown direct branch")

    def _indirect(self, insn: Insn) -> None:
        kind = self.a.branches.get(insn.addr)
        if insn.mnemonic not in ("call", "jmp") or kind is None or (insn.mem is not None and insn.mem.size != 8):
            self._unsupported(insn, "unsupported indirect branch")
            return
        if self.ffi is not None and insn.rip_ref in self.ffi.mmap_slots:
            # libffi's mmap: mark the request as libffi's (rewrite/libffi.py). The flags
            # argument is an int in %ecx; the flags register is dead at a call or PLT jump.
            self.stats.kinds["ffi_mmap"] += 1
            self.out.append(f"\torl ${MAP_FFI:#x}, %ecx")
        if kind is BranchKind.IC:
            # The operand is read in the stub, after the call pushed R': %rsp is 8 lower.
            self.stats.kinds["icall"] += 1
            m = insn.mem
            if m is not None and m.base == "rsp" and m.index is None and m.segment is None and -IC_PARK < m.disp < 0:
                # The pointer is in the red zone, where the call writes R' and the stub's
                # shadow-stack push spills (the original reads it before pushing). Everything
                # below the return address is dead at a call: park the pointer at F-IC_PARK
                # first, where the stub (%rsp = F-8) reads it. docs/cases.md RW-7.
                k = IC_PARK - 8
                a, fr = insn.addr, self.frames
                self.out += [f"\tlea -{k}(%rsp), %rsp", *fr.save(a), *fr.move(a, k), f"\tpushq {m.disp + k}(%rsp)"]
                self.out += [*fr.move(a, k + 8), f"\tlea {IC_PARK}(%rsp), %rsp", *fr.restore(a)]
                push = f"\tpushq -{k}(%rsp)"
            else:
                push = f"\tpushq {_branch_operand(insn, 8)}"
            # In the stub, a callee's first instructions: CFA = %rsp + 8, + 8 while the
            # target is on the stack (the stubs' FDEs, rewrite/ehframe.py)
            body = [push, "\t.cfi_def_cfa_offset 16", *self._lookup_call(insn, kind, "icall")]
            body += ["\tlea 8(%rsp), %rsp", "\t.cfi_def_cfa_offset 8", "\tjmp *-8(%rsp)"]
            self._call_with_stub(insn, body)
        elif kind is BranchKind.PLT:
            self.stats.kinds["plt"] += 1
            a, fr = insn.addr, self.frames
            self.out += [f"\tpushq {_branch_operand(insn)}", *fr.save(a), *fr.move(a, 8), *self._lookup_call(insn, kind, "plt")]
            self.out += ["\tlea 8(%rsp), %rsp", *fr.restore(a), "\tjmp *-8(%rsp)"]
        elif kind in sites.RELAXABLE:
            routine = sites.RELAXED_ROUTINE if insn.addr in self.relax else sites.DEFAULT_ROUTINE[kind]
            self.stats.kinds[kind.value] += 1
            if insn.addr in self.relax:
                self.stats.kinds["relaxed"] += 1
            a, fr = insn.addr, self.frames
            self.out += ["\tlea -128(%rsp), %rsp", *fr.save(a), *fr.move(a, 128), f"\tpushq {_branch_operand(insn, 128)}"]
            # The routine goes to the target's translation; it does not return here.
            self.out += [*fr.move(a, 136), *self._lookup_call(insn, kind, routine), *fr.restore(a)]
        else:
            self._unsupported(insn, f"indirect branch of kind {kind.value}")

    def _ret(self, insn: Insn) -> None:
        if insn.mnemonic != "ret":
            self._unsupported(insn, f"unsupported return ({insn.mnemonic})")
            return
        self.stats.kinds["ret"] += 1
        a, fr = insn.addr, self.frames
        dead = fr.dead_slots(a)  # slots below %rsp that the call below overwrites (rewrite/ehframe.py)
        if dead:
            self.out += [*fr.save(a), *dead]
        self.out += self._hooks(self.anchors.before.get(a, ()))
        kind = self.anchors.rets.get(a)
        if kind == RET_CTX:
            self.stats.kinds["ret_context"] += 1
        elif kind == RET_JUMP:
            self.stats.kinds["ret_jump"] += 1
        self.out.append(f"\tcall {kind or '__bincfi_ret'}")
        self.out += self._site(insn)
        self._raw(insn)  # the original ret (or ret $n), popping the translated return address
        if dead:
            self.out += fr.restore(a)

    def _hooks(self, hooks) -> list[str]:
        """Calls into M5d's hooks (runtime/lookup.s). They preserve every register and the
        flags, and write only below %rsp, where nothing is live at the places they are made:
        a function's entry or exit, glibc's longjmp's final jump, libgcc's landing-pad switch."""
        for h in hooks:
            self.stats.kinds["ss_hook"] += 1
        return [f"\tcall {h}" for h in hooks]

    def _stack_switch(self, insn: Insn) -> list[str]:
        """Before a `%rsp` load that leaves the stack (analysis/anchors.py D7; docs/cases.md
        SS-14): __bincfi_ss_stack with the value it loads pushed, below the red zone, which
        the function may be using. The hook preserves every register and the flags; the
        operand is read before anything moves: a push computes its address first, and `lea
        N(%reg), %rsp` (never %rsp-based here) is computed in %rax, swapped into its slot. A
        load from memory (`mov (%rsi), %rsp`) is made from that slot, replacing the original:
        memory read once, %rsp gets what the hook followed whatever another thread writes."""
        self.stats.kinds["ss_stack"] += 1
        a, fr = insn.addr, self.frames
        out = ["\tlea -128(%rsp), %rsp", *fr.save(a), *fr.move(a, 128)]
        if insn.mnemonic == "lea":
            out += ["\tpushq %rax", *fr.move(a, 136), f"\tlea {_mem_operand(insn)}, %rax", "\txchg %rax, (%rsp)"]
        elif self._loads_from_slot(insn):
            out += [f"\tpushq {_mem_operand(insn, 128)}", *fr.move(a, 136), f"\tcall {HOOK_STACK}", "\tmov (%rsp), %rsp"]
            return out + fr.restore(a)
        elif insn.mem is not None:
            out += [f"\tpushq {_mem_operand(insn, 128)}", *fr.move(a, 136)]
        else:
            out += [f"\tpushq %{insn.reg_ops[1]}", *fr.move(a, 136)]
        return out + [f"\tcall {HOOK_STACK}", "\tlea 136(%rsp), %rsp", *fr.restore(a)]

    def _loads_from_slot(self, insn: Insn) -> bool:
        """A switch from memory whose load _stack_switch makes: a `mov` with no other hook at
        that instruction (those run between the switch's hook and the original)."""
        return (insn.mnemonic == "mov" and insn.mem is not None
                and insn.addr not in self.anchors.before and insn.addr not in self.anchors.after)

    def _one(self, insn: Insn, nxt: Insn | None) -> None:
        if insn.addr in self.stack_switches:
            self.out += self._stack_switch(insn)
            if self._loads_from_slot(insn):
                return
        if insn.flow is not Flow.RET and insn.addr in self.anchors.before:
            a, fr = insn.addr, self.frames
            dead = fr.dead_slots(a)
            self.out += [*fr.save(a), *dead] if dead else []
            self.out += self._hooks(self.anchors.before[a])
            self.out += fr.restore(a) if dead else []
        self._one_insn(insn, nxt)
        if insn.addr in self.anchors.after:
            self.out += self._hooks(self.anchors.after[insn.addr])

    def _one_insn(self, insn: Insn, nxt: Insn | None) -> None:
        if insn.mnemonic == ".byte":
            # A prefix split off the next instruction (disasm.insn.prefix_insn): keep it
            # adjacent, unless that instruction is a branch we replace.
            if nxt is not None and nxt.addr == insn.end and nxt.flow in (Flow.NONE, Flow.SYSCALL, Flow.HALT):
                self.stats.kinds["prefix"] += 1
                self.out.append(_bytes(self.image.read(insn.addr, insn.size)))
            else:
                self.stats.kinds["prefix_dropped"] += 1
            return
        if insn.flow is Flow.RET:
            self._ret(insn)
        elif insn.flow in (Flow.CALL, Flow.JMP, Flow.JCC):
            if insn.indirect:
                self._indirect(insn)
            else:
                self._direct(insn)
        elif insn.addr in self.clone_sites:
            # clone, vfork, clone3: the child may start on a new stack at the next
            # instruction, so the system call stays at the site (lookup.s BINCFI_CLONE).
            self.stats.kinds["syscall_clone"] += 1
            a, fr = insn.addr, self.frames
            # %rsp moves by 128 around its calls, and by 136 on the child's path (rows for
            # them: rewrite/ehframe.py)
            cfi = [";".join(x).replace("\t", " ") for x in (fr.save(a) + fr.move(a, 128), fr.move(a, 136), fr.restore(a))]
            self.out.append("\tBINCFI_CLONE " + ", ".join(f'"{c}"' for c in cfi))
        elif insn.addr in self.sys_hooks:
            # A hooked system call (rewrite/ldso.py): the hook makes the system call. It is
            # called below the red zone, which the function around the site may be using.
            self.stats.kinds["syscall_hook"] += 1
            hook = self.sys_hooks[insn.addr]
            a = insn.addr
            fr = self.frames
            self.out += ["\tlea -128(%rsp), %rsp", *fr.save(a), *fr.move(a, 128), f"\tcall {hook}"]
            if hook == GENERIC_HOOK:
                # rt.c shows a call the generic hook makes as made here (the site table)
                self.sys_sites.append(a)
                self.out += [f".Lsysr_{a:x}:", "\tlea 128(%rsp), %rsp", *fr.restore(a), f".Lsysn_{a:x}:"]
            else:
                self.out += ["\tlea 128(%rsp), %rsp", *fr.restore(a)]
        else:
            if insn.rip_ref is None:
                self.stats.kinds["copy"] += 1
            self._raw(insn)

    # -- module ----------------------------------------------------------------------------

    def _flush_stubs(self) -> None:
        """The queued call stubs, with an FDE of their own: they run as the callee's first
        instructions (CFA = %rsp + 8, the return address at CFA - 8: R' until the stub sets
        R). They are placed only between translated FDEs (rewrite/ehframe.py)."""
        if self.stubs:
            self.out += ["\t.cfi_startproc", *self.stubs, "\t.cfi_endproc"]
            self.stubs = []

    def _translation(self) -> None:
        insns = self.dis.insns
        out = self.out
        frames = self.frames
        for k, insn in enumerate(insns):
            nxt = insns[k + 1] if k + 1 < len(insns) else None
            if self.annotate:
                out.append(f"# {insn}")
            if self.stubs and frames.run_starting(insn.addr) is not None:
                # Stubs left by code without unwind information that runs into this
                # function: placed before it, jumped over.
                out.append(f"\tjmp {_label(insn.addr)}")
                self._flush_stubs()
            if insn.addr in self.rseq_aborts:
                # rseq: the kernel checks for the signature before abort_ip (rewrite/rseq.py)
                out += ["\t.byte 0xeb, 0x04", f"\t.long {rseq.RSEQ_SIG:#x}"]
            out.append(f"{_label(insn.addr)}:")
            out += frames.lines.get(insn.addr, ())
            if insn.addr == self.dlfo_entry:
                # the flags are dead at a call
                out += [
                    "\tcmp __bincfi_link_rtld_lo(%rip), %rdi",
                    "\tjb .Lbincfi_dlfo",
                    "\tcmp __bincfi_link_rtld_hi(%rip), %rdi",
                    "\tjae .Lbincfi_dlfo",
                    "\tmov __bincfi_link_rtld_base(%rip), %rdi",
                    ".Lbincfi_dlfo:",
                ]
            self._one(insn, nxt)
            if insn.end in self.rseq_ends and self.rseq_ends[insn.end] <= insn.addr:
                out.append(f"__bincfi_rseq_end_{self.rseq_ends[insn.end]:x}:")
            falls = insn.flow in (Flow.NONE, Flow.JCC, Flow.SYSCALL, Flow.CALL) or insn.mnemonic == ".byte"
            if falls and (nxt is None or nxt.addr != insn.end):
                # The original runs into data or off the end of the section here (after a
                # call: returns there). The translation jumps to that original address,
                # which is not executable: SIGSEGV there.
                self.stats.fallthrough_into_data.append(insn.addr)
                out.append(f"\tjmp {_o(insn.end)}")
                falls = False
            run = frames.ends(insn.addr)
            if run is not None:
                # The end of a translated FDE: the stubs queued in it follow it
                if falls:
                    out.append(f"\tjmp {_label(nxt.addr)}")
                out += [f"{run.end_label}:", "\t.cfi_endproc"]
                self._flush_stubs()
            elif not falls and insn.mnemonic != ".byte" and frames.run_of(insn.addr) is None:
                if self.rseq is None or insn.addr not in self.rseq.inside:  # nothing inside a section
                    self._flush_stubs()
        self._flush_stubs()
        out += frames.lsda_lines
        self.stats.instructions = len(insns)

    def _table(self, name: str, table: HashTable) -> None:
        out = self.out
        out.append(f"\t.balign 64\n{name}:")
        empty = 0
        for key in table.slots:
            if not key:
                empty += 1
                continue
            if empty:
                out.append(f"\t.zero {8 * empty}")
                empty = 0
            out.append(f"\t.long {key:#x}, {_label(key)}-__bincfi_base")
        if empty:
            out.append(f"\t.zero {8 * empty}")

    def _landing_pads(self) -> list[tuple[int, int, int]]:
        """The call sites with a landing pad, from the LSDAs (analysis/eh.py), module offsets,
        sorted: the runtime pops a throw's discarded frames up to the call site the landing
        pad belongs to (rt.c ss_eh_return; docs/compat.md P9)."""
        sites = {(c.start, c.end, c.landing_pad) for c in self.a.eh.call_sites if c.landing_pad is not None and c.end > c.start}
        return sorted(sites)

    def _ffi_entries(self) -> list[str]:
        if self.ffi is not None and self.ffi.carry:
            return [f"{self.ffi.entries[0]:#x}", ".Lbincfi_ffi_stc-__bincfi_base", ".Lbincfi_ffi_clc-__bincfi_base"]
        entries = list(self.ffi.entries) if self.ffi is not None else []
        return [f"{e:#x}" for e in entries + [0] * (MAX_FFI_ENTRIES - len(entries))]

    def _flags(self) -> int:
        flags = FLAG_PIC if self.pic else 0
        if self.ldso is not None and self.ldso.static:
            flags |= FLAG_STATIC
        if self.ffi is not None:
            flags |= FLAG_FFI | (FLAG_FFI_CARRY if self.ffi.carry else 0)
        if self.debug_options:
            flags |= FLAG_DEBUG
        return flags

    def _header(self, ret_table: HashTable, call_table: HashTable) -> None:
        image = self.image
        # A module may have no code at all (openSUSE's libicudata: data only): an empty range
        lo = min((r.start for r in image.code_ranges), default=0)
        hi = max((r.end for r in image.code_ranges), default=0)
        bid = bytes.fromhex(image.build_id or "")[:31]
        rel = "-__bincfi_base"
        self.out += [
            "__bincfi_header:",
            '\t.ascii "BINCFI\\0\\0"',
            f"\t.long {FORMAT}, {self._flags()}",
            f"\t.long __bincfi_mtt_ret{rel}, {ret_table.log2}",
            f"\t.long __bincfi_mtt_call{rel}, {call_table.log2}",
            f"\t.long {lo:#x}, {hi:#x}",
            f"\t.long {self.layout.data:#x}, __bincfi_span",
            f"\t.long __bincfi_ret{rel}, __bincfi_plt{rel}, __bincfi_icall{rel}, __bincfi_ij{rel}",
            f"\t.long {self.layout.data:#x}, {self.layout.data_size:#x}",
            f"\t.long __bincfi_tail{rel}, __bincfi_jtab{rel}, {len(self.relax)}",
            "\t.long " + ", ".join(self._ffi_entries()),
            "\t.org __bincfi_header+96",
            f"\t.byte {len(bid)}" + "".join(f", {b:#04x}" for b in bid),
            "\t.org __bincfi_header+128",
            "\t.long __bincfi_systab-__bincfi_base, __bincfi_systab_end-__bincfi_systab",
            "\t.long __bincfi_lptab-__bincfi_base, __bincfi_lptab_end-__bincfi_lptab",
            f"\t.org __bincfi_header+{jit_emit.HEADER_JIT}",
            *jit_emit.header(self.jit),
            f"\t.org __bincfi_header+{HEADER_SIZE}",
        ]

    def emit(self) -> EmittedModule:
        targets = self.a.targets
        ret_keys = [a for a, c in targets.classes.items() if c & RET_CLASS]
        call_keys = [a for a, c in targets.classes.items() if c & CALL_CLASS]
        ret_table, call_table = build_table(ret_keys), build_table(call_keys)
        out = self.out
        out += [
            "\t.text",
            "__bincfi_seg:",
            f"\t.set __bincfi_base, __bincfi_seg-{self.layout.code:#x}",
            f"\t.set __bincfi_link_ret, __bincfi_base+{self.layout.data:#x}",
            f"\t.set __bincfi_link_call, __bincfi_base+{self.layout.data + 8:#x}",
            f"\t.set __bincfi_link_ijmp, __bincfi_base+{self.layout.data + 16:#x}",
            f"\t.set __bincfi_link_warned, __bincfi_base+{self.layout.data + 24:#x}",
            f"\t.set __bincfi_link_sys, __bincfi_base+{self.layout.data + 32:#x}",
            f"\t.set __bincfi_link_jcall, __bincfi_base+{self.layout.data + 40:#x}",
            f"\t.set __bincfi_link_child, __bincfi_base+{self.layout.data + 48:#x}",
            f"\t.set __bincfi_link_rtld_lo, __bincfi_base+{self.layout.data + 56:#x}",
            f"\t.set __bincfi_link_rtld_hi, __bincfi_base+{self.layout.data + 64:#x}",
            f"\t.set __bincfi_link_rtld_base, __bincfi_base+{self.layout.data + 72:#x}",
            f"\t.set __bincfi_link_ss, __bincfi_base+{self.layout.data + 80:#x}",
            f"\t.set __bincfi_link_jijmp, __bincfi_base+{self.layout.data + 88:#x}",
            f"\t.set __bincfi_ret_shift, {ret_table.shift}",
            f"\t.set __bincfi_ret_mask, {ret_table.mask}",
            f"\t.set __bincfi_call_shift, {call_table.shift}",
            f"\t.set __bincfi_call_mask, {call_table.mask}",
            *jit_emit.defs(self.jit),
        ]
        self._header(ret_table, call_table)
        out += jit_emit.runtime(self.jit)  # runtime/jit.s, before lookup.s, which uses its macros
        out.append(importlib.resources.files("bincfi.runtime").joinpath("lookup.s").read_text())
        if self.ldso is not None:
            out += [
                f"\t.set __bincfi_rt_state, __bincfi_base+{self.ldso.state:#x}",
                f"\t.set __bincfi_rt_entry, {_label(self.image.entry)}",
                f"\t.set __bincfi_rt_orig_entry, {_o(self.image.entry)}",
                self.ldso.source,
            ]
        out.append(".Lbincfi_bad_direct:\n\tud2")
        if self.ffi is not None and self.ffi.carry:
            # libffi before 3.3: the closure entry with the carry flag its trampoline sets
            # (rewrite/libffi.py; rt.c ffi_target)
            entry = _label(self.ffi.entries[0])
            out += ["\t.cfi_startproc", f".Lbincfi_ffi_stc:\n\tstc\n\tjmp {entry}", f".Lbincfi_ffi_clc:\n\tclc\n\tjmp {entry}", "\t.cfi_endproc"]
        out += jit_emit.gates(self.jit, _label, NOPL_SITE)  # a JIT engine module's gate stubs
        self._translation()
        self._table("__bincfi_mtt_ret", ret_table)
        self._table("__bincfi_mtt_call", call_table)
        out += ["\t.balign 8", "__bincfi_systab:"]
        out += [
            f"\t.long {a:#x}, {_label(a)}-__bincfi_base, .Lsysr_{a:x}-__bincfi_base, .Lsysn_{a:x}-__bincfi_base"
            for a in self.sys_sites
        ]
        out += ["__bincfi_systab_end:", "\t.balign 4", "__bincfi_lptab:"]
        out += [f"\t.long {s:#x}, {e:#x}, {p:#x}" for s, e, p in self._landing_pads()]
        out.append("__bincfi_lptab_end:")
        out += jit_emit.tables(self.jit)  # a JIT engine module's JIT record
        out += [
            "\t.balign 16",
            "__bincfi_end:",
            "\t.set __bincfi_span, __bincfi_end-__bincfi_base",
            '\t.section .bincfi.map,"",@progbits',
        ]
        out += [f"\t.long {i.addr:#x}, {_label(i.addr)}-__bincfi_base" for i in self.dis.insns]
        out.append(f'\t.section {sites.SECTION},"",@progbits')
        out += sites.header_lines(len(self.site_records))
        evidence = self.a.jump_evidence
        for addr, kind, routine in sorted(self.site_records, key=lambda r: r[0]):
            out += sites.record(addr, f".Ls_{addr:x}-__bincfi_base", kind, routine, evidence.get(addr, 0), addr in self.relax)
        out.append("")
        return EmittedModule("\n".join(out), self.layout, ret_table, call_table, self.stats, self.frames, self.rseq, self.anchors)


def emit_module(
    analysis: Analysis,
    layout: Layout | None = None,
    annotate: bool = False,
    ldso=None,
    relax: frozenset[int] = frozenset(),
    ffi=None,
    debug_options: bool = False,
    jit=None,
) -> EmittedModule:
    return Emitter(analysis, layout or plan_layout(analysis), annotate, ldso, relax, ffi, debug_options, jit).emit()

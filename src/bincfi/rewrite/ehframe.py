# SPDX-License-Identifier: BSD-2-Clause
"""Unwind tables for the translated code (docs/syscalls.md §0, F; docs/cases.md LDR-17).

The kernel saves a translated address in a signal frame, and a handler sees it as it is.
For unwinders (libgcc, backtrace(), the nongnu libunwind) to go through that frame, every
original FDE gets a translated copy that covers the translations of its range:

  - the same CFA program, its advances moved to the translated labels of the same original
    instructions. The emitter writes it as gas `.cfi_*` directives (rewrite/emit.py): the
    original instructions as `.cfi_escape` bytes, unchanged; gas encodes the advances. Each
    instruction's translation starts and ends with the original state at that instruction,
    so the original rows hold at those labels;
  - sequences the translation inserts that move %rsp (lookups below the red zone, hooked
    system calls) describe that move with rows of their own, between DW_CFA_remember_state
    and DW_CFA_restore_state;
  - a CFA expression that reads %rip (the lazy PLT's) is evaluated for each instruction and
    written as `CFA = %rsp + k`;
  - call stubs, which run as the callee's first instructions, are placed between functions
    with FDEs of their own (rewrite/emit.py), and binCFI's own routines carry hand-written
    CFI (runtime/lookup.s, runtime/ldso/rt.s; rt.c is compiled with unwind tables).

An LSDA is translated with its function: call-site ranges at the translated labels, landing
pads unchanged (an explicit LPStart, the original one), so libgcc installs the original
landing pads, whose transfer the lookup routines check as before. The action, type and
exception-specification tables are copied; pc-relative type entries are re-encoded.

The copy's PT_GNU_EH_FRAME points at a new .eh_frame_hdr whose table lists every FDE: the
original ones (return addresses above frame 0 are original) and the new ones. libgcc finds
it through `_dl_find_object` (glibc 2.35 and later) and `dl_iterate_phdr` alike.

After assembly, `verify` decodes every translated FDE and compares its rows at each
instruction's translation with the original rows at the instruction. An FDE that differs is
left out of the table (unwinding stops there, as before), and the rewrite reports it.
"""

from __future__ import annotations

import bisect
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Callable

from bincfi.analysis.module import Analysis
from bincfi.disasm import Flow

OMIT = 0xFF
PCREL = 0x10
INDIRECT = 0x80
PCREL_SDATA4 = 0x1B
DATAREL_SDATA4 = 0x3B
UDATA4 = 0x03
ULEB128 = 0x01
RSP, RIP = 7, 16
# The CIE initial instructions gas writes for a plain `.cfi_startproc` on x86-64:
# DW_CFA_def_cfa %rsp+8, DW_CFA_offset %rip at CFA-8.
GAS_INITIAL = bytes([0x0C, 0x07, 0x08, 0x90, 0x01])
ADV = -1  # a decoded advance (DW_CFA_advance_loc*), args = (delta,)


class Unsupported(Exception):
    """An FDE (or CIE, or LSDA) binCFI does not translate: no translated FDE for it."""


def _o(addr: int) -> str:
    if addr >= 1 << 63:
        return f"(__bincfi_base-{(1 << 64) - addr:#x})"
    return f"(__bincfi_base+{addr:#x})"


def _label(addr: int) -> str:
    return f".Lo_{addr:x}"


def _uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _sleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if (v == 0 and not b & 0x40) or (v == -1 and b & 0x40):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def _escape(raw: bytes) -> str:
    return "\t.cfi_escape " + ",".join(f"{b:#x}" for b in raw)


# -- reading ----------------------------------------------------------------------------------


class _Cursor:
    def __init__(self, read: Callable[[int, int], bytes], addr: int):
        self.read = read
        self.addr = addr

    def take(self, n: int) -> bytes:
        b = self.read(self.addr, n)
        if len(b) != n:
            raise Unsupported(f"read past the end at {self.addr:#x}")
        self.addr += n
        return b

    def u8(self) -> int:
        return self.take(1)[0]

    def fixed(self, fmt: str) -> int:
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))[0]

    def uleb(self) -> int:
        result = shift = 0
        while True:
            b = self.u8()
            result |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                return result

    def sleb(self) -> int:
        result = shift = 0
        while True:
            b = self.u8()
            result |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                return result - (1 << shift) if b & 0x40 else result

    def raw(self, enc: int) -> int:
        """A DW_EH_PE value's raw field (format only)."""
        fmt = enc & 0x0F
        if fmt == 0x00:
            return self.fixed("<Q")
        if fmt == 0x01:
            return self.uleb()
        if fmt == 0x09:
            return self.sleb()
        sizes = {0x02: "<H", 0x03: "<I", 0x04: "<Q", 0x0A: "<h", 0x0B: "<i", 0x0C: "<q"}
        if fmt not in sizes:
            raise Unsupported(f"pointer encoding {enc:#x}")
        return self.fixed(sizes[fmt])

    def pointer(self, enc: int) -> int:
        """A DW_EH_PE value: absolute, or pc-relative (a raw 0 stays 0, as in libgcc). The
        indirect bit is left to the caller: the value is then the slot's address."""
        if enc == OMIT:
            raise Unsupported("omitted value read")
        here = self.addr
        v = self.raw(enc)
        app = enc & 0x70
        if app == PCREL:
            return (v + here) & (2**64 - 1) if v else 0
        if app != 0:
            raise Unsupported(f"pointer application {enc:#x}")
        return v


@dataclass
class Cie:
    addr: int
    version: int
    aug: bytes
    caf: int
    daf: int
    ra: int
    personality: tuple[int, int] | None  # (encoding, value: the routine, or the slot if indirect)
    lsda_enc: int
    fde_enc: int
    signal: bool
    initial: bytes
    unsupported: str | None = None


@dataclass
class Fde:
    addr: int
    cie: Cie
    start: int
    end: int
    lsda: int | None
    program: bytes


def _parse_cie(read, addr: int) -> Cie:
    c = _Cursor(read, addr)
    length = c.fixed("<I")
    if length == 0xFFFFFFFF:
        length = c.fixed("<Q")
    end = c.addr + length
    c.fixed("<I")  # CIE id
    version = c.u8()
    aug = bytearray()
    while (b := c.u8()) != 0:
        aug.append(b)
    aug = bytes(aug)
    cie = Cie(addr, version, aug, 1, -8, RIP, None, OMIT, 0, False, b"")
    if aug.startswith(b"eh"):
        cie.unsupported = "augmentation eh"
        return cie
    cie.caf = c.uleb()
    cie.daf = c.sleb()
    cie.ra = c.u8() if version == 1 else c.uleb()
    if aug.startswith(b"z"):
        alen = c.uleb()
        aend = c.addr + alen
        for ch in aug[1:]:
            if ch == ord("P"):
                enc = c.u8()
                cie.personality = (enc, c.pointer(enc & ~INDIRECT))
            elif ch == ord("L"):
                cie.lsda_enc = c.u8()
            elif ch == ord("R"):
                cie.fde_enc = c.u8()
            elif ch == ord("S"):
                cie.signal = True
            elif ch != ord("B"):
                cie.unsupported = f"augmentation {aug.decode(errors='replace')}"
                break
        c.addr = aend
    elif aug:
        cie.unsupported = f"augmentation {aug.decode(errors='replace')}"
    cie.initial = c.take(end - c.addr)
    return cie


def parse_eh_frame(read: Callable[[int, int], bytes], start: int, end: int) -> list[Fde]:
    """Every FDE of the .eh_frame at [start, end), in file order, with its CIE."""
    cies: dict[int, Cie] = {}
    fdes: list[Fde] = []
    pos = start
    while pos + 4 <= end:
        c = _Cursor(read, pos)
        length = c.fixed("<I")
        if length == 0:
            break  # the terminator
        if length == 0xFFFFFFFF:
            length = c.fixed("<Q")
        nxt = c.addr + length
        id_at = c.addr
        cid = c.fixed("<I")
        if cid != 0:
            cie_addr = id_at - cid
            cie = cies.get(cie_addr)
            if cie is None:
                cie = cies[cie_addr] = _parse_cie(read, cie_addr)
            if cie.unsupported is None:
                f_start = c.pointer(cie.fde_enc)
                f_range = c.raw(cie.fde_enc & 0x0F)
                lsda = None
                if cie.aug.startswith(b"z"):
                    alen = c.uleb()
                    aend = c.addr + alen
                    if cie.lsda_enc != OMIT:
                        lsda = c.pointer(cie.lsda_enc) or None
                    c.addr = aend
                fdes.append(Fde(pos, cie, f_start, f_start + f_range, lsda, c.take(nxt - c.addr)))
            else:
                fdes.append(Fde(pos, cie, 0, 0, None, b""))
        pos = nxt
    return fdes


# -- CFA programs -------------------------------------------------------------------------------


@dataclass(frozen=True)
class Op:
    code: int  # DW_CFA_* (0x80|r and 0xc0|r normalized to 0x05 and 0x06), or ADV
    args: tuple
    raw: bytes


def decode_program(program: bytes, caf: int) -> list[Op]:
    ops: list[Op] = []
    c = _Cursor(lambda a, n: program[a : a + n], 0)
    while c.addr < len(program):
        at = c.addr
        b = c.u8()
        hi = b & 0xC0
        if hi == 0x40:
            ops.append(Op(ADV, ((b & 0x3F) * caf,), b""))
            continue
        if hi == 0x80:
            ops.append(Op(0x05, (b & 0x3F, c.uleb()), program[at : c.addr]))
            continue
        if hi == 0xC0:
            ops.append(Op(0x06, (b & 0x3F,), program[at : c.addr]))
            continue
        if b == 0x00:
            continue  # DW_CFA_nop
        if b == 0x02:
            ops.append(Op(ADV, (c.u8() * caf,), b""))
            continue
        if b == 0x03:
            ops.append(Op(ADV, (c.fixed("<H") * caf,), b""))
            continue
        if b == 0x04:
            ops.append(Op(ADV, (c.fixed("<I") * caf,), b""))
            continue
        if b in (0x05, 0x09, 0x0C, 0x14, 0x2F):
            args = (c.uleb(), c.uleb())
        elif b in (0x06, 0x07, 0x08, 0x0D, 0x0E, 0x2E):
            args = (c.uleb(),)
        elif b in (0x0A, 0x0B):
            args = ()
        elif b == 0x0F:
            n = c.uleb()
            args = (c.take(n),)
        elif b in (0x10, 0x16):
            r = c.uleb()
            n = c.uleb()
            args = (r, c.take(n))
        elif b in (0x11, 0x12, 0x15):
            args = (c.uleb(), c.sleb())
        elif b == 0x13:
            args = (c.sleb(),)
        else:
            raise Unsupported(f"CFA instruction {b:#x}")  # DW_CFA_set_loc among them
        ops.append(Op(b, args, program[at : c.addr]))
    return ops


class Machine:
    """The unwind row a CFA program defines, as libgcc reads it: the CFA (a register and an
    offset, or an expression; DW_CFA_def_cfa_offset keeps the register, and the offset
    survives an expression), the register rules, and the GNU argument size. remember/restore
    state include the CFA, as in libgcc."""

    def __init__(self, daf: int):
        self.daf = daf
        self.how, self.reg, self.off, self.expr = "reg", RSP, 0, b""
        self.regs: dict[int, tuple] = {}
        self.args_size = 0
        self.stack: list[tuple] = []
        self.initial: dict[int, tuple] = {}

    def copy(self) -> Machine:
        m = Machine(self.daf)
        m.how, m.reg, m.off, m.expr = self.how, self.reg, self.off, self.expr
        m.regs = dict(self.regs)
        m.args_size = self.args_size
        m.stack = list(self.stack)
        m.initial = self.initial
        return m

    def set_initial(self) -> None:
        self.initial = dict(self.regs)

    @property
    def cfa(self) -> tuple:
        return ("reg", self.reg, self.off) if self.how == "reg" else ("expr", self.expr)

    def snapshot(self) -> tuple:
        return (self.cfa, tuple(sorted(self.regs.items())), self.args_size)

    def apply(self, op: Op) -> None:
        c, a, d = op.code, op.args, self.daf
        if c == 0x05:
            self.regs[a[0]] = ("offset", a[1] * d)
        elif c == 0x11:
            self.regs[a[0]] = ("offset", a[1] * d)
        elif c == 0x2F:
            self.regs[a[0]] = ("offset", -a[1] * d)
        elif c == 0x14:
            self.regs[a[0]] = ("val_offset", a[1] * d)
        elif c == 0x15:
            self.regs[a[0]] = ("val_offset", a[1] * d)
        elif c == 0x06:
            if a[0] in self.initial:
                self.regs[a[0]] = self.initial[a[0]]
            else:
                self.regs.pop(a[0], None)
        elif c == 0x07:
            self.regs[a[0]] = ("undefined",)
        elif c == 0x08:
            self.regs[a[0]] = ("same",)
        elif c == 0x09:
            self.regs[a[0]] = ("register", a[1])
        elif c == 0x0A:
            self.stack.append((self.how, self.reg, self.off, self.expr, dict(self.regs)))
        elif c == 0x0B:
            if not self.stack:
                raise Unsupported("DW_CFA_restore_state without a saved state")
            self.how, self.reg, self.off, self.expr, self.regs = self.stack.pop()
        elif c == 0x0C:
            self.how, self.reg, self.off = "reg", a[0], a[1]
        elif c == 0x12:
            self.how, self.reg, self.off = "reg", a[0], a[1] * d
        elif c == 0x0D:
            self.how, self.reg = "reg", a[0]
        elif c == 0x0E:
            self.off = a[0]
        elif c == 0x13:
            self.off = a[0] * d
        elif c == 0x0F:
            self.how, self.expr = "expr", a[0]
        elif c == 0x10:
            self.regs[a[0]] = ("expr", a[1])
        elif c == 0x16:
            self.regs[a[0]] = ("val_expr", a[1])
        elif c == 0x2E:
            self.args_size = a[0]
        else:
            raise Unsupported(f"CFA instruction {c:#x}")


def rows(cie: Cie, start: int, program: bytes) -> list[tuple[int, tuple]]:
    """(address, row) at the FDE's start and after each advance."""
    m = Machine(cie.daf)
    for op in decode_program(cie.initial, cie.caf):
        m.apply(op)
    m.set_initial()
    out: list[tuple[int, tuple]] = []
    loc = start
    for op in decode_program(program, cie.caf):
        if op.code == ADV:
            out.append((loc, m.snapshot()))
            loc += op.args[0]
        else:
            m.apply(op)
    out.append((loc, m.snapshot()))
    # Several rows at one address: the last one holds there.
    dedup: list[tuple[int, tuple]] = []
    for loc, row in out:
        if dedup and dedup[-1][0] == loc:
            dedup[-1] = (loc, row)
        else:
            dedup.append((loc, row))
    return dedup


# -- DWARF expressions ------------------------------------------------------------------------

_OP_ARGS = {0x03: "Q", 0x08: "B", 0x09: "b", 0x0A: "H", 0x0B: "h", 0x0C: "I", 0x0D: "i", 0x0E: "Q", 0x0F: "q"}
_OP_ARGS.update({0x10: "u", 0x11: "s", 0x15: "B", 0x23: "u", 0x28: "h", 0x2F: "h", 0x90: "u", 0x91: "s", 0x92: "us"})
_OP_ARGS.update({0x94: "B"})
_OP_ARGS.update({op: "s" for op in range(0x70, 0x90)})


def _expr_ops(block: bytes) -> list[tuple[int, tuple, int, int]]:
    """(opcode, operands, offset, end offset) of each operation."""
    c = _Cursor(lambda a, n: block[a : a + n], 0)
    out = []
    while c.addr < len(block):
        at = c.addr
        op = c.u8()
        args = []
        for k in _OP_ARGS.get(op, ""):
            if k == "u":
                args.append(c.uleb())
            elif k == "s":
                args.append(c.sleb())
            else:
                args.append(c.fixed("<" + k))
        if op not in _OP_ARGS and not (0x30 <= op <= 0x6F or op in (0x06, 0x12, 0x13, 0x14, 0x16, 0x17, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x24, 0x25, 0x26, 0x27, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x96, 0x9C)):
            raise Unsupported(f"DWARF expression operation {op:#x}")
        out.append((op, tuple(args), at, c.addr))
    return out


def _reads(block: bytes, reg: int) -> bool:
    for op, args, _, _ in _expr_ops(block):
        if op in (0x50 + reg, 0x70 + reg) or (op in (0x90, 0x92) and args[0] == reg):
            return True
    return False


def reads_rip(block: bytes) -> bool:
    return _reads(block, RIP)


def reads_rsp(block: bytes) -> bool:
    return _reads(block, RSP)


def rsp_offset(block: bytes, rip: int) -> int | None:
    """k if the expression computes %rsp + k with %rip = `rip` (the lazy PLT's CFA), else None.
    Values are linear forms (coefficient of %rsp, constant)."""
    stack: list[tuple[int, int]] = []
    mask = 2**64 - 1
    try:
        for op, args, _, _ in _expr_ops(block):
            if 0x30 <= op <= 0x4F:
                stack.append((0, op - 0x30))
            elif op in (0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11):
                stack.append((0, args[0]))
            elif op == 0x70 + RSP:
                stack.append((1, args[0]))
            elif op == 0x70 + RIP:
                stack.append((0, rip + args[0]))
            elif op == 0x23:
                c, k = stack.pop()
                stack.append((c, k + args[0]))
            elif op in (0x22, 0x1C):
                (c2, k2), (c1, k1) = stack.pop(), stack.pop()
                stack.append((c1 + c2, k1 + k2) if op == 0x22 else (c1 - c2, k1 - k2))
            elif op in (0x1A, 0x21, 0x27, 0x24, 0x25, 0x1E, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E):
                (c2, k2), (c1, k1) = stack.pop(), stack.pop()
                if c1 or c2:
                    return None
                x, y = k1 & mask, k2 & mask
                r = {
                    0x1A: x & y, 0x21: x | y, 0x27: x ^ y, 0x24: (x << y) & mask, 0x25: x >> y, 0x1E: (x * y) & mask,
                    0x29: int(x == y), 0x2A: int(x >= y), 0x2B: int(x > y), 0x2C: int(x <= y), 0x2D: int(x < y),
                    0x2E: int(x != y),
                }[op]
                stack.append((0, r))
            elif op == 0x12:
                stack.append(stack[-1])
            elif op == 0x16:
                stack[-1], stack[-2] = stack[-2], stack[-1]
            elif op == 0x96:
                pass
            else:
                return None
    except (IndexError, Unsupported):
        return None
    if len(stack) != 1 or stack[0][0] != 1:
        return None
    k = stack[0][1] & mask
    return k - (1 << 64) if k >> 63 else k


def adjust_rsp(block: bytes, delta: int) -> bytes | None:
    """The expression with every %rsp read moved by `delta` bytes (the stack pointer is
    `delta` lower), or None if a branch makes re-encoding unsafe."""
    ops = _expr_ops(block)
    out = bytearray()
    for op, args, at, end in ops:
        if op == 0x70 + RSP:
            out += bytes([op]) + _sleb(args[0] + delta)
        elif op == 0x92 and args[0] == RSP:
            out += bytes([op]) + _uleb(RSP) + _sleb(args[1] + delta)
        elif op == 0x50 + RSP or (op == 0x90 and args[0] == RSP):
            return None
        else:
            out += block[at:end]
    if len(out) != len(block) and any(op in (0x28, 0x2F) for op, _, _, _ in ops):
        return None
    return bytes(out)


# -- the plan -----------------------------------------------------------------------------------


def _dead_regs(cfa: tuple, regs) -> list[int]:
    """The registers FramePlan.dead_slots marks "same value" at a `ret` whose row is `cfa`
    and `regs`: saved in a slot below %rsp."""
    if cfa[0] != "reg" or cfa[1] != RSP:
        return []
    return [reg for reg, rule in sorted(regs) if reg != RIP and rule[0] == "offset" and cfa[2] + rule[1] < 0]


@dataclass
class Run:
    """The translated copy of one FDE: its owned instructions, consecutive in the
    translation."""

    fde: Fde
    first: int  # address of the first instruction
    last: int  # address of the last instruction
    states: list[tuple[int, Machine]] = field(default_factory=list)  # translated rows, by instruction

    @property
    def end_label(self) -> str:
        return f".Lfe_{self.first:x}"


def _cie_lines(cie: Cie) -> tuple[list[str], bool]:
    """`.cfi_startproc` and the directives that make gas's CIE hold the original initial
    instructions, and whether all of them could be written as directives (gas stops taking
    instructions into its CIE at the first escape, which matters for DW_CFA_restore)."""
    if cie.unsupported:
        raise Unsupported(cie.unsupported)
    if cie.caf != 1 or cie.daf != -8:
        raise Unsupported(f"CIE alignment factors {cie.caf}, {cie.daf}")
    lines: list[str] = []
    complete = True
    if cie.initial.rstrip(b"\0") == GAS_INITIAL:
        lines.append("\t.cfi_startproc")
    else:
        lines.append("\t.cfi_startproc simple")
        for op in decode_program(cie.initial, cie.caf):
            c, a = op.code, op.args
            if c == ADV:
                raise Unsupported("advance in a CIE")
            if c == 0x0C:
                lines.append(f"\t.cfi_def_cfa {a[0]}, {a[1]}")
            elif c == 0x12:
                lines.append(f"\t.cfi_def_cfa {a[0]}, {a[1] * cie.daf}")
            elif c == 0x0D:
                lines.append(f"\t.cfi_def_cfa_register {a[0]}")
            elif c == 0x0E:
                lines.append(f"\t.cfi_def_cfa_offset {a[0]}")
            elif c in (0x05, 0x11):
                lines.append(f"\t.cfi_offset {a[0]}, {a[1] * cie.daf}")
            elif c == 0x07:
                lines.append(f"\t.cfi_undefined {a[0]}")
            elif c == 0x08:
                lines.append(f"\t.cfi_same_value {a[0]}")
            elif c == 0x09:
                lines.append(f"\t.cfi_register {a[0]}, {a[1]}")
            else:
                lines.append(_escape(op.raw))
                complete = False
    if cie.ra != RIP:
        lines.append(f"\t.cfi_return_column {cie.ra}")
    if cie.signal:
        lines.append("\t.cfi_signal_frame")
    if cie.personality is not None:
        enc, value = cie.personality
        lines.append(f"\t.cfi_personality {(enc & INDIRECT) | PCREL_SDATA4:#x}, {_o(value)}")
    return lines, complete


class FramePlan:
    """Which instructions each translated FDE covers, and the directives the emitter writes
    at their translations."""

    def __init__(self, analysis: Analysis):
        self.image = analysis.image
        self.dis = analysis.dis
        self.pic = self.image.is_position_independent
        self.fdes: list[Fde] = []
        self.runs: list[Run] = []
        self._run_at: dict[int, Run] = {}  # first instruction -> run
        self._owner: dict[int, Run] = {}  # instruction -> run, owned instructions only
        self.lines: dict[int, list[str]] = defaultdict(list)  # directives at an instruction's translation
        self.lsda_lines: list[str] = []
        self.skipped: Counter = Counter()  # reason -> FDEs not translated
        sec = self.image.section(".eh_frame")
        if sec is None or sec.size == 0:
            return
        try:
            self.fdes = parse_eh_frame(self.image.read, sec.addr, sec.end)
        except (Unsupported, struct.error, ValueError) as exc:
            self.skipped[f"unreadable .eh_frame: {exc}"] += 1
            return
        self._plan()

    # -- queries from the emitter

    def run_starting(self, addr: int) -> Run | None:
        return self._run_at.get(addr)

    def run_of(self, addr: int) -> Run | None:
        return self._owner.get(addr)

    def ends(self, addr: int) -> Run | None:
        r = self._owner.get(addr)
        return r if r is not None and r.last == addr else None

    def state(self, addr: int) -> Machine | None:
        r = self._owner.get(addr)
        if r is None:
            return None
        i = bisect.bisect_right(r.states, addr, key=lambda s: s[0]) - 1
        return r.states[i][1] if i >= 0 else None

    def save(self, addr: int) -> list[str]:
        return [_escape(b"\x0a")] if addr in self._owner else []

    def restore(self, addr: int) -> list[str]:
        return [_escape(b"\x0b")] if addr in self._owner else []

    def dead_slots(self, addr: int) -> list[str]:
        """At a `ret`: registers whose rule names a slot below %rsp get DW_CFA_same_value
        (inside a save/restore pair). After an epilogue the original rows still name the
        slots the registers were saved in (`pop` leaves the values there), but the `ret`'s
        translation calls __bincfi_ret, whose return address and spills overwrite them. At a
        return the registers hold their callers' values already: "same value" is the state
        (docs/cases.md LDR-20)."""
        m = self.state(addr)
        if m is None:
            return []
        out = b"".join(b"\x08" + _uleb(reg) for reg in _dead_regs(m.cfa, m.regs.items()))
        return [_escape(out)] if out else []

    def move(self, addr: int, delta: int) -> list[str]:
        """Rows for %rsp `delta` bytes below its original value at the instruction (inside a
        save/restore pair). A rule that cannot be moved makes the frame the outermost one
        there (DW_CFA_undefined %rip): an unwinder stops rather than read a wrong slot."""
        m = self.state(addr)
        if m is None:
            return []
        out = bytearray()
        if m.how == "reg" and m.reg == RSP:
            out += b"\x0e" + _uleb(m.off + delta)
        elif m.how == "expr" and reads_rsp(m.expr):
            e = adjust_rsp(m.expr, delta)
            if e is None:
                return [_escape(bytes([0x07, RIP]))]
            out += b"\x0f" + _uleb(len(e)) + e
        for reg, rule in sorted(m.regs.items()):
            if rule[0] in ("expr", "val_expr") and reads_rsp(rule[1]):
                e = adjust_rsp(rule[1], delta)
                if e is None:
                    return [_escape(bytes([0x07, RIP]))]
                out += bytes([0x10 if rule[0] == "expr" else 0x16]) + _uleb(reg) + _uleb(len(e)) + e
        return [_escape(bytes(out))] if out else []

    # -- planning

    def _plan(self) -> None:
        insns = self.dis.insns
        addrs = [i.addr for i in insns]
        owner: list[Fde | None] = [None] * len(insns)
        usable = [f for f in self.fdes if f.end > f.start]
        for f in sorted(usable, key=lambda f: f.start):  # overlapping FDEs: the last one to start wins
            lo, hi = bisect.bisect_left(addrs, f.start), bisect.bisect_left(addrs, f.end)
            for k in range(lo, hi):
                owner[k] = f
        seen: set[int] = set()
        k = 0
        n = len(insns)
        while k < n:
            f = owner[k]
            if f is None:
                k += 1
                continue
            j = k
            while j + 1 < n and owner[j + 1] is f:
                j += 1
            if f.addr in seen:
                self.skipped["split by a nested FDE"] += 1  # only its first part is translated
            else:
                seen.add(f.addr)
                try:
                    self._plan_run(f, insns[k : j + 1])
                except Unsupported as exc:
                    self.skipped[str(exc)] += 1
            k = j + 1

    def _plan_run(self, f: Fde, owned: list) -> None:
        cie = f.cie
        start_lines, complete = _cie_lines(cie)
        ops = decode_program(f.program, cie.caf)
        if not complete and any(op.code == 0x06 for op in ops):
            raise Unsupported("DW_CFA_restore with CIE instructions gas cannot hold")
        for op in ops:
            if op.code in (0x10, 0x16) and reads_rip(op.args[1]):
                raise Unsupported("register rule reading %rip")
        run = Run(f, owned[0].addr, owned[-1].addr)
        lsda_label = None
        if f.lsda is not None:
            lsda_label = f".Llsda_{run.first:x}"
            lsda = self._lsda(f, run, owned, lsda_label)
        # Ops grouped by the address they apply from.
        groups: list[tuple[int, list[Op]]] = []
        loc = f.start
        cur: list[Op] = []
        for op in ops:
            if op.code == ADV:
                groups.append((loc, cur))
                cur = []
                loc += op.args[0]
            else:
                cur.append(op)
        groups.append((loc, cur))
        orig = Machine(cie.daf)
        for op in decode_program(cie.initial, cie.caf):
            orig.apply(op)
        orig.set_initial()
        xl = orig.copy()
        lines: dict[int, list[str]] = defaultdict(list)
        states: list[tuple[int, Machine]] = []
        g = 0
        last_snap = None
        for insn in owned:
            a = insn.addr
            raw = bytearray()
            while g < len(groups) and groups[g][0] <= a:
                for op in groups[g][1]:
                    orig.apply(op)
                    if op.code == 0x0F and reads_rip(op.args[0]):
                        continue  # written as CFA = %rsp + k below
                    xl.apply(op)
                    raw += op.raw
                g += 1
            if orig.how == "expr" and reads_rip(orig.expr):
                k = rsp_offset(orig.expr, a)
                if k is None:
                    raise Unsupported("CFA expression reading %rip")
                if xl.cfa != ("reg", RSP, k):
                    op = Op(0x0C, (RSP, k), b"\x0c" + _uleb(RSP) + _uleb(k))
                    xl.apply(op)
                    raw += op.raw
            if raw:
                lines[a].append(_escape(bytes(raw)))
            snap = xl.snapshot()
            if snap != last_snap:
                states.append((a, xl.copy()))
                last_snap = snap
        run.states = states
        first_lines = [*start_lines]
        if lsda_label is not None:
            first_lines.append(f"\t.cfi_lsda {PCREL_SDATA4:#x}, {lsda_label}")
            self.lsda_lines += lsda
        self.lines[run.first] = first_lines + lines.pop(run.first, [])
        for a, ls in lines.items():
            self.lines[a] += ls
        self.runs.append(run)
        self._run_at[run.first] = run
        for insn in owned:
            self._owner[insn.addr] = run

    # -- LSDAs

    def _lsda(self, f: Fde, run: Run, owned: list, label: str) -> list[str]:
        """The translated LSDA: call sites at translated labels, relative to the translated
        FDE's start; LPStart explicit and original, so landing pads keep their values."""
        image = self.image
        r = _Cursor(image.read, f.lsda)
        lp_enc = r.u8()
        if lp_enc == OMIT:
            lpstart = f.start
        else:
            if self.pic and lp_enc & 0x70 != PCREL:
                raise Unsupported("absolute LPStart in position-independent code")
            lpstart = r.pointer(lp_enc)
        tt_enc = r.u8()
        tt_base = None
        if tt_enc != OMIT:
            off = r.uleb()
            tt_base = r.addr + off
        cs_enc = r.u8()
        cs_len = r.uleb()
        cs_end = r.addr + cs_len
        sites = []
        while r.addr < cs_end:
            sites.append((r.raw(cs_enc), r.raw(cs_enc), r.raw(cs_enc), r.uleb()))
        if r.addr != cs_end:
            raise Unsupported("LSDA call-site table overruns its length")
        # Action records reachable from the call sites; the types and specifications they name.
        act_end = cs_end
        max_type = 0
        specs: set[int] = set()
        for _, _, _, action in sites:
            pos = cs_end + action - 1 if action else None
            guard = 0
            while pos is not None:
                guard += 1
                if guard > 10000:
                    raise Unsupported("LSDA action chain does not end")
                a = _Cursor(image.read, pos)
                filt = a.sleb()
                disp_at = a.addr
                disp = a.sleb()
                act_end = max(act_end, a.addr)
                if filt > 0:
                    max_type = max(max_type, filt)
                elif filt < 0:
                    specs.add(-filt - 1)
                pos = disp_at + disp if disp else None
        size = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}.get(tt_enc & 0x0F) if tt_enc != OMIT else 0
        if (max_type or specs) and (tt_base is None or size is None):
            raise Unsupported(f"LSDA type encoding {tt_enc:#x}")
        spec_end = tt_base or 0
        for s in specs:
            c = _Cursor(image.read, tt_base + s)
            while c.uleb():
                pass
            spec_end = max(spec_end, c.addr)
        x = f"{run.first:x}"
        insn_addrs = [i.addr for i in owned]

        def at(orig: int) -> str:
            """The translated label for an original address in the FDE's range."""
            i = bisect.bisect_left(insn_addrs, orig)
            return _label(insn_addrs[i]) if i < len(insn_addrs) else run.end_label

        t0 = _label(run.first)
        out = [f"{label}:", f"\t.byte {PCREL_SDATA4:#x}", f"\t.long {_o(lpstart)}-.", f"\t.byte {tt_enc:#x}"]
        if tt_enc != OMIT:
            out += [f"\t.uleb128 .Llt_{x}-.Llh_{x}", f".Llh_{x}:"]
        out += [f"\t.byte {ULEB128:#x}", f"\t.uleb128 .Llc1_{x}-.Llc0_{x}", f".Llc0_{x}:"]
        for start, length, pad, action in sites:
            s, e = f.start + start, f.start + start + length
            if s >= run.last + 1 and at(s) == run.end_label:
                continue  # beyond the translated part (an FDE split by a nested one)
            out.append(f"\t.uleb128 {at(s)}-{t0}, {at(e)}-{at(s)}, {pad:#x}, {action}")
        out.append(f".Llc1_{x}:")
        if act_end > cs_end:
            out.append("\t.byte " + ",".join(f"{b:#x}" for b in image.read(cs_end, act_end - cs_end)))
        if tt_base is not None:
            fmt = {2: "<H", 4: "<I", 8: "<Q"}[size] if size else None
            for i in range(max_type, 0, -1):
                e_at = tt_base - i * size
                raw = image.read(e_at, size)
                v = struct.unpack(fmt, raw)[0]
                if v == 0:
                    out.append(f"\t.{ {2: 'short', 4: 'long', 8: 'quad'}[size] } 0")
                elif tt_enc & 0x70 == PCREL:
                    if size != 4:
                        raise Unsupported(f"LSDA type encoding {tt_enc:#x}")
                    sv = struct.unpack("<i", raw)[0]
                    out.append(f"\t.long {_o((e_at + sv) & (2**64 - 1))}-.")
                elif tt_enc & 0x70 == 0 and not self.pic:
                    out.append("\t.byte " + ",".join(f"{b:#x}" for b in raw))
                else:
                    raise Unsupported(f"LSDA type encoding {tt_enc:#x} in position-independent code")
            out.append(f".Llt_{x}:")
            if spec_end > tt_base:
                out.append("\t.byte " + ",".join(f"{b:#x}" for b in image.read(tt_base, spec_end - tt_base)))
        return out


# -- after assembly -----------------------------------------------------------------------------


def verify(plan: FramePlan, new_fdes: list[Fde], translation: dict[int, int], seg_base: int) -> dict[int, str]:
    """Runs whose translated FDE is missing or whose rows differ from the original's at an
    instruction: {first instruction: reason}. `translation` maps original to translated
    module-relative addresses; `seg_base` is the module-relative address of the assembled
    section's start (new FDE addresses are module-relative too)."""
    del seg_base
    by_start = {f.start: f for f in new_fdes}
    bad: dict[int, str] = {}
    for run in plan.runs:
        t0 = translation.get(run.first)
        nf = by_start.get(t0) if t0 is not None else None
        if nf is None:
            bad[run.first] = "no translated FDE"
            continue
        try:
            orows = rows(run.fde.cie, run.fde.start, run.fde.program)
            nrows = rows(nf.cie, nf.start, nf.program)
        except Unsupported as exc:
            bad[run.first] = str(exc)
            continue
        olocs = [r[0] for r in orows]
        nlocs = [r[0] for r in nrows]
        for insn in plan.dis.between(run.first, run.last + 1):
            if plan.run_of(insn.addr) is not run:
                continue
            i = bisect.bisect_right(olocs, insn.addr) - 1
            t = translation.get(insn.addr)
            j = bisect.bisect_right(nlocs, t) - 1 if t is not None else -1
            if i < 0 or j < 0 or not nf.start <= t < nf.end:
                bad[run.first] = f"no row at {insn.addr:#x}"
                break
            want = orows[i][1]
            cfa = want[0]
            if cfa[0] == "expr" and reads_rip(cfa[1]):
                want = (("reg", RSP, rsp_offset(cfa[1], insn.addr)), *want[1:])
            if insn.flow is Flow.RET and (dead := _dead_regs(want[0], want[1])):
                # the translation's rows from its first byte (FramePlan.dead_slots)
                regs = dict(want[1]) | {reg: ("same",) for reg in dead}
                want = (want[0], tuple(sorted(regs.items())), want[2])
            if nrows[j][1] != want:
                bad[run.first] = f"row differs at {insn.addr:#x}"
                break
    return bad


def build_hdr(entries: list[tuple[int, int]], eh_frame: int, hdr: int) -> bytes:
    """.eh_frame_hdr at module-relative `hdr`: version 1, eh_frame_ptr pc-relative to the new
    .eh_frame at `eh_frame`, and the table of (start, FDE address), datarel to `hdr`."""
    entries = sorted(set(entries))
    out = bytearray([1, PCREL_SDATA4, UDATA4, DATAREL_SDATA4])
    out += struct.pack("<iI", eh_frame - (hdr + 4), len(entries))
    for start, fde in entries:
        out += struct.pack("<ii", start - hdr, fde - hdr)
    return bytes(out)

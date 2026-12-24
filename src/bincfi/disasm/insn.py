# SPDX-License-Identifier: BSD-2-Clause
"""Compact instruction records decoded with Capstone.

Capstone objects are large and hold references to the decoder, so each instruction is
copied into an `Insn` with only what the analysis and the rewriter need: control-flow
class, direct target, RIP-relative reference, the first memory operand, immediates, and the
byte offsets of the displacement and immediate fields (so the rewriter can patch an
instruction's bytes instead of re-assembling it from text).
"""

from __future__ import annotations

import dataclasses
import enum
from dataclasses import dataclass

import capstone
from capstone import x86

# Prefixes Capstone folds into the mnemonic ("notrack jmp", "bnd ret", "lock add", ...).
_MNEMONIC_PREFIXES = ("notrack", "bnd", "lock", "rep", "repe", "repne", "repz", "repnz", "xacquire", "xrelease")


class Flow(enum.IntEnum):
    NONE = 0  # falls through
    CALL = 1
    JMP = 2  # unconditional jump
    JCC = 3  # conditional jump, including loop/jrcxz
    RET = 4
    SYSCALL = 5  # syscall / sysenter / int imm
    HALT = 6  # hlt, ud0/1/2, int3: execution does not continue to the next instruction


TERMINATORS = frozenset({Flow.JMP, Flow.RET, Flow.HALT})


@dataclass(frozen=True, slots=True)
class MemOperand:
    base: str | None  # register name, "rip" for RIP-relative
    index: str | None
    scale: int
    disp: int
    size: int  # access size in bytes
    segment: str | None = None  # "fs" or "gs" override; cs/ds/es/ss are no-ops in 64-bit mode


@dataclass(frozen=True, slots=True)
class Insn:
    addr: int
    size: int
    mnemonic: str  # without prefixes such as notrack/bnd/lock
    op_str: str  # Intel syntax, for humans and debugging
    flow: Flow
    indirect: bool  # for CALL/JMP: target comes from a register or memory
    target: int | None  # direct branch target
    rip_ref: int | None  # absolute address of a RIP-relative memory operand
    mem: MemOperand | None  # first memory operand
    imms: tuple[int, ...]  # immediate operands (branch targets excluded)
    reg_ops: tuple[str, ...]  # register operands, in operand order
    disp_offset: int  # byte offset of the displacement field (0 if none)
    disp_size: int
    imm_offset: int  # byte offset of the immediate field (0 if none)
    imm_size: int
    prefixes: str  # space-separated prefixes that were folded into Capstone's mnemonic

    @property
    def end(self) -> int:
        return self.addr + self.size

    @property
    def is_terminator(self) -> bool:
        return self.flow in TERMINATORS

    @property
    def is_direct_branch(self) -> bool:
        return self.target is not None

    def __str__(self) -> str:
        pfx = f"{self.prefixes} " if self.prefixes else ""
        return f"{self.addr:#x}: {pfx}{self.mnemonic} {self.op_str}".rstrip()


# Legacy prefix bytes: lock, repne, rep, segment overrides, operand/address size.
LEGACY_PREFIXES = frozenset(b"\xf0\xf2\xf3\x2e\x36\x3e\x26\x64\x65\x66\x67")


def prefix_insn(addr: int, raw: bytes) -> Insn:
    """A record for prefix bytes split off the instruction that follows them.

    Code sometimes branches past a prefix: glibc's `cmpl $0,multiple_threads; je 1f; lock;
    1: cmpxchg` skips the `lock` when single-threaded. Both the prefixed instruction and the
    instruction after the prefix are then real code. The disassembly represents this as this
    record (emitted as raw bytes) followed by the bare instruction, so boundaries never
    overlap. The rewriter must emit it immediately before that instruction, or drop it if
    the instruction is replaced by an instrumentation sequence.
    """
    assert raw and all(b in LEGACY_PREFIXES for b in raw)
    return Insn(
        addr=addr,
        size=len(raw),
        mnemonic=".byte",
        op_str=", ".join(f"{b:#04x}" for b in raw),
        flow=Flow.NONE,
        indirect=False,
        target=None,
        rip_ref=None,
        mem=None,
        imms=(),
        reg_ops=(),
        disp_offset=0,
        disp_size=0,
        imm_offset=0,
        imm_size=0,
        prefixes="",
    )


def _modrm_length(code: bytes, at: int) -> int | None:
    """Bytes of a ModRM byte at `at` with its SIB byte and displacement (64-bit mode)."""
    if at >= len(code):
        return None
    modrm = code[at]
    mod, rm = modrm >> 6, modrm & 7
    n = 1
    if mod != 3 and rm == 4:
        if at + 1 >= len(code):
            return None
        n += 1
        if mod == 0 and code[at + 1] & 7 == 5:
            n += 4
    if mod == 0 and rm == 5:
        n += 4  # RIP-relative
    n += {1: 1, 2: 4}.get(mod, 0)
    return n if at + n <= len(code) else None


def decode(md: capstone.Cs, code: bytes, start: int) -> list[Insn]:
    """Decode `code` at `start` linearly. Capstone 5 decodes UD1 (0F B9) without the ModRM
    byte the SDM gives it, so the bytes of its operand decode as other instructions; librseq
    puts the rseq signature there, right before an abort handler (docs/cases.md DIS-8)."""
    out: list[Insn] = []
    pos = 0
    while pos < len(code):
        restart = None
        for ci in md.disasm(code[pos:] if pos else code, start + pos):
            insn = from_capstone(ci)
            if insn.mnemonic == "ud1":
                raw = bytes(ci.bytes)
                op = raw.find(b"\x0f\xb9")
                extra = _modrm_length(code, insn.addr - start + op + 2) if op >= 0 and op + 2 == len(raw) else None
                if extra:
                    insn = dataclasses.replace(insn, size=insn.size + extra, op_str="(with ModRM)")
                    restart = insn.end - start
            out.append(insn)
            if restart is not None:
                break
        if restart is None:
            break
        pos = restart
    return out


def make_decoder() -> capstone.Cs:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    return md


def _split_mnemonic(mnemonic: str) -> tuple[str, str]:
    words = mnemonic.split()
    prefixes = [w for w in words[:-1] if w in _MNEMONIC_PREFIXES]
    return words[-1], " ".join(prefixes)


def from_capstone(ci: capstone.CsInsn) -> Insn:
    mnemonic, prefixes = _split_mnemonic(ci.mnemonic)
    groups = set(ci.groups)

    if capstone.CS_GRP_CALL in groups:
        flow = Flow.CALL
    elif capstone.CS_GRP_RET in groups or capstone.CS_GRP_IRET in groups:
        flow = Flow.RET
    elif capstone.CS_GRP_JUMP in groups:
        flow = Flow.JMP if mnemonic in ("jmp", "ljmp") else Flow.JCC  # includes jrcxz, xbegin
    elif capstone.CS_GRP_BRANCH_RELATIVE in groups:
        flow = Flow.JCC  # loop/loope/loopne: Capstone 5 does not put them in the jump group
    elif mnemonic in ("syscall", "sysenter") or (capstone.CS_GRP_INT in groups and mnemonic == "int"):
        flow = Flow.SYSCALL
    elif mnemonic in ("hlt", "ud0", "ud1", "ud2", "int3"):
        flow = Flow.HALT
    else:
        flow = Flow.NONE

    target = None
    rip_ref = None
    mem = None
    imms: list[int] = []
    regs: list[str] = []
    for op in ci.operands:
        if op.type == x86.X86_OP_IMM:
            if flow in (Flow.CALL, Flow.JMP, Flow.JCC):
                target = op.imm & 0xFFFFFFFFFFFFFFFF
            else:
                imms.append(op.imm)
        elif op.type == x86.X86_OP_MEM:
            base = ci.reg_name(op.mem.base) if op.mem.base else None
            index = ci.reg_name(op.mem.index) if op.mem.index else None
            if mem is None:
                seg = ci.reg_name(op.mem.segment) if op.mem.segment else None
                mem = MemOperand(base, index, op.mem.scale, op.mem.disp, op.size, seg if seg in ("fs", "gs") else None)
            if base == "rip":
                rip_ref = (ci.address + ci.size + op.mem.disp) & 0xFFFFFFFFFFFFFFFF
        elif op.type == x86.X86_OP_REG:
            regs.append(ci.reg_name(op.reg))

    indirect = flow in (Flow.CALL, Flow.JMP) and target is None
    return Insn(
        addr=ci.address,
        size=ci.size,
        mnemonic=mnemonic,
        op_str=ci.op_str,
        flow=flow,
        indirect=indirect,
        target=target,
        rip_ref=rip_ref,
        mem=mem,
        imms=tuple(imms),
        reg_ops=tuple(regs),
        disp_offset=ci.disp_offset,
        disp_size=ci.disp_size,
        imm_offset=ci.imm_offset,
        imm_size=ci.imm_size,
        prefixes=prefixes,
    )

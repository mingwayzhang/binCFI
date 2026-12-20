# SPDX-License-Identifier: BSD-2-Clause
"""Decoding single instructions into `Insn` records."""

from __future__ import annotations

import pytest

from bincfi.disasm.insn import Flow, from_capstone, make_decoder, prefix_insn

BASE = 0x401000


def decode(hexbytes: str, addr: int = BASE):
    md = make_decoder()
    insns = list(md.disasm(bytes.fromhex(hexbytes), addr))
    assert len(insns) == 1, insns
    return from_capstone(insns[0])


def test_direct_call_and_jumps():
    call = decode("e8 fb 0f 00 00")  # call BASE+0x1000
    assert call.flow is Flow.CALL and not call.indirect
    assert call.target == BASE + 0x1000
    assert (call.imm_offset, call.imm_size) == (1, 4)

    jmp8 = decode("eb fe")  # jmp to itself
    assert jmp8.flow is Flow.JMP and jmp8.target == BASE and jmp8.is_terminator

    jcc = decode("0f 84 00 01 00 00")
    assert jcc.flow is Flow.JCC and jcc.target == BASE + 6 + 0x100 and not jcc.is_terminator

    jrcxz = decode("e3 10")
    assert jrcxz.flow is Flow.JCC and jrcxz.target == BASE + 2 + 0x10

    loop = decode("e2 fe")
    assert loop.flow is Flow.JCC and loop.target == BASE


def test_backward_target_does_not_go_negative():
    jmp = decode("e9 00 f0 ff ff", addr=0x2000)
    assert jmp.target == 0x2000 + 5 - 0x1000


@pytest.mark.parametrize(
    ("hexbytes", "flow", "prefixes"),
    [
        ("ff e0", Flow.JMP, ""),  # jmp rax
        ("3e ff e0", Flow.JMP, "notrack"),  # notrack jmp rax
        ("f2 ff e0", Flow.JMP, "bnd"),  # bnd jmp rax
        ("ff d0", Flow.CALL, ""),  # call rax
        ("ff 15 00 10 00 00", Flow.CALL, ""),  # call [rip+0x1000]
        ("ff 24 c5 10 20 40 00", Flow.JMP, ""),  # jmp [rax*8+0x402010]
    ],
)
def test_indirect_transfers(hexbytes, flow, prefixes):
    insn = decode(hexbytes)
    assert insn.flow is flow
    assert insn.indirect
    assert insn.target is None
    assert insn.mnemonic in ("jmp", "call")
    assert insn.prefixes == prefixes


def test_absolute_jump_table_operand():
    insn = decode("ff 24 c5 10 20 40 00")  # jmp qword ptr [rax*8 + 0x402010]
    assert insn.mem is not None
    assert (insn.mem.base, insn.mem.index, insn.mem.scale, insn.mem.disp) == (None, "rax", 8, 0x402010)
    assert insn.rip_ref is None


def test_rip_relative_reference():
    lea = decode("48 8d 05 10 00 00 00")  # lea rax, [rip+0x10]
    assert lea.rip_ref == BASE + 7 + 0x10
    assert (lea.disp_offset, lea.disp_size) == (3, 4)
    assert lea.flow is Flow.NONE and lea.reg_ops == ("rax",)

    call = decode("ff 15 00 10 00 00")  # call [rip+0x1000]: a GOT call
    assert call.rip_ref == BASE + 6 + 0x1000


@pytest.mark.parametrize(
    ("hexbytes", "flow"),
    [
        ("c3", Flow.RET),
        ("f3 c3", Flow.RET),  # rep ret
        ("c2 08 00", Flow.RET),
        ("0f 05", Flow.SYSCALL),
        ("cd 80", Flow.SYSCALL),
        ("0f 0b", Flow.HALT),  # ud2
        ("f4", Flow.HALT),  # hlt
        ("cc", Flow.HALT),  # int3
        ("f3 0f 1e fa", Flow.NONE),  # endbr64
        ("90", Flow.NONE),
    ],
)
def test_flow_classes(hexbytes, flow):
    assert decode(hexbytes).flow is flow


def test_ret_imm_and_lock_prefix():
    assert decode("c2 08 00").imms == (8,)
    lock = decode("f0 48 0f b1 0d 00 10 00 00")  # lock cmpxchg [rip+0x1000], rcx
    assert lock.mnemonic == "cmpxchg" and lock.prefixes == "lock"


def test_prefix_record():
    p = prefix_insn(BASE, b"\xf0")
    assert (p.addr, p.size, p.end, p.flow) == (BASE, 1, BASE + 1, Flow.NONE)
    assert p.mnemonic == ".byte" and p.op_str == "0xf0"
    with pytest.raises(AssertionError):
        prefix_insn(BASE, b"\x90")


@pytest.mark.parametrize("hexbytes", ["e2 fe", "e1 fe", "e0 fe", "67 e3 fe"])  # loop, loope, loopne, jecxz
def test_loop_family_are_conditional_branches(hexbytes):
    insn = decode(hexbytes)
    assert insn.flow is Flow.JCC
    assert insn.target == insn.end - 2  # rel8 = -2
    assert insn.imms == ()


def test_xbegin_has_a_fallback_target():
    insn = decode("c7 f8 fa 00 00 00")  # xbegin .+0x100
    assert insn.flow is Flow.JCC and insn.target == BASE + 6 + 0xFA

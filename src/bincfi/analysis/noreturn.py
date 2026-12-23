# SPDX-License-Identifier: BSD-2-Clause
"""Callees that never return, as the compiler shows them (docs/cases.md JT-13).

A compiler ends a function with a call only when it knows the callee does not return:
otherwise execution would run off the end of the function. So a call that is the last
instruction of an `.eh_frame` range (padding after it aside) names a noreturn callee, and
every other call to that callee does not fall through either, wherever it sits (GCC places
unrelated blocks right after `call croak` inside a function). No list of names is needed:
the evidence covers the program's own noreturn functions (perl's `Perl_croak_nocontext`, a
PLT call to its own export) as well as abort or `__stack_chk_fail`.

A callee is keyed by what the call names: its direct target (a local function or a PLT
stub), or the GOT slot of `call *slot(%rip)` (-fno-plt). Indirect calls through registers
have no key.
"""

from __future__ import annotations

import bisect
from collections.abc import Iterable

from bincfi.analysis.eh import FrameEntry
from bincfi.disasm import Disassembly, Flow, Insn

PADDING = ("nop", "int3", "xchg")


def callee_key(call: Insn) -> int | None:
    if call.target is not None:
        return call.target
    if call.mem is not None and call.mem.base == "rip" and call.mem.index is None:
        return call.rip_ref
    return None


def noreturn_callees(dis: Disassembly, frames: Iterable[FrameEntry]) -> frozenset[int]:
    """Keys of the callees that some `.eh_frame` range ends with a call to."""
    addrs = [i.addr for i in dis.insns]
    out = set()
    for f in frames:
        k = bisect.bisect_left(addrs, f.end) - 1
        while k >= 0 and dis.insns[k].addr >= f.code_start and dis.insns[k].mnemonic.startswith(PADDING):
            k -= 1
        if k < 0:
            continue
        last = dis.insns[k]
        if last.addr >= f.code_start and last.end <= f.end and last.flow is Flow.CALL:
            key = callee_key(last)
            if key is not None:
                out.add(key)
    return frozenset(out)

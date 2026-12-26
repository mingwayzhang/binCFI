# SPDX-License-Identifier: BSD-2-Clause
"""CPython's perf trampolines (`python3 -X perf`, PYTHONPERFSUPPORT=1; 3.12 and later): their
facts."""

from __future__ import annotations

from bincfi.analysis.module import Analysis
from bincfi.disasm import Flow
from bincfi.elf import constants as C
from bincfi.jit.core import ExecRequest, JitError, export, found, function_of

SONAMES = r"libpython3\.1[2-9]\.so\.1\.0"
PROGRAMS = r"python3\.1[2-9]"


def facts(a: Analysis, requests: list[ExecRequest]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    for name in ("_Py_trampoline_func_start", "_Py_trampoline_func_end"):
        if export(a, name) is None:
            raise JitError(f"no export {name}")
    # The trampoline arena (perf_trampoline.c new_code_arena) copies the trampoline's code from
    # _Py_trampoline_func_start into memory mapped RW, then makes it R|X: the requester is the
    # mprotect(R|X) in the function that takes that address (directly, from its GOT slot, or as an
    # immediate in a fixed-address program).
    # 3.13 and later have other such sites (perf_jit's jitdump mapping, the experimental JIT):
    # they stay denied (docs/cases.md JIT-4).
    start = export(a, "_Py_trampoline_func_start")
    got = {
        r.offset
        for r in a.image.relocations
        if r.type == C.R_X86_64_GLOB_DAT and r.symbol is not None and r.symbol.name == "_Py_trampoline_func_start"
    }
    takers = {
        function_of(a, i.addr)
        for i in a.dis.insns
        if (i.rip_ref is not None and (i.rip_ref == start or i.rip_ref in got)) or start in i.imms  # an immediate: non-PIE
    }
    for lo, hi in list(takers):  # and their parts that direct jumps enter (GCC's .cold parts: Debian's PGO build)
        takers |= {function_of(a, i.target) for i in a.dis.between(lo, hi) if i.flow in (Flow.JMP, Flow.JCC) and i.target is not None}
    reqs = [r for r in requests if r.func == "mprotect" and r.prot == 5 and r.ret is not None and function_of(a, r.site) in takers]
    if len(reqs) != 1:
        raise JitError(f"expected one call to mprotect with constant prot 5 where the trampoline is copied; found {found(requests)}")
    # A: the trampoline only calls the evaluator py_trampoline_evaluator passes it, a constant.
    evaluator = export(a, "_PyEval_EvalFrameDefault")
    if evaluator is None:
        raise JitError("no export _PyEval_EvalFrameDefault")
    return (reqs[0].ret,), (evaluator,)

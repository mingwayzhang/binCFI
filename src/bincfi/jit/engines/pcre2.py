# SPDX-License-Identifier: BSD-2-Clause
"""PCRE2's JIT (libpcre2-8, -16, -32; sljit): its facts."""

from __future__ import annotations

import re

from bincfi.analysis.module import Analysis
from bincfi.disasm import Flow
from bincfi.jit.core import ExecRequest, JitError, export, found, function_of, taken_functions

SONAMES = r"libpcre2-(8|16|32)\.so\.0"


def facts(a: Analysis, requests: list[ExecRequest]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    width = re.fullmatch(SONAMES, a.image.soname or "").group(1)
    for name in (f"pcre2_jit_compile_{width}", f"pcre2_jit_match_{width}"):
        if export(a, name) is None:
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
        raise JitError(f"expected one call to mmap with constant prot 7, and at most one to mprotect after it; found {found(requests)}")
    if mprotects and function_of(a, mprotects[0].site) != function_of(a, mmaps[0].site):
        raise JitError(f"its mprotect(prot=7) at {mprotects[0].site:#x} is not in the function of its mmap")
    # A: the functions whose address the module itself takes (sljit embeds function addresses
    # only; docs/cases.md JIT-6).
    return tuple(r.ret for r in mmaps + mprotects), taken_functions(a)

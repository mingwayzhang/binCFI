# SPDX-License-Identifier: BSD-2-Clause
"""Indirect-jump labels against the compiler's own records (libc6-dbg).

GCC records every tail call it emits as a DW_TAG_call_site with DW_AT_call_tail_call. Every
indirect jump so recorded must be labelled a tail call, and the jumps that switch stacks or
emulate returns (longjmp, setcontext, swapcontext, vfork's pop + jmp) must not be. The
records are incomplete (some tail calls through pointers have none), so they bound recall
from below; the return-like functions check precision.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from tests.system import system_lib

from bincfi.analysis.module import analyze
from bincfi.analysis.targets import BranchKind
from bincfi.elf import ElfImage
from tests.groundtruth import debug_file_for, function_ranges, tail_call_returns

LIBC = system_lib("libc.so.6")
LDSO = Path(os.path.realpath("/lib64/ld-linux-x86-64.so.2"))
JUMPS = (BranchKind.IJ, BranchKind.TAIL, BranchKind.JTAB)
RETURN_LIKE = ("__longjmp", "__longjmp_cancel", "____longjmp_chk", "__setcontext", "__swapcontext", "__vfork")


@pytest.mark.parametrize("path", [LDSO, LIBC], ids=["ld.so", "libc"])
def test_tail_call_labels_against_debug_info(path: Path) -> None:
    if not path.exists():
        pytest.skip(f"{path} not present")
    image = ElfImage.from_path(path)
    dbg = debug_file_for(image)
    if dbg is None:
        pytest.skip("libc6-dbg not installed")
    a = analyze(image)
    jumps = {addr: k for addr, k in a.branches.items() if k in JUMPS}
    recorded = tail_call_returns(dbg)
    marked = [addr for addr in jumps if a.dis.at(addr).end in recorded]
    assert marked, "no recorded tail call through a pointer"
    assert [f"{x:#x} {jumps[x].value}" for x in marked if jumps[x] is not BranchKind.TAIL] == []

    ranges = function_ranges(dbg)
    return_like = [
        addr for name in RETURN_LIKE if name in ranges for addr in jumps if ranges[name][0] <= addr < ranges[name][1]
    ]
    assert return_like, "none of the return-like functions found"
    assert [f"{x:#x} {jumps[x].value}" for x in return_like if jumps[x] is not BranchKind.IJ] == []

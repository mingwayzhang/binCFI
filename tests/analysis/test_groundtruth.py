# SPDX-License-Identifier: BSD-2-Clause
"""M1 exit criterion: analysis of stripped binaries against ground truth.

Corpus: every stripped program is compared with its `.gt` build (symbols + --emit-relocs).
System: libc and ld.so are compared with the libc6-dbg symbols for the same build-id.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from tests.system import system_lib

from bincfi.analysis.module import Analysis, analyze
from bincfi.analysis.targets import TargetClass
from bincfi.disasm import Flow
from bincfi.elf import ElfImage
from tests.conftest import CORPUS_BUILD, program_id
from tests.groundtruth import Truth, corpus_truth, debug_truth

INDIRECT = TargetClass.CK | TargetClass.CC | TargetClass.ES


def corpus_modules() -> list[Path]:
    return sorted(p.with_suffix("") for p in CORPUS_BUILD.glob("*/*.gt")) if CORPUS_BUILD.is_dir() else []


def boundary_mismatches(truth: Truth, a: Analysis) -> list[str]:
    ours = sorted(i.addr for i in a.dis)
    import bisect

    out = []
    for name, start, end in truth.functions:
        lo, hi = bisect.bisect_left(ours, start), bisect.bisect_left(ours, end)
        mine = {x for x in ours[lo:hi] if not any(ds <= x < de for ds, de in truth.data)}
        real = {i.addr for i in truth.insns if start <= i.addr < end}
        if mine != real:
            out.append(f"{name}: missing {sorted(map(hex, real - mine))[:3]}, extra {sorted(map(hex, mine - real))[:3]}")
    return out


def check(truth: Truth, a: Analysis, relocations: bool) -> None:
    assert truth.functions, "no ground truth extracted"
    assert boundary_mismatches(truth, a) == []
    missing_ra = truth.return_addresses - a.targets.of_class(TargetClass.RA)
    assert not missing_ra, sorted(map(hex, missing_ra))[:5]
    # Data inside code is never reachable, and never a target.
    in_data = [x for x in a.reachable | set(a.targets.classes) if any(s <= x < e for s, e in truth.data)]
    assert not in_data, sorted(map(hex, in_data))[:5]
    if relocations:
        assert truth.notes == []
        missing_refs = truth.code_refs - a.targets.of_class(INDIRECT)
        assert not missing_refs, sorted(map(hex, missing_refs))[:5]
        missing_cc = truth.table_targets - a.targets.of_class(TargetClass.CC)
        assert not missing_cc, sorted(map(hex, missing_cc))[:5]


@pytest.mark.corpus
@pytest.mark.parametrize("module", corpus_modules() or [pytest.param(None, marks=pytest.mark.skip("corpus not built"))],
                         ids=lambda p: program_id(p) if p else "none")
def test_corpus_against_ground_truth(module: Path) -> None:
    truth = corpus_truth(module.with_name(module.name + ".gt"))
    assert truth.undecodable == [] and truth.ambiguous == []
    check(truth, analyze(ElfImage.from_path(module)), relocations=True)


CRT = {"_start", "deregister_tm_clones", "register_tm_clones", "__do_global_dtors_aux", "frame_dummy", "_init", "_fini"}


def _in_program(truth: Truth, addr: int) -> bool:
    """In one of the program's own functions, not the C runtime's start-up code or the PLT."""
    return any(start <= addr < end and name not in CRT for name, start, end in truth.functions)


def test_corpus_truth_has_jump_tables() -> None:
    """The ground truth itself must see the tables, or the CC check above proves nothing."""
    switches = [m for m in corpus_modules() if m.name == "switch"]
    if not switches:
        pytest.skip("corpus not built")
    dispatching = 0
    for m in switches:
        truth = corpus_truth(m.with_name("switch.gt"))
        # GCC 15 and later lower this switch to compares at -O0 (Ubuntu 26.04, Fedora 45).
        if not any(i.indirect and i.flow is Flow.JMP and _in_program(truth, i.addr) for i in truth.insns):
            continue
        dispatching += 1
        assert len(truth.table_targets) >= 10, m  # clang -O2 merges identical cases
    assert dispatching, "no build of switch dispatches through a table"
    for m in corpus_modules():
        if m.name == "datatext":
            truth = corpus_truth(m.with_name("datatext.gt"))
            assert len(truth.data) == 2 and len(truth.table_targets) == 8, m


@pytest.mark.parametrize("path", [str(system_lib("libc.so.6")), "/lib64/ld-linux-x86-64.so.2"])
def test_system_library_against_debug_symbols(path: str) -> None:
    image = ElfImage.from_path(os.path.realpath(path))
    truth = debug_truth(image)
    if truth is None:
        pytest.skip("libc6-dbg is not installed for this build of glibc")
    # ____longjmp_chk: bytes after `call __fortify_fail` swallow the start of a branch target,
    # so a linear decode of the symbol is wrong there (the analysis gets it right).
    assert set(truth.ambiguous) <= {"____longjmp_chk"} and truth.undecodable == []
    check(truth, analyze(image), relocations=False)


def coreutils_binaries() -> list[str]:
    """Installed coreutils programs (debug files come from scripts/fetch_debuginfo.py)."""
    import subprocess

    try:
        listing = subprocess.run(["dpkg", "-L", "coreutils"], capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return []
    paths = {os.path.realpath(p) for p in listing.split() if p.startswith(("/usr/bin/", "/usr/sbin/"))}
    return sorted(p for p in paths if os.path.isfile(p))


@pytest.mark.parametrize("path", coreutils_binaries() or [pytest.param("none", marks=pytest.mark.skip("no coreutils"))])
def test_coreutils_against_debug_symbols(path: str) -> None:
    image = ElfImage.from_path(path)
    truth = debug_truth(image)
    if truth is None:
        pytest.skip("no debug file: run scripts/fetch_debuginfo.py $(dpkg -L coreutils | grep /usr/bin/)")
    assert truth.undecodable == [] and truth.ambiguous == []
    check(truth, analyze(image), relocations=False)

# SPDX-License-Identifier: BSD-2-Clause
"""M5c: the shadow stack, whole process in deny mode (docs/design.md, M5c). shadow_stack.cc
runs control flow that leaves frames without returning through them (longjmp, signals,
exceptions, contexts, threads, vfork, deep recursion) in three modes: the shadow stack
(the production loader), table only and small rings (a loader rewritten with
`--debug-options`). It must behave as the original in each, and a return address
overwritten with another valid return site must be a violation wherever the shadow stack
still tracks the frame."""

from __future__ import annotations

import functools
import shutil
import signal
import subprocess
from pathlib import Path

import pytest
from tests.system import system_lib, system_prog

from tests.conftest import SYSTEM_LOADER

SOURCE = Path(__file__).with_name("shadow_stack.cc")
LIBS = [
    system_lib("libm.so.6"),
    system_lib("libgcc_s.so.1"),
    system_lib("libstdc++.so.6"),
    system_prog("true"),  # posix_spawn's child (/bin/true), followed
]
VIOLATION = b"CFI violation: ret (return address changed; shadow stack)"
OTHER_SITE = b"reached the other return site\n"
MODES = {
    "shadow": {},
    "table": {"BINCFI_DEBUG_RET": "table"},
    "small_ring": {"BINCFI_DEBUG_RING": "64"},  # deeper than every section but "deep"
}
# Sections after which outer()'s entry must still be on the shadow stack. Not setcontext and
# swapcontext: a context switch hides every entry below it (docs/cases.md SS-2), so outer()
# is checked by table afterwards. Not signals: an alternate signal stack's frames compare
# with the thread stack's by the low 32 bits of their addresses, so whether their pushes drop
# older entries depends on where the stacks are (docs/design.md M5c, "Security").
TRACKED_AFTER = ["longjmp", "siglongjmp", "throw", "time", "threads", "processes", "deep"]

pytestmark = pytest.mark.skipif(shutil.which("g++") is None, reason="needs g++")


@functools.cache
def eh_return_by_ret() -> bool:
    """Whether libgcc's unwinder installs the landing pad with `ret` (built without CET: Debian
    11's libgcc 10) rather than `pop %rcx; jmp *%rcx`. The `ret` is in a function that moves
    %rsp, so M5c checks it leniently: the entries of the frames live above the landing frame
    are hidden, and those frames are table-checked afterwards (docs/cases.md, explained
    residue; M5d's P9 handles both forms)."""
    from bincfi.disasm import Flow, disassemble
    from bincfi.elf import ElfImage

    image = ElfImage.from_path(system_lib("libgcc_s.so.1"))
    f = next(s for s in image.dynamic_symbols if s.name == "_Unwind_RaiseException" and s.defined)
    code = disassemble(image, anchors=[f.value]).between(f.value, f.value + f.size)
    return not any(i.flow is Flow.JMP and i.indirect for i in code)


class Runner:
    def __init__(self, rt, debug_loader: Path, program: Path):
        self.rt, self.debug_loader, self.program = rt, debug_loader, program

    def original(self, *args: str):
        return subprocess.run([self.program, *args], capture_output=True, timeout=120)

    def run(self, mode: str, *args: str, **env: str):
        e = self.rt.env(**{"BINCFI_UNINSTRUMENTED": "deny", **MODES[mode], **env})
        loader = self.rt.loader if mode == "shadow" else self.debug_loader
        return subprocess.run([loader, self.program, *args], env=e, capture_output=True, timeout=120)


@pytest.fixture(scope="module")
def ss(cfi_runtime, tmp_path_factory) -> Runner:
    from bincfi.rewrite.rewriter import rewrite

    for lib in LIBS:
        if not lib.exists():
            pytest.skip(f"{lib} not installed")
        cfi_runtime.put(lib)
    d = tmp_path_factory.mktemp("shadow-stack")
    debug_loader = d / "ld.so.debug"
    rewrite(SYSTEM_LOADER, debug_loader, debug_options=True)
    program = d / "shadow_stack"
    subprocess.run(["g++", "-O1", "-fno-omit-frame-pointer", "-pthread", "-o", program, SOURCE], check=True)
    cfi_runtime.put(program)
    return Runner(cfi_runtime, debug_loader, program)


def _banner(mode: str) -> bytes:
    return {
        "shadow": b"",
        "table": b"binCFI: debug options: returns checked by table only\n",
        "small_ring": b"binCFI: debug options: returns checked on the shadow stack, small rings\n",
    }[mode]


@pytest.mark.parametrize("mode", MODES)
def test_behaves_as_the_original(ss, mode):
    expected = ss.original("all")
    assert expected.returncode == 0 and b"threads: " not in expected.stdout, expected
    r = ss.run(mode, "all")
    assert (r.returncode, r.stdout) == (0, expected.stdout), r
    # The debug loader says which mode it is in once per process: posix_spawn's children
    # are followed through it too.
    assert set(r.stderr.splitlines(keepends=True)) <= {_banner(mode)}, r


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("section", TRACKED_AFTER)
def test_overwritten_return_address(ss, section, mode):
    # The return address is replaced by a valid return site: the table check lets it
    # through, the shadow stack does not, whatever ran in the frame before. A small ring
    # still holds outer()'s entry, but for "deep", which wraps it: that frame falls back to
    # the table.
    assert ss.original(section, "attack").stdout.endswith(OTHER_SITE)
    r = ss.run(mode, section, "attack")
    if mode == "table" or (mode == "small_ring" and section == "deep") or (section == "throw" and eh_return_by_ret()):
        assert r.returncode == 3 and r.stdout.endswith(OTHER_SITE), r
    else:
        assert r.returncode == -signal.SIGABRT and VIOLATION in r.stderr, r


@pytest.mark.parametrize("mode", ["shadow", "table"])
def test_stack_pivot(ss, mode):
    # A pivot to memory the shadow stack has no entry for gets the table check: frames are
    # known by the address of their return-address slot (docs/design.md M5c, "Security").
    # A valid return target passes in both modes; anything else is a violation.
    r = ss.run(mode, "pivot")
    assert r.returncode == 3 and r.stdout.endswith(OTHER_SITE), r
    r = ss.run(mode, "pivotbad")
    assert r.returncode == -signal.SIGABRT and b"CFI violation: ret at 0x" in r.stderr, r


def test_production_loader_ignores_the_debug_options(ss):
    r = ss.run("shadow", "longjmp", "attack", BINCFI_DEBUG_RET="table", BINCFI_DEBUG_RING="16")
    assert r.returncode == -signal.SIGABRT and VIOLATION in r.stderr and b"debug options" not in r.stderr, r


def test_program_sets_gs(ss):
    # ARCH_SET_GS: every module goes to table mode, with a warning, and the program goes on
    # (threads, exceptions, longjmp after it). The shadow stack no longer sees the attack.
    expected = ss.original("setgs")
    assert expected.returncode == 0, expected
    r = ss.run("shadow", "setgs")
    assert (r.returncode, r.stdout) == (0, expected.stdout), r
    assert r.stderr == b"binCFI: WARNING: shadow stack off, returns checked by table only: the program sets %gs\n"
    r = ss.run("shadow", "setgs", BINCFI_UNINSTRUMENTED="quiet")
    assert (r.returncode, r.stdout, r.stderr) == (0, expected.stdout, b""), r
    r = ss.run("shadow", "setgs", "attack")
    assert r.returncode == 3 and r.stdout.endswith(OTHER_SITE), r


GS_WRITER = r"""
#include <stdio.h>
void set_gs(unsigned long v);
__asm__(".text\n.globl set_gs\nset_gs: wrgsbase %rdi\n ret\n");
static long fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
int main(int argc, char **argv) {
    if (argc > 5) set_gs(0);
    printf("%ld\n", fib(20));
    return 0;
}
"""


def test_module_that_writes_gs(ss, tmp_path):
    # A module with wrgsbase (or a %gs load) is marked at rewrite time; loading it turns the
    # shadow stack off before any of its code runs.
    from bincfi.rewrite.rewriter import rewrite

    (tmp_path / "gs.c").write_text(GS_WRITER)
    prog = tmp_path / "gs"
    subprocess.run(["gcc", "-O1", "-o", prog, tmp_path / "gs.c"], check=True)
    result = rewrite(prog, tmp_path / "gs.cfi")
    assert result.stats.kinds["gs_write"] == 1 and "writes %gs" in result.summary()
    ss.rt.put(prog)
    r = ss.rt.run([prog], env=ss.rt.env(BINCFI_UNINSTRUMENTED="deny"))
    assert (r.returncode, r.stdout) == (0, b"6765\n"), r
    # Started as `ld.so.cfi PROG`, ld.so maps the program: it is named by its path.
    assert r.stderr == b"binCFI: WARNING: shadow stack off, returns checked by table only: " + bytes(prog) + b" writes %gs\n", r

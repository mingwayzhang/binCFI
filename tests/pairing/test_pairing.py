# SPDX-License-Identifier: BSD-2-Clause
"""Calls and returns pair (docs/design.md, M5b): single-stepped by tracer.c, every `ret` of a
rewritten program goes to the address its `call` pushed, the one the return stack buffer
predicts.

Opt-in (`--pairing`): single-stepping a whole process takes a few seconds per program.

Expected exception: a checked jump ends its lookup routine with `ret $128` to the translated
target (runtime/lookup.s): counted as "jumps" (here jump tables, and longjmp from libc into
the program). The routine was entered by a call, so the return stack buffer stays aligned.
The vDSO is called through the loader's trampolines, which return to their caller and then
translate the vDSO's return (docs/cases.md LDR-5), so it pairs too.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from tests.unit.test_rewrite_shapes import JUMP_TABLE_RED_ZONE, PAIRED, PRELUDE

from bincfi.rewrite.rewriter import rewrite

HERE = Path(__file__).parent
pytestmark = pytest.mark.pairing


@pytest.fixture(scope="module")
def tracer(tmp_path_factory) -> Path:
    if shutil.which("gcc") is None:
        pytest.skip("needs gcc")
    out = tmp_path_factory.mktemp("tracer") / "tracer"
    subprocess.run(["gcc", "-O2", "-Wall", "-o", str(out), str(HERE / "tracer.c")], check=True)
    return out


def trace(tracer: Path, argv, env=None, timeout: float = 600):
    p = subprocess.run([str(tracer), *map(str, argv)], capture_output=True, text=True, env=env, timeout=timeout)
    lines = p.stdout.splitlines()
    words = lines[-1].split()
    summary = {k: int(v) for k, v in zip(words[::2], words[1::2])}
    mismatches = [line for line in lines if line.startswith("mismatch ")]
    return p, summary, mismatches


@pytest.mark.parametrize("kind", ["exec", "static-pie"])
@pytest.mark.parametrize("shape", ["calls", "jump_table"])
def test_static_program_pairs(assemble, tmp_path, tracer, kind, shape):
    body = {"calls": PAIRED, "jump_table": JUMP_TABLE_RED_ZONE}[shape]
    copy = tmp_path / "copy"
    rewrite(assemble(PRELUDE + body, kind=kind), copy)
    p, s, bad = trace(tracer, [copy])
    assert p.returncode == 0, p.stdout
    assert s["rets"] > 0 and s["matched"] + s["jumps"] == s["rets"], p.stdout
    assert (s["jumps"] > 0) == (shape == "jump_table"), p.stdout  # each dispatch: `ret $128`
    assert not bad


PROGRAM = r"""
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
static jmp_buf jb;
static volatile int sink;
static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
__attribute__((noinline)) static void deep(int n) {
    if (n == 0) longjmp(jb, 1);
    deep(n - 1);
    sink++;
}
int main(void) {
    int v[64];
    for (int i = 0; i < 64; i++) v[i] = (i * 37) % 64;
    qsort(v, 64, sizeof v[0], cmp);          /* callbacks from libc */
    if (!setjmp(jb)) deep(10);               /* frames left by longjmp */
    char buf[64];
    snprintf(buf, sizeof buf, "%d %d", v[63], time(NULL) > 0);   /* time(): the vDSO, through the loader */
    puts(buf);
    return strcmp(buf, "63 1") != 0;
}
"""


def test_whole_process_pairs(cfi_runtime, tmp_path, tracer):
    src = tmp_path / "prog.c"
    src.write_text(PROGRAM)
    prog = tmp_path / "prog"
    subprocess.run(["gcc", "-O2", "-o", str(prog), str(src)], check=True)
    cfi_runtime.put(prog)
    p, s, bad = trace(tracer, [cfi_runtime.loader, prog], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert p.returncode == 0, p.stdout[-2000:]
    assert "63 1" in p.stdout
    # The vDSO returns to its trampoline in the loader, which returns to the caller through
    # the translation: no native return into original code, so nothing mismatches.
    assert not bad, "\n".join(bad[:20])
    assert s["matched"] + s["mismatched"] + s["untracked"] + s["jumps"] == s["rets"]
    assert s["untracked"] == 0, p.stdout[-2000:]
    assert s["jumps"] >= 1  # longjmp: libc's jump into the program

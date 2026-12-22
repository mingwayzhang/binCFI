# SPDX-License-Identifier: BSD-2-Clause
"""Every corpus executable, rewritten, behaves like the original as a whole process under
the binCFI loader, with ld.so, libc and every other library rewritten, where transfers
between modules are checked: started by the kernel (PT_INTERP names the loader) and started
through the loader. A copy's original code is not executable, so it runs only there."""

from __future__ import annotations

from pathlib import Path

import pytest

from bincfi.rewrite.rewriter import rewrite
from tests.e2e.harness import compare_programs, describe_differences, run_program

pytestmark = pytest.mark.corpus


def test_rewritten_program_behaves_the_same(corpus_program: Path, tmp_path: Path, cfi_runtime) -> None:
    copy = tmp_path / corpus_program.name
    result = rewrite(corpus_program, copy, interp=str(cfi_runtime.short_loader))
    cfi_runtime.put_dependencies(corpus_program)
    watched = [corpus_program]
    plugin = corpus_program.parent / "libplugin.so"
    if plugin.exists():
        cfi_runtime.put(plugin)
        watched.append(plugin)
    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny")
    problems = compare_programs(
        [corpus_program], [copy], cwd=corpus_program.parent, env=env, watched_files=watched, same_argv0=True
    )
    assert problems == []
    expected = run_program([corpus_program], cwd=corpus_program.parent)
    actual = run_program([cfi_runtime.loader, "--argv0", corpus_program, copy], cwd=corpus_program.parent, env=env)
    assert describe_differences(expected, actual) == [], actual.stderr.decode(errors="replace")[-2000:]
    assert not result.stats.unsupported_unreachable

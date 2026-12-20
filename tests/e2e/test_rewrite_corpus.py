# SPDX-License-Identifier: BSD-2-Clause
"""Every corpus executable, rewritten, behaves like the original: run by the system loader
with original libraries (M2), and as a whole process under the binCFI loader with ld.so and
libc rewritten, where transfers between modules are checked (M3)."""

from __future__ import annotations

from pathlib import Path

import pytest

from bincfi.rewrite.rewriter import rewrite
from tests.e2e.harness import compare_programs, describe_differences, run_program

pytestmark = pytest.mark.corpus


@pytest.mark.parametrize("original_code", ["int3", "keep"])
def test_rewritten_program_behaves_the_same(corpus_program: Path, tmp_path: Path, original_code: str, cfi_runtime) -> None:
    copy = tmp_path / corpus_program.name
    result = rewrite(corpus_program, copy, original_code=original_code)
    problems = compare_programs(
        [corpus_program], [copy], cwd=corpus_program.parent, watched_files=[corpus_program], same_argv0=True
    )
    assert problems == []
    plugin = corpus_program.parent / "libplugin.so"
    if plugin.exists():
        cfi_runtime.put(plugin, original_code=original_code)
    expected = run_program([corpus_program], cwd=corpus_program.parent)
    actual = run_program(
        [cfi_runtime.loader, "--argv0", corpus_program, copy], cwd=corpus_program.parent, env=cfi_runtime.env()
    )
    assert describe_differences(expected, actual) == [], actual.stderr.decode(errors="replace")[-2000:]
    # Targets left as int3 are return addresses after calls that never return, squeezed
    # against the next function; there is at most one per binary in the corpus.
    assert len(result.overlay.trapped) <= 1
    assert not result.stats.unsupported_unreachable
    if original_code == "keep":  # only the jumps at targets, their islands and int3 fallbacks
        o = result.overlay
        assert o.modified_bytes <= 5 * o.direct + 7 * o.via_island + len(o.trapped)

"""M2: every corpus executable, rewritten, behaves like the original (libraries stay original)."""

from __future__ import annotations

from pathlib import Path

import pytest

from bincfi.rewrite.rewriter import rewrite
from tests.e2e.harness import compare_programs

pytestmark = pytest.mark.corpus


@pytest.mark.parametrize("original_code", ["int3", "keep"])
def test_rewritten_program_behaves_the_same(corpus_program: Path, tmp_path: Path, original_code: str) -> None:
    copy = tmp_path / corpus_program.name
    result = rewrite(corpus_program, copy, original_code=original_code)
    problems = compare_programs(
        [corpus_program], [copy], cwd=corpus_program.parent, watched_files=[corpus_program], same_argv0=True
    )
    assert problems == []
    # Targets left as int3 are return addresses after calls that never return, squeezed
    # against the next function; there is at most one per binary in the corpus.
    assert len(result.overlay.trapped) <= 1
    assert not result.stats.unsupported_unreachable
    if original_code == "keep":  # only the jumps at targets, their islands and int3 fallbacks
        o = result.overlay
        assert o.modified_bytes <= 5 * o.direct + 7 * o.via_island + len(o.trapped)

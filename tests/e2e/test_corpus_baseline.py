# SPDX-License-Identifier: BSD-2-Clause
"""Baseline checks on the corpus itself, before any rewriting is involved.

End-to-end tests compare an original's output with a rewritten copy's, so every corpus
program must exit 0 and produce identical output on every run.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.e2e.harness import compare_programs, describe_differences, run_program

pytestmark = pytest.mark.corpus


def test_runs_successfully(corpus_program: Path) -> None:
    result = run_program([corpus_program], cwd=corpus_program.parent)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert result.stdout, "corpus programs must print something to compare"


def test_output_is_deterministic(corpus_program: Path) -> None:
    first = run_program([corpus_program], cwd=corpus_program.parent)
    second = run_program([corpus_program], cwd=corpus_program.parent)
    assert describe_differences(first, second) == []


def test_ground_truth_build_behaves_the_same(corpus_program: Path) -> None:
    truth = corpus_program.with_name(corpus_program.name + ".gt")
    problems = compare_programs(
        [truth], [corpus_program], cwd=corpus_program.parent, watched_files=[truth, corpus_program]
    )
    assert problems == []

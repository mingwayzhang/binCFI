# SPDX-License-Identifier: BSD-2-Clause
"""Tests for the end-to-end harness itself, using programs that are always present."""

from __future__ import annotations

from pathlib import Path

from tests.e2e.harness import RunResult, compare_programs, describe_differences, run_program, sha256_file


def test_run_program_captures_output() -> None:
    result = run_program(["/bin/sh", "-c", "echo hello; echo oops >&2; exit 3"])
    assert result == RunResult(3, b"hello\n", b"oops\n")


def test_identical_programs_have_no_differences() -> None:
    assert compare_programs(["/bin/echo", "a"], ["/bin/echo", "a"]) == []


def test_differences_are_reported() -> None:
    a = RunResult(0, b"x\ny\n", b"")
    b = RunResult(1, b"x\nz\n", b"")
    problems = describe_differences(a, b)
    assert any("exit code 1" in p for p in problems)
    assert any("line 2" in p for p in problems)


def test_modified_original_is_reported(tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    victim.write_bytes(b"original")
    problems = compare_programs(
        ["/bin/true"], ["/bin/sh", "-c", f"echo changed > {victim}"], watched_files=[victim]
    )
    assert any("modified" in p for p in problems)


def test_sha256_file(tmp_path: Path) -> None:
    f = tmp_path / "f"
    f.write_bytes(b"abc")
    assert sha256_file(f) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

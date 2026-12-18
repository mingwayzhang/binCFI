"""Helpers for end-to-end tests: run an original and a rewritten program and compare them.

Every comparison also hashes the original files before and after, because binCFI must
never modify an original (see docs/design.md, "Deployment").
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RunResult:
    returncode: int
    stdout: bytes
    stderr: bytes


def run_program(
    argv: list[str | os.PathLike],
    cwd: str | os.PathLike | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 60,
) -> RunResult:
    """Run a program to completion, capturing its output. Raises on timeout."""
    proc = subprocess.run(
        [str(a) for a in argv],
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    return RunResult(proc.returncode, proc.stdout, proc.stderr)


def sha256_file(path: str | os.PathLike) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_files(paths: list[Path]) -> dict[Path, str]:
    return {p: sha256_file(p) for p in paths}


def describe_differences(expected: RunResult, actual: RunResult, compare_stderr: bool = False) -> list[str]:
    """Return human-readable differences between two runs (empty if they behave the same)."""
    problems = []
    if expected.returncode != actual.returncode:
        problems.append(f"exit code {actual.returncode}, expected {expected.returncode}")
    if expected.stdout != actual.stdout:
        problems.append(_first_difference("stdout", expected.stdout, actual.stdout))
    if compare_stderr and expected.stderr != actual.stderr:
        problems.append(_first_difference("stderr", expected.stderr, actual.stderr))
    return problems


def _first_difference(name: str, expected: bytes, actual: bytes) -> str:
    exp_lines = expected.decode(errors="replace").splitlines()
    act_lines = actual.decode(errors="replace").splitlines()
    for i, (e, a) in enumerate(zip(exp_lines, act_lines)):
        if e != a:
            return f"{name} differs at line {i + 1}: expected {e!r}, got {a!r}"
    return f"{name} differs in length: expected {len(exp_lines)} lines, got {len(act_lines)}"


def compare_programs(
    original: list[str | os.PathLike],
    candidate: list[str | os.PathLike],
    cwd: str | os.PathLike | None = None,
    env: dict[str, str] | None = None,
    watched_files: list[Path] | None = None,
    timeout: float = 60,
) -> list[str]:
    """Run `original` and `candidate` and report any behavioural difference.

    `watched_files` (for example the original binary and its libraries) are hashed before and
    after; any change is reported as a problem.
    """
    watched = watched_files or []
    before = hash_files(watched)
    expected = run_program(original, cwd=cwd, env=env, timeout=timeout)
    actual = run_program(candidate, cwd=cwd, env=env, timeout=timeout)
    problems = describe_differences(expected, actual)
    after = hash_files(watched)
    for path, digest in before.items():
        if after[path] != digest:
            problems.append(f"original file was modified: {path}")
    return problems

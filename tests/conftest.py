"""Shared pytest fixtures: locating the compiled test corpus."""

from __future__ import annotations

from pathlib import Path

import pytest

CORPUS_DIR = Path(__file__).parent / "corpus"
CORPUS_BUILD = CORPUS_DIR / "build"


def corpus_configs() -> list[Path]:
    """Built corpus configuration directories, e.g. build/gcc-pie-O2."""
    if not CORPUS_BUILD.is_dir():
        return []
    return sorted(p for p in CORPUS_BUILD.iterdir() if p.is_dir())


def corpus_programs() -> list[Path]:
    """Stripped corpus executables (not ground-truth .gt files, not shared libraries)."""
    progs = []
    for config in corpus_configs():
        for p in sorted(config.iterdir()):
            if p.suffix in (".gt", ".so") or p.name.endswith(".so.gt"):
                continue
            if p.is_file() and p.stat().st_mode & 0o111:
                progs.append(p)
    return progs


def program_id(path: Path) -> str:
    return f"{path.parent.name}/{path.name}"


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if "corpus_program" in metafunc.fixturenames:
        progs = corpus_programs()
        if not progs:
            metafunc.parametrize(
                "corpus_program",
                [pytest.param(None, marks=pytest.mark.skip(reason="corpus not built: run make -C tests/corpus"))],
            )
        else:
            metafunc.parametrize("corpus_program", progs, ids=[program_id(p) for p in progs])

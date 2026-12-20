# SPDX-License-Identifier: BSD-2-Clause
"""M2: the system's coreutils, rewritten, behave like the originals.

These are Ubuntu's own -O2, CET-enabled builds, so they exercise code the corpus does not
(gnulib, hand-tuned paths, large jump tables). Each binary is rewritten once per session.
The build-from-source `make check` run is scripts/coreutils_check.py.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from bincfi.rewrite.rewriter import rewrite
from tests.e2e.harness import compare_programs


def coreutils_binaries() -> list[Path]:
    if shutil.which("dpkg") is None:
        return []
    out = subprocess.run(["dpkg", "-L", "coreutils"], capture_output=True, text=True, check=False).stdout
    paths = [Path(p) for p in out.split() if p.startswith("/usr/bin/")]
    return sorted(p for p in paths if p.is_file() and not p.is_symlink())


BINARIES = coreutils_binaries()


MODES = ["int3", "keep"]  # --original-code


@pytest.fixture(scope="session")
def rewritten(tmp_path_factory: pytest.TempPathFactory):
    outdir = tmp_path_factory.mktemp("coreutils")
    cache: dict[tuple[Path, str], Path] = {}

    def get(path: Path, mode: str) -> Path:
        if (path, mode) not in cache:
            (outdir / mode).mkdir(exist_ok=True)
            cache[path, mode] = outdir / mode / path.name
            rewrite(path, cache[path, mode], original_code=mode)
        return cache[path, mode]

    return get


@pytest.fixture(scope="module")
def workdir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    d = tmp_path_factory.mktemp("work")
    (d / "words").write_text("pear\napple\nfig\napple\nbanana\ncherry\nfig\nfig\n")
    (d / "nums").write_text("".join(f"{(i * 7919) % 1000}\t{i}\n" for i in range(500)))
    (d / "blob").write_bytes(bytes((i * 31 + 7) % 256 for i in range(200_000)))
    (d / "sub").mkdir()
    (d / "sub" / "a.txt").write_text("alpha\n")
    (d / "sub" / "b.txt").write_text("beta\n")
    for f in [d / "words", d / "nums", d / "blob", d / "sub", d / "sub" / "a.txt", d / "sub" / "b.txt"]:
        os.utime(f, (1_000_000_000, 1_000_000_000))
    return d


def _id(p: Path) -> str:
    return p.name


@pytest.mark.skipif(not BINARIES, reason="coreutils not installed (dpkg)")
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("binary", BINARIES, ids=_id)
def test_version_and_help(binary: Path, mode: str, rewritten) -> None:
    copy = rewritten(binary, mode)
    for args in (["--version"], ["--help"]):
        assert compare_programs([binary, *args], [copy, *args], watched_files=[binary], same_argv0=True) == []


# Real work for the most-used tools: (program, arguments). Run in `workdir`, with a fixed
# time zone and locale so the output is reproducible.
WORKLOADS = [
    ("ls", ["-la", "--time-style=+%s", "sub"]),
    ("ls", ["-R", "-1", "."]),
    ("cat", ["-n", "words"]),
    ("sort", ["-u", "words"]),
    ("sort", ["-n", "-k1,1", "-k2,2r", "nums"]),
    ("uniq", ["-c", "words"]),
    ("wc", ["words", "nums", "blob"]),
    ("head", ["-c", "1000", "blob"]),
    ("tail", ["-n", "5", "nums"]),
    ("cut", ["-f2", "nums"]),
    ("tr", ["a-z", "A-Z", "words"]),
    ("sha256sum", ["blob", "words"]),
    ("md5sum", ["blob"]),
    ("b2sum", ["blob"]),
    ("base64", ["blob"]),
    ("od", ["-A", "x", "-t", "x1z", "-N", "512", "blob"]),
    ("seq", ["-w", "1", "3", "100"]),
    ("factor", ["1234567890123", "600851475143"]),
    ("expr", ["12345", "*", "6789", "+", "1"]),
    ("printf", ["%5d|%-8s|%x|%e\\n", "42", "hi", "255", "3.25"]),
    ("date", ["-u", "-d", "@1234567890", "+%F %T %A %j"]),
    ("du", ["-s", "--apparent-size", "-b", "sub"]),
    ("stat", ["-c", "%n %s %F", "words", "sub"]),
    ("split", ["-n", "l/3", "--filter=wc -l", "nums"]),
    ("paste", ["-d,", "words", "words"]),
    ("join", ["words", "words"]),
    ("comm", ["-12", "words", "words"]),
    ("nl", ["-ba", "words"]),
    ("fold", ["-w", "3", "words"]),
    ("shuf", ["--random-source=blob", "-n", "5", "words"]),
    ("tac", ["words"]),
    ("csplit", ["-f", "/dev/null/x", "--quiet", "words", "/fig/"]),
    ("numfmt", ["--to=iec", "1048576", "123456789"]),
    ("basename", ["/a/b/c.txt", ".txt"]),
    ("realpath", ["-m", "--relative-to=/usr/bin", "/usr/lib/x"]),
    ("env", ["-i", "A=1", "B=2", "/usr/bin/printenv"]),
    ("test", ["-f", "words", "-a", "-d", "sub"]),
    ("sum", ["blob"]),
    ("cksum", ["blob"]),
    ("dd", ["if=blob", "of=/dev/stdout", "bs=1000", "count=3", "status=none"]),
    # main calls atexit, which tail-jumps into libc's __cxa_atexit; libc returns to a 3-byte
    # return site right before the getopt loop's jump-table target: the overlay must fall
    # through it (docs/cases.md OVL-2).
    ("id", ["root"]),
    ("id", ["-G", "-n", "root"]),
]


@pytest.mark.skipif(not BINARIES, reason="coreutils not installed (dpkg)")
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("prog,args", WORKLOADS, ids=[f"{p}-{i}" for i, (p, _) in enumerate(WORKLOADS)])
def test_workload(prog: str, args: list[str], mode: str, rewritten, workdir: Path) -> None:
    binary = Path("/usr/bin") / prog
    if binary not in BINARIES:
        pytest.skip(f"{binary} not in coreutils")
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
    copy = rewritten(binary, mode)
    problems = compare_programs(
        [binary, *args], [copy, *args], cwd=workdir, env=env, watched_files=[binary], same_argv0=True
    )
    assert problems == []

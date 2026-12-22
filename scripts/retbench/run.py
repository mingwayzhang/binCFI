#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Call/return overhead on real code: the original program versus the rewritten one, whole
process under the rewritten loader.

    uv run scripts/retbench/run.py                 # the working tree
    uv run scripts/retbench/run.py --base HEAD     # also a revision, side by side
    uv run scripts/retbench/run.py --runs 5 --only map_string,throw_catch

Workloads: cxxbench.cc (built with g++ -O2; each section prints its time) and a CPU-bound
python loop. For each tree (the working tree, and `--base REV` exported with `git archive`)
it rewrites ld.so and prewarms the programs into a store of its own, then runs every
workload `--runs` times and prints the median time per section and its ratio to the
original. Work directories go under --work (default: a temporary directory).
"""

from __future__ import annotations

import argparse
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
LDSO = "/lib64/ld-linux-x86-64.so.2"
PYTHON = "/usr/bin/python3.12"
PY_LOOP = "s=0\nfor i in range(3000000):\n    s += i % 7\nprint(s)"


def export(rev: str, into: Path) -> Path:
    into.mkdir(parents=True, exist_ok=True)
    archive = subprocess.run(["git", "-C", str(REPO), "archive", rev, "src"], check=True, capture_output=True).stdout
    subprocess.run(["tar", "-x", "-C", str(into)], input=archive, check=True)
    return into / "src"


def bincfi(src: Path, *args: str) -> None:
    env = dict(os.environ, PYTHONPATH=str(src))
    subprocess.run(
        [sys.executable, "-c", "import sys; from bincfi.cli import main; sys.exit(main())", *args],
        env=env, check=True, stdout=subprocess.DEVNULL,
    )


def prepare(src: Path, work: Path, programs: list[str]) -> tuple[Path, Path]:
    work.mkdir(parents=True, exist_ok=True)
    loader, store = work / "ld.so.cfi", work / "store"
    bincfi(src, "rewrite", LDSO, "-o", str(loader))
    for p in programs:
        bincfi(src, "prewarm", p, "--store", str(store), "-j", str(os.cpu_count() or 4))
    return loader, store


def sections(cmd: list[str], env: dict | None = None, timed: str | None = None) -> dict[str, float]:
    """Run once: the sections a cxxbench-style program prints, or the whole run as `timed`."""
    import time

    t = time.monotonic()
    out = subprocess.run(cmd, env=env, check=True, capture_output=True, text=True).stdout
    if timed:
        return {timed: time.monotonic() - t}
    res = {}
    for line in out.splitlines():
        name, secs = line.split()
        res[name] = float(secs)
    return res


def measure(runs: int, loader: Path | None, store: Path | None, bench: Path) -> dict[str, float]:
    env = None
    pre: list[str] = []
    if loader is not None:
        env = dict(os.environ, BINCFI_STORE=str(store), BINCFI_UNINSTRUMENTED="deny")
        pre = [str(loader)]
    samples: dict[str, list[float]] = {}
    for _ in range(runs):
        for k, v in sections(pre + [str(bench)], env).items():
            samples.setdefault(k, []).append(v)
        for k, v in sections(pre + [PYTHON, "-c", PY_LOOP], env, timed="python_loop").items():
            samples.setdefault(k, []).append(v)
    return {k: statistics.median(v) for k, v in samples.items()}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", help="also measure this revision (git archive of src/)")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--only", help="comma-separated sections to print")
    ap.add_argument("--work", help="work directory (kept); default: temporary")
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="bincfi-retbench-") if not args.work else None
    work = Path(args.work or tmp)
    try:
        bench = work / "cxxbench"
        work.mkdir(parents=True, exist_ok=True)
        subprocess.run(["g++", "-O2", "-o", str(bench), str(HERE / "cxxbench.cc")], check=True)
        trees = [("working tree", REPO / "src")]
        if args.base:
            trees.append((args.base, export(args.base, work / "base")))
        results = {"original": measure(args.runs, None, None, bench)}
        for name, src in trees:
            loader, store = prepare(src, work / name.replace(" ", "_"), [str(bench), PYTHON])
            results[name] = measure(args.runs, loader, store, bench)
        only = set(args.only.split(",")) if args.only else None
        names = [n for n in results["original"] if only is None or n in only]
        cols = list(results)
        print(f"{'section':<16}" + "".join(f"{c:>22}" for c in cols))
        for n in names:
            orig = results["original"][n]
            cells = [f"{orig:>15.3f} s     "]
            for c in cols[1:]:
                v = results[c][n]
                cells.append(f"{v:>9.3f} s ({v / orig:4.1f}x)")
            print(f"{n:<16}" + "".join(f"{x:>22}" for x in cells))
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

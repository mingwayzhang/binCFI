#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Call/return overhead on real code: the original program versus the rewritten one, whole
process under the rewritten loader.

    uv run scripts/retbench/run.py                 # the working tree
    uv run scripts/retbench/run.py --base HEAD     # also a revision, side by side
    uv run scripts/retbench/run.py --runs 5 --only map_string,throw_catch
    uv run scripts/retbench/run.py --modes shadow,table   # M5c configurations

Workloads: cxxbench.cc (built with g++ -O2; each section prints its time) and a CPU-bound
python loop. For each tree (the working tree, and `--base REV` exported with `git archive`)
it rewrites ld.so and prewarms the programs into a store of its own, then runs every
workload `--runs` times and prints the median time per section and its ratio to the
original. Work directories go under --work (default: a temporary directory).

--modes measures the working tree in several configurations (default: shadow): `shadow`,
the shadow stack; `table`, returns checked by table only (a loader rewritten with
--debug-options, run with BINCFI_DEBUG_RET=table; the shadow store).

--macro adds whole programs, each timed as a whole run (start-up included): python (json,
re, classes), perl (hashes, regexes, subs), a bash function loop, sqlite (inserts through
a recursive CTE, an index, aggregates), sort of 1M lines, gzip of that file, xz of its
first 160,000 lines, and openssl's SHA-512 of it (ten times). The input files are
generated (seeded) in the work directory.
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
PY_MIX = """
import json, re
class P:
    def __init__(self, i): self.i = i; self.name = "n%d" % i
    def key(self): return (self.i * 7919) % 1000003
words = re.compile(r"[a-z]+")
total = 0
for r in range(20):
    objs = [P(i) for i in range(60000)]
    objs.sort(key=P.key)
    blob = json.dumps([{"i": o.i, "n": o.name} for o in objs[:20000]])
    total += len(json.loads(blob)) + len(words.findall(blob))
print(total)
"""
PERL_MIX = r"""
my %h; my $t = 0;
sub f { my ($x) = @_; return ($x * 31) % 1009; }
for my $i (1..1500000) { $h{"k" . ($i % 5000)} += f($i); }
for my $k (sort keys %h) { $t += $h{$k} if $k =~ /^k[0-9]*7$/; }
my $s = join(",", map { f($_) } 1..200000); $t += () = $s =~ /1,/g;
print "$t\n";
"""
BASH_LOOP = "f() { x=$(( $1 * 7 % 13 )); }; for ((i = 0; i < 150000; i++)); do f $i; done; echo $x"
SQL = """
CREATE TABLE t(a INTEGER, b TEXT, c REAL);
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 600000)
INSERT INTO t SELECT i, printf('row%08d', (i * 7919) % 300000), i * 0.5 FROM n;
CREATE INDEX tb ON t(b);
SELECT count(*), sum(c) FROM t WHERE b LIKE 'row0001%';
SELECT a % 100, count(*), avg(c) FROM t GROUP BY a % 100 ORDER BY 3 DESC LIMIT 5;
"""
MACRO_PROGRAMS = ["/usr/bin/perl", "/usr/bin/bash", "/usr/bin/sqlite3", "/usr/bin/sort", "/usr/bin/xz",
                  "/usr/bin/gzip", "/usr/bin/openssl"]


def macro_inputs(work: Path) -> tuple[Path, Path]:
    """A seeded text file of 1M lines (about 21 MB) for sort, gzip and openssl, and its first
    160,000 lines for xz."""
    import random

    path, small = work / "lines.txt", work / "lines_160k.txt"
    if not path.exists():
        rnd = random.Random(1)
        letters = "abcdefghijklmnopqrstuvwxyz"
        lines = ["".join(rnd.choice(letters) for _ in range(rnd.randint(8, 32))) + "\n" for _ in range(1_000_000)]
        path.write_text("".join(lines))
        small.write_text("".join(lines[:160_000]))
    return path, small


def macro_workloads(work: Path) -> list[tuple[str, list[str]]]:
    data, small = map(str, macro_inputs(work))
    (work / "bench.sql").write_text(SQL)
    return [
        ("python_mix", [PYTHON, "-c", PY_MIX]),
        ("perl_mix", ["/usr/bin/perl", "-e", PERL_MIX]),
        ("bash_loop", ["/usr/bin/bash", "-c", BASH_LOOP]),
        ("sqlite", ["/usr/bin/sqlite3", ":memory:", f".read {work / 'bench.sql'}"]),
        ("sort_1M", ["/usr/bin/sort", "--parallel=1", data, "-o", "/dev/null"]),
        ("xz", ["/usr/bin/xz", "-1", "-T1", "-c", small]),
        ("gzip", ["/usr/bin/gzip", "-6", "-c", data]),
        ("openssl_sha512", ["/usr/bin/openssl", "dgst", "-sha512", *[data] * 10]),
    ]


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
        manifest = ["--manifest", "python3"] if p == PYTHON else ["--manifest", "perl"] if p.endswith("/perl") else []
        bincfi(src, "prewarm", p, *manifest, "--store", str(store), "-j", str(os.cpu_count() or 4))
    return loader, store


def sections(cmd: list[str], env: dict | None = None, timed: str | None = None) -> dict[str, float]:
    """Run once: the sections a cxxbench-style program prints, or the whole run as `timed`
    (its output discarded)."""
    import time

    if timed:
        t = time.monotonic()
        r = subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if r.returncode != 0:
            raise RuntimeError(f"{timed}: exit {r.returncode}: {r.stderr.decode(errors='replace')[-2000:]}")
        return {timed: time.monotonic() - t}
    out = subprocess.run(cmd, env=env, check=True, capture_output=True, text=True).stdout
    res = {}
    for line in out.splitlines():
        name, secs = line.split()
        res[name] = float(secs)
    return res


def measure(runs: int, loader: Path | None, store: Path | None, bench: Path, extra_env: dict | None = None,
            macro: list[tuple[str, list[str]]] = ()) -> dict[str, float]:
    env = None
    pre: list[str] = []
    if loader is not None:
        env = dict(os.environ, BINCFI_STORE=str(store), BINCFI_UNINSTRUMENTED="deny", **(extra_env or {}))
        pre = [str(loader)]
    samples: dict[str, list[float]] = {}
    for _ in range(runs):
        for k, v in sections(pre + [str(bench)], env).items():
            samples.setdefault(k, []).append(v)
        for k, v in sections(pre + [PYTHON, "-c", PY_LOOP], env, timed="python_loop").items():
            samples.setdefault(k, []).append(v)
        for name, cmd in macro:
            for k, v in sections(pre + cmd, env, timed=name).items():
                samples.setdefault(k, []).append(v)
    return {k: statistics.median(v) for k, v in samples.items()}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", help="also measure this revision (git archive of src/)")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--only", help="comma-separated sections to print")
    ap.add_argument("--work", help="work directory (kept); default: temporary")
    ap.add_argument("--modes", default="shadow", help="working-tree configurations: shadow, table (comma-separated)")
    ap.add_argument("--macro", action="store_true", help="also time whole programs (python, perl, bash, sqlite, sort, xz, gzip, openssl)")
    args = ap.parse_args()
    modes = args.modes.split(",")
    if not set(modes) <= {"shadow", "table"}:
        ap.error("--modes: shadow, table")

    tmp = tempfile.mkdtemp(prefix="bincfi-retbench-") if not args.work else None
    work = Path(args.work or tmp)
    try:
        bench = work / "cxxbench"
        work.mkdir(parents=True, exist_ok=True)
        subprocess.run(["g++", "-O2", "-o", str(bench), str(HERE / "cxxbench.cc")], check=True)
        programs = [str(bench), PYTHON]
        macro = macro_workloads(work) if args.macro else []
        if macro:
            programs += MACRO_PROGRAMS
        run = lambda loader, store, extra_env=None: measure(args.runs, loader, store, bench, extra_env, macro)  # noqa: E731
        results = {"original": run(None, None)}
        if args.base:
            loader, store = prepare(export(args.base, work / "base"), work / "base_tree", programs)
            results[args.base] = run(loader, store)
        src = REPO / "src"
        shadow = None
        if "shadow" in modes or "table" in modes:
            shadow = prepare(src, work / "working_tree", programs)
        if "shadow" in modes:
            results["shadow" if len(modes) > 1 or args.base else "working tree"] = run(*shadow)
        if "table" in modes:
            debug_loader = work / "working_tree" / "ld.so.debug"
            bincfi(src, "rewrite", LDSO, "-o", str(debug_loader), "--debug-options")
            results["table"] = run(debug_loader, shadow[1], {"BINCFI_DEBUG_RET": "table"})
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

#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Compare the analysis of modules under the working tree with an earlier revision.

    uv run scripts/compare_analysis.py --base HEAD FILE...
    uv run scripts/compare_analysis.py --base 7ad7708 /lib/x86_64-linux-gnu/libc.so.6 /usr/bin/perl

Run it before committing an analysis change, on the modules the change was made for and a
few unrelated ones. It exports `src/` of the base revision (`git archive`, no checkout),
runs `bincfi analyze --json` with each tree in turn, and reports per module:
- targets each class gained or lost, and what a lost target still is (a target that left CC
  but is still CK stays in both tables);
- targets the RET and CALL tables lost: the change makes the policy stricter there, so
  every one must be explained (a bogus jump table gone) or it is a new false violation;
- branch sites whose label changed (an ijmp that became a tail call checks fewer tables);
- jump tables that appeared, disappeared, or changed bound or targets.

Exit status 1 when any table lost a target, so the result is looked at.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RET = ("RA", "EH", "CK", "CC")
CALL = ("ES", "CK", "CC")


def export(rev: str, into: Path) -> Path:
    archive = subprocess.run(["git", "-C", str(REPO), "archive", rev, "src"], check=True, capture_output=True).stdout
    subprocess.run(["tar", "-x", "-C", str(into)], input=archive, check=True)
    return into / "src"


def analyze(src: Path, path: str) -> dict:
    env = dict(os.environ, PYTHONPATH=str(src))
    out = subprocess.run(
        [sys.executable, "-c", "import sys; from bincfi.cli import main; sys.exit(main())", "analyze", "--json", path],
        env=env, check=True, capture_output=True, text=True,
    ).stdout
    return json.loads(out)


def _set(d: dict, *keys: str) -> set[int]:
    return {int(x, 16) for k in keys for x in d.get(k, ())}


def _few(addrs, n: int = 6) -> str:
    s = sorted(addrs)
    return ", ".join(map(hex, s[:n])) + (f", ... ({len(s)})" if len(s) > n else "")


def compare(path: str, old: dict, new: dict) -> bool:
    print(f"== {path}")
    ot, nt = old["targets"], new["targets"]
    for c in nt:
        o, n = _set(ot, c), _set(nt, c)
        if o != n:
            lost = o - n
            print(f"  {c}: {len(o)} -> {len(n)}  +{len(n - o)} -{len(lost)}")
            if lost:
                where = {k: len(lost & _set(nt, k)) for k in nt if k != c and lost & _set(nt, k)}
                print(f"      lost {_few(lost)}" + (f"; still in {where}" if where else ""))
    clean = True
    for name, classes in (("RET", RET), ("CALL", CALL)):
        lost = _set(ot, *classes) - _set(nt, *classes)
        if lost:
            clean = False
            print(f"  {name} table lost {len(lost)}: {_few(lost, 12)}")
    olab = {int(a, 16): k for k, v in old["branches"].items() for a in v}
    nlab = {int(a, 16): k for k, v in new["branches"].items() for a in v}
    changed = {a: (olab.get(a), nlab.get(a)) for a in olab.keys() | nlab.keys() if olab.get(a) != nlab.get(a)}
    if changed:
        kinds: dict[tuple, list[int]] = {}
        for a, ch in changed.items():
            kinds.setdefault(ch, []).append(a)
        for (o, n), addrs in sorted(kinds.items(), key=lambda kv: -len(kv[1])):
            print(f"  sites {o} -> {n}: {len(addrs)}  ({_few(addrs)})")
    ojt = {j["site"]: j for j in old["jump_tables"]}
    njt = {j["site"]: j for j in new["jump_tables"]}
    for site in sorted(ojt.keys() | njt.keys(), key=lambda s: int(s, 16)):
        o, n = ojt.get(site), njt.get(site)
        if o is None:
            print(f"  jump table {site}: new, bound {n['bound']}, {len(n['targets'])} targets")
        elif n is None:
            print(f"  jump table {site}: gone (was bound {o['bound']}, {len(o['targets'])} targets)")
        elif (o["bound"], o["targets"]) != (n["bound"], n["targets"]):
            print(f"  jump table {site}: bound {o['bound']} -> {n['bound']},"
                  f" targets {len(set(o['targets']))} -> {len(set(n['targets']))} distinct")
    if not changed and ot == nt and ojt == njt:
        print("  unchanged")
    return clean


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="HEAD", help="revision to compare against (default HEAD)")
    ap.add_argument("files", nargs="+")
    ap.add_argument("-j", "--jobs", type=int, default=min(8, os.cpu_count() or 1))
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="bincfi-base-") as tmp:
        base = export(args.base, Path(tmp))
        work = REPO / "src"
        with ThreadPoolExecutor(args.jobs) as ex:
            olds = ex.map(lambda p: analyze(base, p), args.files)
            news = ex.map(lambda p: analyze(work, p), args.files)
            pairs = list(zip(args.files, olds, news))
    ok = [compare(p, o, n) for p, o, n in pairs]
    return 0 if all(ok) else 1


if __name__ == "__main__":
    sys.exit(main())

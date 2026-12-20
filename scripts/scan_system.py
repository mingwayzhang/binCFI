#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Robustness sweep: analyse many installed modules and report what the analysis could not
handle cleanly.

    uv run scripts/scan_system.py /usr/lib/x86_64-linux-gnu /usr/bin [-j 16] [--limit N]
    uv run scripts/scan_system.py --list files.txt

Directories are searched recursively for x86-64 ELF files (each real file once, however many
links point at it). For each module it records whether the analysis failed (with the last
line of the traceback), its kind, time, reachable indirect jumps left unlabelled (ijmp: they
check CALL then RET), candidate targets that are not instruction boundaries, and kCFI
checks (such a module is refused by `rewrite`). The summary lists every failure, the modules
with the most unlabelled jumps and misaligned candidates, and the slowest.

Exit status 1 when any analysis failed.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
import traceback
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from bincfi.analysis.module import analyze  # noqa: E402
from bincfi.analysis.targets import BranchKind  # noqa: E402
from bincfi.elf import ElfImage  # noqa: E402


def find(paths: list[str]) -> list[str]:
    seen, out = set(), []
    for p in paths:
        walk = [Path(p)] if Path(p).is_file() else (f for f in Path(p).rglob("*") if f.is_file())
        for f in walk:
            real = os.path.realpath(f)
            if real in seen:
                continue
            seen.add(real)
            try:
                with open(real, "rb") as fh:
                    if fh.read(4) == b"\x7fELF":
                        out.append(real)
            except OSError:
                pass
    return sorted(out)


def one(path: str) -> dict:
    start = time.time()
    try:
        image = ElfImage.from_path(path)
    except Exception as exc:  # UnsupportedBinary (not x86-64), an object file, a core dump, a broken file
        return {"path": path, "status": "skip", "why": str(exc)[:100]}
    try:
        a = analyze(image)
    except Exception:
        return {"path": path, "status": "FAIL", "why": traceback.format_exc().strip().splitlines()[-1][:200],
                "seconds": time.time() - start}
    return {
        "path": path, "status": "ok", "kind": image.kind, "seconds": time.time() - start,
        "ijmp": sum(1 for x, k in a.branches.items() if k is BranchKind.IJ and x in a.reachable),
        "misaligned": dict(Counter(str(c) for c in a.targets.misaligned.values())),
        "kcfi": len(a.kcfi_checks),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="files or directories")
    ap.add_argument("--list", type=Path, help="file with one path per line")
    ap.add_argument("--limit", type=int, help="only the first N modules found")
    ap.add_argument("-j", "--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 4))
    args = ap.parse_args()
    paths = list(args.paths)
    if args.list:
        paths += [ln.strip() for ln in args.list.read_text().splitlines() if ln.strip()]
    files = find(paths)[: args.limit]
    with ProcessPoolExecutor(args.jobs) as ex:
        res = list(ex.map(one, files, chunksize=1))
    print(f"{len(files)} ELF files: " + ", ".join(f"{k} {v}" for k, v in Counter(r["status"] for r in res).items()))
    ok = [r for r in res if r["status"] == "ok"]
    print("kinds: " + ", ".join(f"{k} {v}" for k, v in Counter(r["kind"] for r in ok).most_common()))
    for r in res:
        if r["status"] == "FAIL":
            print(f"FAIL {r['path']}: {r['why']}")
    ij = sorted((r for r in ok if r["ijmp"]), key=lambda r: -r["ijmp"])
    print(f"unlabelled reachable jumps: {sum(r['ijmp'] for r in ok)} in {len(ij)} modules")
    for r in ij[:8]:
        print(f"  {r['ijmp']:4}  {r['path']}")
    mis = sorted((r for r in ok if r["misaligned"]), key=lambda r: -sum(r["misaligned"].values()))
    print(f"modules with misaligned candidates: {len(mis)}")
    for r in mis[:6]:
        print(f"  {r['path']}: {r['misaligned']}")
    kcfi = [r["path"] for r in ok if r["kcfi"]]
    if kcfi:
        print(f"kCFI modules (rewrite refuses them): {', '.join(kcfi)}")
    print("slowest: " + ", ".join(f"{r['path']} {r['seconds']:.1f}s" for r in sorted(ok, key=lambda r: -r["seconds"])[:4]))
    print(f"cpu time {sum(r.get('seconds', 0) for r in res):.0f} s")
    return 1 if any(r["status"] == "FAIL" for r in res) else 0


if __name__ == "__main__":
    sys.exit(main())

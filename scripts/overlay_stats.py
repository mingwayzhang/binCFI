#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""How much binCFI relies on the original code: the overlay statistics of modules, one line
each and a total (rewrite/overlay.py, overlay_report).

    uv run scripts/overlay_stats.py /usr/bin/ls /lib/x86_64-linux-gnu/libc.so.6
    uv run scripts/overlay_stats.py --store ~/.cache/bincfi/store [-j N] [--json OUT]

The overlay is the only change binCFI makes to the original code (besides the ELF header and
the GNU property note): an entry at every indirect target into the translation, as a
`jmp rel32`, a `jmp rel8` to an island, or a chain of original instructions run in place,
and in the default `int3` mode an int3 over every other reachable instruction byte. The
entries are relied on at run time (code binCFI does not rewrite enters there, and since M5b
so do the module's own checked indirect jumps); the fill only traps stray entries.

Runs the analysis and the overlay only (no assembly), so it is much faster than rewriting.
With --store, it measures the originals of every copy in a store (found by build-id under
/usr and /lib64).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from multiprocessing import Pool
from pathlib import Path

KINDS = ("direct", "island", "chain", "trap", "preserved")


def measure(path: str) -> dict:
    from bincfi.analysis.module import analyze
    from bincfi.analysis.targets import TargetClass
    from bincfi.elf import ElfImage
    from bincfi.rewrite.overlay import build_overlay
    from bincfi.rewrite.rewriter import _preserved_ranges

    try:
        a = analyze(ElfImage.from_path(path))
    except Exception as e:  # noqa: BLE001 - a module the analysis refuses is reported, not fatal
        return {"path": path, "error": str(e)[:120]}
    fake = {i.addr: 0x10 for i in a.dis.insns}  # displacements do not matter here
    o = build_overlay(a.dis, a.targets.classes, fake, a.reachable, _preserved_ranges(a), fill=True)
    count = {k: 0 for k in KINDS}
    for how in o.served.values():
        count[how] += 1
    classes = a.targets.classes
    return {
        "path": path,
        "code": o.code_bytes,
        "changed": o.modified_bytes,
        "entry_bytes": 5 * count["direct"],
        "island_bytes": 7 * count["island"],  # jmp rel8 + the island's jmp rel32
        "chain_bytes": o.chain_bytes,
        "fill_bytes": o.fill_bytes,
        **{f"n_{k}": v for k, v in count.items()},
        "ra_only": sum(1 for t in o.served if classes.get(t, 0) == TargetClass.RA),
    }


def relied(r: dict) -> int:
    return r["entry_bytes"] + r["island_bytes"] + r["chain_bytes"]


def originals_in(store: Path) -> list[str]:
    from bincfi.elf import ElfImage

    root = store / "f5" if (store / "f5").is_dir() else store
    want = {d.name + f.name for d in root.iterdir() if d.is_dir() and len(d.name) == 2 for f in d.iterdir()}
    found: dict[str, str] = {}
    for top in ("/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec", "/lib64"):
        for dp, _, names in os.walk(top):
            if dp.startswith("/usr/lib/debug"):  # same build-ids as the binaries
                continue
            for n in names:
                p = os.path.join(dp, n)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                try:
                    with open(p, "rb") as f:
                        if f.read(4) != b"\x7fELF":
                            continue
                    bid = ElfImage.from_path(p).build_id
                except Exception:  # noqa: BLE001
                    continue
                if bid in want and bid not in found:
                    found[bid] = p
    missing = len(want) - len(found)
    if missing:
        print(f"note: {missing} store copies whose original was not found", file=sys.stderr)
    return sorted(found.values())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("files", nargs="*")
    ap.add_argument("--store", type=Path, help="measure the originals of every copy in this store")
    ap.add_argument("-j", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--json", type=Path, help="write the per-module numbers here")
    args = ap.parse_args()
    files = list(args.files) + (originals_in(args.store) if args.store else [])
    if not files:
        ap.error("no files")

    def pct(n: int, d: int) -> str:
        return f"{100 * n / d:6.2f}%" if d else "     -"

    rows = []
    with Pool(min(args.j, len(files))) as pool:
        for r in pool.imap_unordered(measure, files):
            rows.append(r)
    rows.sort(key=lambda r: r.get("code", 0), reverse=True)
    print(f"{'module':48} {'code':>10} {'changed':>8} {'relied':>8} {'entries':>8} {'islands':>7} {'chains':>6} "
          f"{'traps':>5} {'RA-only':>7}")
    for r in rows:
        if "error" in r:
            print(f"{Path(r['path']).name[:48]:48} analysis failed: {r['error']}")
            continue
        print(f"{Path(r['path']).name[:48]:48} {r['code']:>10} {pct(r['changed'], r['code']):>8} "
              f"{pct(relied(r), r['code']):>8} {r['n_direct']:>8} {r['n_island']:>7} {r['n_chain']:>6} "
              f"{r['n_trap'] + r['n_preserved']:>5} {r['ra_only']:>7}")
    ok = [r for r in rows if "error" not in r]
    total = {k: sum(r[k] for r in ok) for k in ok[0] if k != "path"} if ok else {}
    if total:
        code = total["code"]
        entries = sum(total[f"n_{k}"] for k in KINDS)
        print(f"\n{len(ok)} modules, {code} bytes of original code, {entries} targets")
        print(f"  changed:                  {total['changed']:>12} bytes {pct(total['changed'], code)}")
        print(f"  relied on at run time:    {relied(total):>12} bytes {pct(relied(total), code)}")
        print(f"    entry jmp rel32:        {total['entry_bytes']:>12} bytes {pct(total['entry_bytes'], code)}"
              f"  ({total['n_direct']} places)")
        print(f"    jmp rel8 + island:      {total['island_bytes']:>12} bytes {pct(total['island_bytes'], code)}"
              f"  ({total['n_island']} places)")
        print(f"    chains (unchanged):     {total['chain_bytes']:>12} bytes {pct(total['chain_bytes'], code)}"
              f"  ({total['n_chain']} places)")
        print(f"  int3 fill (traps only):   {total['fill_bytes']:>12} bytes {pct(total['fill_bytes'], code)}")
        print(f"  targets without an entry: {total['n_trap']} int3, {total['n_preserved']} in preserved bytes")
        print(f"  entries for return addresses only (RA): {total['ra_only']} of {entries}")
    if args.json:
        args.json.write_text(json.dumps(rows, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

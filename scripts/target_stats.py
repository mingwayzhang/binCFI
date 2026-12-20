#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Indirect-branch targets and sites of modules, by class: what the analysis feeds the policy.

    uv run scripts/target_stats.py FILE... [--json OUT] [-j N]
    uv run scripts/target_stats.py /lib/x86_64-linux-gnu/libc.so.6 /lib64/ld-linux-x86-64.so.2

Per module:
- targets by class (docs/design.md, "CFI policy"): RA return addresses, EH landing pads, ES
  exported functions, CK code-pointer constants, CC computed targets (jump tables); the
  sizes of the two tables the lookups check, RET = RA|EH|CK|CC and CALL = ES|CK|CC, their
  union (what a jump would reach if it checked both), and the exported functions that are in
  the CALL table only (a tail call to one of them is the case that made indirect jumps
  CALL-class);
- IFUNC: exported STT_GNU_IFUNC symbols, R_X86_64_IRELATIVE relocations, and resolvers the
  CALL table misses (ld.so calls resolvers through an indirect call: must be 0);
- indirect-branch sites by label (ret, icall, plt, tail, jtab, ijmp) and, for unlabelled
  jumps, why (no FDE, stack switch, notrack, frame still there);
- jump tables (with and without a bound check), kCFI type checks, and candidate targets that
  are not instruction boundaries (dropped).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from bincfi.analysis.module import analyze  # noqa: E402
from bincfi.analysis.targets import CALL_CLASS, RET_CLASS, BranchKind, JumpEvidence, TargetClass  # noqa: E402
from bincfi.elf import ElfImage  # noqa: E402
from bincfi.elf import constants as C  # noqa: E402

T = TargetClass


def stats(path: str) -> dict:
    image = ElfImage.from_path(os.path.realpath(path))
    a = analyze(image)
    t = a.targets
    call = t.of_class(CALL_CLASS)
    ret = t.of_class(RET_CLASS)
    es = t.of_class(T.ES)

    ifunc_syms = [s for s in image.dynamic_symbols if s.type == "STT_GNU_IFUNC" and s.defined]
    irelative = [r for r in image.relocations if r.type == C.R_X86_64_IRELATIVE]
    resolvers = {s.value for s in ifunc_syms} | {r.addend for r in irelative}

    kinds = Counter(k.value for k in a.branches.values())
    why = Counter()
    for addr, kind in a.branches.items():
        if kind is BranchKind.IJ:
            ev = a.jump_evidence.get(addr, JumpEvidence(0))
            if ev & JumpEvidence.NO_FDE:
                why["no FDE"] += 1
            elif ev & JumpEvidence.STACK_SWITCH:
                why["stack switch"] += 1
            elif ev & JumpEvidence.NOTRACK:
                why["notrack, no table"] += 1
            else:
                why["frame not gone"] += 1
    return {
        "path": path,
        "kind": image.kind,
        "seconds": round(a.seconds, 1),
        "instructions": len(a.dis),
        "reachable": len(a.reachable),
        "targets": {c.name: t.count(c) for c in T},
        "tables": {"RET": len(ret), "CALL": len(call), "union": len(ret | call), "ES only in CALL": len(es - ret)},
        "ifunc": {
            "exported IFUNC symbols": len(ifunc_syms),
            "IRELATIVE relocations": len(irelative),
            "resolvers not in CALL": sorted(f"{r:#x}" for r in resolvers - call),
        },
        "sites": {k.value: kinds.get(k.value, 0) for k in BranchKind},
        "unlabelled jumps": dict(why),
        "jump tables": {
            "total": len(a.jump_tables),
            "bounded": sum(jt.form.bound is not None for jt in a.jump_tables),
            "unbounded": sum(jt.form.bound is None for jt in a.jump_tables),
        },
        "kcfi checks": len(a.kcfi_checks),
        "misaligned candidates": len(t.misaligned),
    }


def show(s: dict) -> str:
    tg, tb, ifn, st, jt = s["targets"], s["tables"], s["ifunc"], s["sites"], s["jump tables"]
    es_pct = 100 * tb["ES only in CALL"] / tg["ES"] if tg["ES"] else 0
    lines = [
        f"{s['path']} ({s['kind']}, {s['instructions']} instructions, {s['reachable']} reachable, {s['seconds']} s)",
        "  targets      " + "  ".join(f"{k} {v}" for k, v in tg.items()),
        (f"  tables       RET {tb['RET']}  CALL {tb['CALL']}  union {tb['union']}"
         f"  (exported functions in CALL only: {tb['ES only in CALL']}, {es_pct:.0f}% of ES)"),
        (f"  IFUNC        {ifn['exported IFUNC symbols']} exported, {ifn['IRELATIVE relocations']} IRELATIVE,"
         f" resolvers outside CALL: {len(ifn['resolvers not in CALL'])}"),
        "  sites        " + "  ".join(f"{k} {v}" for k, v in st.items()),
    ]
    if s["unlabelled jumps"]:
        lines.append("  unlabelled   " + ", ".join(f"{k} {v}" for k, v in sorted(s["unlabelled jumps"].items())))
    lines.append(f"  jump tables  {jt['total']} ({jt['bounded']} bounded, {jt['unbounded']} by scan)")
    if s["kcfi checks"] or s["misaligned candidates"]:
        lines.append(f"  other        kCFI checks {s['kcfi checks']}, misaligned candidates {s['misaligned candidates']}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--json", type=Path, help="also write the numbers as JSON")
    ap.add_argument("-j", "--jobs", type=int, default=min(4, os.cpu_count() or 1))
    args = ap.parse_args()
    with ProcessPoolExecutor(args.jobs) as ex:
        results = list(ex.map(stats, args.files))
    for s in results:
        print(show(s))
    bad = [s["path"] for s in results if s["ifunc"]["resolvers not in CALL"]]
    if args.json:
        args.json.write_text(json.dumps(results, indent=1))
    if bad:
        print(f"IFUNC resolvers missing from the CALL table in: {', '.join(bad)}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

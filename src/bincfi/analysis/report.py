# SPDX-License-Identifier: BSD-2-Clause
"""JSON and text reports of a module analysis (`bincfi analyze`)."""

from __future__ import annotations

from collections import Counter
from typing import Any

from bincfi import jit
from bincfi.analysis.module import Analysis
from bincfi.analysis.targets import BranchKind, TargetClass


def _hex(addrs) -> list[str]:
    return [f"{a:#x}" for a in sorted(addrs)]


def to_json(a: Analysis) -> dict[str, Any]:
    img, dis, t = a.image, a.dis, a.targets
    return {
        "path": str(img.path) if img.path else None,
        "kind": img.kind,
        "build_id": img.build_id,
        "seconds": round(a.seconds, 3),
        "disassembly": {
            "instructions": len(dis),
            "reachable": len(a.reachable),
            "rounds": dis.rounds,
            "gaps": [{"start": f"{g.start:#x}", "end": f"{g.end:#x}", "reason": g.reason} for g in dis.gaps],
            "rejected_anchors": _hex(dis.rejected_anchors),
        },
        "targets": {c.name: _hex(t.of_class(c)) for c in TargetClass},
        "misaligned_targets": {f"{addr:#x}": str(c) for addr, c in sorted(t.misaligned.items())},
        "branches": {k.value: _hex(addr for addr, kind in a.branches.items() if kind is k) for k in BranchKind},
        "jump_evidence": {
            f"{addr:#x}": [f.name for f in type(ev) if f in ev] for addr, ev in sorted(a.jump_evidence.items())
        },
        "kcfi_checks": _hex(a.kcfi_checks),
        "jump_tables": [
            {
                "site": f"{jt.site:#x}",
                "table": f"{jt.form.table:#x}" if jt.form.table is not None else None,
                "base": f"{jt.form.base:#x}",
                "entry_size": jt.form.size,
                "bound": jt.form.bound,
                "targets": _hex(jt.targets),
            }
            for jt in a.jump_tables
        ],
        **jit.report_json(a),  # JIT engines' own findings (jit/__init__.py)
    }


def summary(a: Analysis) -> str:
    img, dis, t = a.image, a.dis, a.targets
    kinds = Counter(k.value for k in a.branches.values())
    gap_bytes = sum(g.end - g.start for g in dis.gaps)
    bounded = sum(jt.form.bound is not None for jt in a.jump_tables)
    lines = [
        f"{img.path}: {img.kind}, build-id {img.build_id or '-'}, analyzed in {a.seconds:.1f}s",
        f"  instructions  {len(dis)} ({len(a.reachable)} reachable), {dis.rounds} sweep rounds,"
        f" {len(dis.gaps)} gaps ({gap_bytes} bytes)",
        "  targets       " + "  ".join(f"{c.name} {t.count(c)}" for c in TargetClass),
        f"  jump tables   {len(a.jump_tables)} ({bounded} with a bound check)",
        "  branch sites  " + "  ".join(f"{k.value} {kinds.get(k.value, 0)}" for k in BranchKind),
    ]
    if a.kcfi_checks:
        lines.append(f"  kCFI          {len(a.kcfi_checks)} type-check sites: built with -fsanitize=kcfi, not supported")
    if t.misaligned:
        lines.append(f"  misaligned    {len(t.misaligned)} candidate targets are not instruction boundaries")
    lines += [f"  {line}" for line in jit.report_lines(a)]
    return "\n".join(lines)

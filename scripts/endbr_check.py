#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Compare the CALL table with the compiler's own record of indirect-call targets: endbr64.

    uv run scripts/endbr_check.py FILE...

A module built with -fcf-protection (the Ubuntu default) starts with `endbr64` every function
whose address may be taken, and places one after calls to returns_twice functions (setjmp,
vfork). The CET IBT property says the whole module was built that way. That is an
independent estimate of where indirect calls and jumps may land, so for each module this
reports:
- where its reachable endbr64 instructions are: PLT entries, function entries (FDE starts),
  right after a call (setjmp-style returns), elsewhere;
- CALL-class targets (ES|CK|CC) without endbr64, by class: under IBT such a target would
  fault on an indirect call, so these are either jump-table targets (reached by `notrack`
  jumps) or candidates the analysis keeps that the compiler did not mark;
- endbr64 sites outside the CALL class: functions the compiler thought might be
  address-taken but no code pointer to them was found (static functions whose address is
  never taken still get one; the CALL table is smaller than IBT's set, not wrong).
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from bincfi.analysis.module import analyze  # noqa: E402
from bincfi.analysis.targets import CALL_CLASS, TargetClass  # noqa: E402
from bincfi.disasm import Flow  # noqa: E402
from bincfi.elf import ElfImage  # noqa: E402

T = TargetClass
PLT = (".plt", ".plt.sec", ".plt.got")


def study(path: str) -> None:
    image = ElfImage.from_path(path)
    a = analyze(image)
    dis = a.dis
    plt = [(s.addr, s.end) for n in PLT if (s := image.section(n))]
    starts = set(a.eh.function_starts)
    endbr = {i.addr for i in dis if i.mnemonic == "endbr64" and i.addr in a.reachable}
    where = Counter()
    for e in endbr:
        prev = dis.containing(e - 1)
        if any(lo <= e < hi for lo, hi in plt):
            where["PLT"] += 1
        elif e in starts:
            where["function entry"] += 1
        elif prev is not None and prev.flow is Flow.CALL and prev.end == e:
            where["after a call"] += 1
        else:
            where["elsewhere"] += 1
    branches = Counter(
        ("notrack " if "notrack" in i.prefixes else "") + i.mnemonic
        for i in dis if i.indirect and i.addr in a.reachable and i.flow in (Flow.CALL, Flow.JMP)
    )
    call = a.targets.of_class(CALL_CLASS)
    missing = Counter()
    for x in call - endbr:
        c = a.targets.classes[x]
        missing["+".join(k.name for k in (T.ES, T.CK, T.CC) if c & k)] += 1
    no_endbr = sum(1 for f in starts if (i := dis.at(f)) is not None and i.mnemonic != "endbr64")
    print(f"== {path} (IBT property: {'yes' if image.x86_features & 1 else 'no'})")
    print(f"  functions (FDE starts) {len(starts)}, without endbr64 {no_endbr}")
    print(f"  endbr64 {len(endbr)}: " + ", ".join(f"{k} {v}" for k, v in where.most_common()))
    print("  indirect branches: " + ", ".join(f"{k} {v}" for k, v in sorted(branches.items())))
    print(f"  CALL table {len(call)}, without endbr64 {sum(missing.values())}"
          + (f" ({', '.join(f'{k} {v}' for k, v in missing.most_common())})" if missing else ""))
    print(f"  endbr64 not in the CALL table: {len(endbr - call)}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    for p in ap.parse_args().files:
        study(p)
    return 0


if __name__ == "__main__":
    sys.exit(main())

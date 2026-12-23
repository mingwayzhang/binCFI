#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Check the analysis of a module that has no published symbols against ground truth taken
from its own unwind tables.

    uv run scripts/fde_truth.py FILE...
    uv run scripts/fde_truth.py /usr/lib/x86_64-linux-gnu/libstdc++.so.6

Every `.eh_frame` FDE and every sized `.dynsym` function gives a function range. Compiler
output has no data inside functions, so decoding each range linearly from its start gives
its true instruction boundaries, and the instruction after each call in them is a true
return address (tests/groundtruth.py, the same truth the libc6-dbg tests use). The script
reports how much of `.text` that covers, what lies outside (padding, and code without unwind
information such as crtstuff), and any difference from the analysis: instruction boundaries
inside the ranges and missed return addresses. Use it where neither a -dbg package nor
debuginfod has symbols (libstdc++ 14 from the toolchain backport, for one).

Exit status 1 when the analysis differs from the truth.
"""

from __future__ import annotations

import argparse
import bisect
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(REPO / "src"), str(REPO)]

from elftools.elf.elffile import ELFFile  # noqa: E402

from bincfi.analysis.module import analyze  # noqa: E402
from bincfi.analysis.targets import TargetClass  # noqa: E402
from bincfi.disasm.insn import from_capstone, make_decoder  # noqa: E402
from bincfi.elf import ElfImage  # noqa: E402
from tests.analysis.test_groundtruth import boundary_mismatches  # noqa: E402
from tests.groundtruth import decode_functions  # noqa: E402


class _Sym(dict):
    """The parts of a pyelftools symbol that decode_functions reads."""

    @property
    def name(self) -> str:
        return self["name"]


def _sym(name: str, value: int, size: int) -> _Sym:
    return _Sym(st_value=value, st_size=size, st_info={"type": "STT_FUNC"}, st_shndx=1, name=name)


def unwind_symbols(path: str) -> tuple[list[_Sym], tuple[int, int]]:
    syms = []
    with open(path, "rb") as f:
        elf = ELFFile(f)
        if elf.has_dwarf_info() or elf.get_section_by_name(".eh_frame"):
            for e in elf.get_dwarf_info(follow_links=False).EH_CFI_entries():
                if type(e).__name__ == "FDE":
                    start, size = e.header["initial_location"], e.header["address_range"]
                    if b"S" in (e.cie.header.get("augmentation") or b""):
                        # DIS-2: a signal-frame FDE starts one byte before its code.
                        start, size = start + 1, size - 1
                    syms.append(_sym(f"fde@{start:x}", start, size))
        dynsym = elf.get_section_by_name(".dynsym")
        for s in dynsym.iter_symbols() if dynsym else ():
            if s["st_info"]["type"] in ("STT_FUNC", "STT_GNU_IFUNC") and s["st_size"] and s["st_shndx"] != "SHN_UNDEF":
                syms.append(_sym(s.name, s["st_value"], s["st_size"]))
        text = elf.get_section_by_name(".text")
        return syms, (text["sh_addr"], text["sh_addr"] + text["sh_size"])


def check(path: str) -> bool:
    image = ElfImage.from_path(os.path.realpath(path))
    syms, (lo, hi) = unwind_symbols(image.path)
    truth = decode_functions(image, syms)
    covered, pos, gaps = 0, lo, []
    for _, s, e in sorted(truth.functions, key=lambda f: f[1]):
        if s > pos:
            gaps.append((pos, s))
        covered += max(0, e - max(s, pos))
        pos = max(pos, e)
    if pos < hi:
        gaps.append((pos, hi))
    md = make_decoder()

    def padding(s: int, e: int) -> bool:
        insns = [from_capstone(c) for c in md.disasm(image.read(s, e - s), s)]
        return bool(insns) and insns[-1].end == e and all(i.mnemonic.startswith(("nop", "int3", "xchg")) for i in insns)

    other = [(s, e) for s, e in gaps if not padding(s, e)]
    a = analyze(image)
    mismatches = boundary_mismatches(truth, a)
    missed_ra = sorted(truth.return_addresses - a.targets.of_class(TargetClass.RA))
    ours = sorted(i.addr for i in a.dis)
    print(f"{path}: {len(truth.functions)} ranges ({len(truth.undecodable)} undecodable, {len(truth.ambiguous)} ambiguous)")
    print(f"  .text {hi - lo} bytes, {100 * covered / (hi - lo):.2f}% in ranges; outside: {len(gaps) - len(other)} padding runs,"
          f" {len(other)} other ({sum(e - s for s, e in other)} bytes)")
    for s, e in other[:8]:
        n = bisect.bisect_left(ours, e) - bisect.bisect_left(ours, s)
        print(f"    {s:#x}-{e:#x}: {e - s} bytes, the analysis decoded {n} instructions there")
    print(f"  boundary differences {len(mismatches)}, missed return addresses {len(missed_ra)}")
    for m in mismatches[:10]:
        print(f"    {m}")
    if missed_ra:
        print(f"    missed: {', '.join(map(hex, missed_ra[:10]))}")
    return not mismatches and not missed_ra


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    args = ap.parse_args()
    ok = [check(p) for p in args.files]
    return 0 if all(ok) else 1


if __name__ == "__main__":
    sys.exit(main())

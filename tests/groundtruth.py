# SPDX-License-Identifier: BSD-2-Clause
"""Ground truth for analysis tests, from symbols and link-time relocations.

Sources, independent of the analysis under test:

- Function extents: FUNC symbols with a size (.symtab of a `.gt` corpus build, or a
  libc6-dbg debug file). Compiler output has no data inside functions, so decoding each
  function linearly from its start gives its true instruction boundaries. OBJECT symbols
  inside code mark data (hand-written assembly in the corpus) and are skipped.
- Return addresses: the instruction after every call in that truth.
- Address-taken code: link-time relocations kept by `--emit-relocs` that are not direct
  calls or jumps (`lea func(%rip)`, `mov $func`, GOT references, pointers in data).
- Jump-table targets: relocations in .rodata. Absolute tables (non-PIE) carry the target
  directly. Relative tables store `case - table`; the table starts are the .rodata addresses
  that code loads with a RIP-relative `lea`, so the target is that start plus the entry.
  Tables in .text (corpus assembly) are OBJECT symbols named `*_jt`.
"""

from __future__ import annotations

import bisect
import io
import os
from dataclasses import dataclass, field
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from bincfi.disasm import Flow, Insn
from bincfi.disasm.insn import LEGACY_PREFIXES, from_capstone, make_decoder, prefix_insn
from bincfi.elf import ElfImage
from bincfi.elf import constants as C

SKIP_RELA = (".rela.eh_frame", ".rela.gcc_except_table", ".rela.debug", ".rela.note", ".rela.comment")
GOT_TYPES = {C.R_X86_64_GOTPCREL, C.R_X86_64_GOTPCRELX, C.R_X86_64_REX_GOTPCRELX}


@dataclass
class Truth:
    functions: list[tuple[str, int, int]] = field(default_factory=list)  # fully decoded
    undecodable: list[str] = field(default_factory=list)  # functions whose truth is unknown
    ambiguous: list[str] = field(default_factory=list)  # a direct branch lands mid-instruction
    data: list[tuple[int, int]] = field(default_factory=list)  # OBJECT ranges inside code
    insns: list[Insn] = field(default_factory=list)
    return_addresses: set[int] = field(default_factory=set)
    code_refs: set[int] = field(default_factory=set)
    table_targets: set[int] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)

    @property
    def boundaries(self) -> set[int]:
        return {i.addr for i in self.insns}

    def in_function(self, addr: int) -> bool:
        return any(s <= addr < e for _, s, e in self.functions)


def _symbols(elf: ELFFile):
    tab = elf.get_section_by_name(".symtab")
    return list(tab.iter_symbols()) if tab is not None else []


def _split_prefix_skips(image: ElfImage, md, insns: list[Insn], start: int, end: int) -> list[Insn] | None:
    """Apply the disassembly's convention for branches past a prefix (`je 1f; lock;
    1: cmpxchg`): a `.byte` prefix record plus the bare instruction. Returns None if some
    other direct branch in the function lands inside an instruction: the linear decode is
    then not trustworthy (hand-written assembly with data after a noreturn call)."""
    addrs = [i.addr for i in insns]  # already in address order
    starts = set(addrs)
    split: dict[int, int] = {}  # instruction start -> branch target inside it
    for i in insns:
        t = i.target
        if t is None or not start <= t < end or t in starts:
            continue
        outer = insns[bisect.bisect_right(addrs, t) - 1]
        raw = image.read(outer.addr, t - outer.addr)
        if all(b in LEGACY_PREFIXES for b in raw):
            split[outer.addr] = t
        else:
            return None
    out = []
    for i in insns:
        t = split.get(i.addr)
        if t is None:
            out.append(i)
            continue
        out.append(prefix_insn(i.addr, image.read(i.addr, t - i.addr)))
        out.append(from_capstone(next(md.disasm(image.read(t, i.end - t), t, 1))))
    return out


def decode_functions(image: ElfImage, symbols) -> Truth:
    truth = Truth()
    md = make_decoder()
    data = sorted(
        (s["st_value"], s["st_value"] + s["st_size"])
        for s in symbols
        if s["st_info"]["type"] == "STT_OBJECT" and s["st_size"] and image.in_code(s["st_value"])
    )
    truth.data = data
    funcs: dict[int, tuple[str, int]] = {}
    for s in symbols:
        if s["st_info"]["type"] in ("STT_FUNC", "STT_GNU_IFUNC") and s["st_size"] and s["st_shndx"] != "SHN_UNDEF":
            start = s["st_value"]
            if image.in_code(start) and s["st_size"] > funcs.get(start, ("", 0))[1]:
                funcs[start] = (s.name, s["st_size"])
    seen: set[int] = set()
    for start, (name, size) in sorted(funcs.items()):
        end = start + size
        # Skip OBJECT ranges inside the function: decode the pieces in between.
        pieces, pos = [], start
        for ds, de in data:
            if de <= start or ds >= end:
                continue
            if ds > pos:
                pieces.append((pos, ds))
            pos = max(pos, de)
        if pos < end:
            pieces.append((pos, end))
        decoded: list[Insn] = []
        ok = True
        for ps, pe in pieces:
            insns = [from_capstone(ci) for ci in md.disasm(image.read(ps, pe - ps), ps)]
            if not insns or insns[-1].end != pe:
                ok = False
                break
            decoded += insns
        if not ok:
            truth.undecodable.append(name)
            continue
        decoded = _split_prefix_skips(image, md, decoded, start, end)
        if decoded is None:
            truth.ambiguous.append(name)
            continue
        truth.functions.append((name, start, end))
        for i in decoded:
            if i.addr not in seen:
                seen.add(i.addr)
                truth.insns.append(i)
    truth.insns.sort(key=lambda i: i.addr)
    bounds = truth.boundaries
    for i in truth.insns:
        if i.flow is Flow.CALL and i.end in bounds:  # not after a final noreturn call
            truth.return_addresses.add(i.end)
    return truth


def corpus_truth(gt_path: Path) -> Truth:
    """Truth for a corpus `.gt` build (symbols + --emit-relocs)."""
    image = ElfImage.from_path(gt_path)
    elf = ELFFile(io.BytesIO(image.data))
    symbols = _symbols(elf)
    truth = decode_functions(image, symbols)
    starts = [i.addr for i in truth.insns]

    def insn_at(p: int) -> Insn | None:
        k = bisect.bisect_right(starts, p) - 1
        if k >= 0 and truth.insns[k].addr <= p < truth.insns[k].end:
            return truth.insns[k]
        return None

    rodata = [s for s in elf.iter_sections() if s.name.startswith(".rodata") and s["sh_addr"]]

    def in_rodata(a: int) -> bool:
        return any(s["sh_addr"] <= a < s["sh_addr"] + s["sh_size"] for s in rodata)

    table_bases = sorted(
        {i.rip_ref for i in truth.insns if i.mnemonic == "lea" and i.rip_ref is not None and in_rodata(i.rip_ref)}
    )

    for sec in elf.iter_sections():
        if not isinstance(sec, RelocationSection) or sec["sh_flags"] & C.SHF_ALLOC:
            continue  # dynamic relocations are not ground truth
        if sec.name.startswith(SKIP_RELA):
            continue
        symtab = elf.get_section(sec["sh_link"])
        applies_to = elf.get_section(sec["sh_info"])
        if not applies_to["sh_flags"] & C.SHF_ALLOC:
            continue  # never loaded, so never a run-time pointer (RHEL's annobin notes: TC-3)
        in_text = bool(applies_to["sh_flags"] & C.SHF_EXECINSTR)
        for r in sec.iter_relocations():
            sym = symtab.get_symbol(r["r_info_sym"])
            if sym["st_shndx"] == "SHN_UNDEF":
                continue
            s_val, a, p, t = sym["st_value"], r["r_addend"], r["r_offset"], r["r_info_type"]
            if in_text:
                insn = insn_at(p)
                if insn is None or (insn.target is not None and insn.flow in (Flow.CALL, Flow.JMP, Flow.JCC)):
                    continue
                if t in GOT_TYPES:
                    ref = s_val  # the GOT slot holds the symbol's address
                elif insn.mnemonic == "lea":
                    ref = insn.rip_ref
                elif t in (C.R_X86_64_32, C.R_X86_64_32S, C.R_X86_64_64) and (s_val + a) & 0xFFFFFFFFFFFFFFFF in {
                    imm & 0xFFFFFFFFFFFFFFFF for imm in insn.imms
                }:
                    ref = s_val + a  # mov $func, %edi
                else:
                    continue
                if ref is not None and image.in_code(ref):
                    truth.code_refs.add(ref)
                continue
            if t in (C.R_X86_64_64, C.R_X86_64_32, C.R_X86_64_32S):
                target = (s_val + a) & 0xFFFFFFFFFFFFFFFF
                if image.in_code(target):
                    truth.code_refs.add(target)
                    if in_rodata(p) and not any(target == f[1] for f in truth.functions):
                        truth.table_targets.add(target)  # absolute table entry (not a function)
            elif t == C.R_X86_64_PC32 and in_rodata(p):
                k = bisect.bisect_right(table_bases, p) - 1
                if k < 0:
                    truth.notes.append(f"relative entry at {p:#x} before any table start")
                    continue
                target = (table_bases[k] + image.read_i32(p)) & 0xFFFFFFFFFFFFFFFF
                if target in truth.boundaries:
                    truth.table_targets.add(target)
                else:
                    truth.notes.append(f"relative entry at {p:#x} -> {target:#x} is not an instruction")
    # Tables inside .text, marked by the corpus assembly.
    for s in symbols:
        if s["st_info"]["type"] == "STT_OBJECT" and s.name.endswith("_jt") and image.in_code(s["st_value"]):
            base = s["st_value"]
            for off in range(0, s["st_size"], 4):
                truth.table_targets.add((base + image.read_i32(base + off)) & 0xFFFFFFFFFFFFFFFF)
    return truth


DEBUGINFO_CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "bincfi" / "debuginfo"


def debug_file_for(image: ElfImage) -> Path | None:
    """The detached debug file for `image`, by build-id: installed by a -dbg package, or
    fetched into the cache by scripts/fetch_debuginfo.py."""
    bid = image.build_id
    if not bid:
        return None
    for p in (Path("/usr/lib/debug/.build-id") / bid[:2] / f"{bid[2:]}.debug", DEBUGINFO_CACHE / f"{bid}.debug"):
        if p.exists():
            return p
    return None


def debug_truth(image: ElfImage) -> Truth | None:
    """Boundary and return-address truth from a detached debug file's symbols."""
    dbg = debug_file_for(image)
    if dbg is None:
        return None
    with open(dbg, "rb") as f:
        elf = ELFFile(io.BytesIO(f.read()))
        return decode_functions(image, _symbols(elf))


def function_ranges(debug: Path) -> dict[str, tuple[int, int]]:
    """Function symbols of a detached debug file: name -> [start, end)."""
    with open(debug, "rb") as f:
        elf = ELFFile(io.BytesIO(f.read()))
        out = {}
        for s in _symbols(elf):
            if s["st_info"]["type"] == "STT_FUNC" and s["st_value"] and s["st_size"]:
                out.setdefault(s.name, (s["st_value"], s["st_value"] + s["st_size"]))
        return out


def tail_call_returns(debug: Path) -> set[int]:
    """Where the compiler recorded a tail call (DW_TAG_call_site with DW_AT_call_tail_call):
    the address after the jump. Read with readelf, which is much faster than pyelftools on
    libc's debug information."""
    import subprocess

    proc = subprocess.Popen(["readelf", "--debug-dump=info", str(debug)], stdout=subprocess.PIPE, text=True, errors="replace")
    assert proc.stdout is not None
    out: set[int] = set()
    in_site, pc, tail = False, None, False
    for line in proc.stdout:
        if "Abbrev Number" in line:
            if in_site and tail and pc is not None:
                out.add(pc)
            in_site = "call_site)" in line and "parameter" not in line
            pc, tail = None, False
        elif in_site:
            if "DW_AT_call_return_pc" in line or "DW_AT_low_pc" in line:
                pc = int(line.rsplit(":", 1)[1].strip(), 16)
            elif "tail_call" in line:
                tail = True
    if in_site and tail and pc is not None:
        out.add(pc)
    proc.wait()
    return out

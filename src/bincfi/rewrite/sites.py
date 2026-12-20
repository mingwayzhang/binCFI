# SPDX-License-Identifier: BSD-2-Clause
"""Per-site metadata of a rewritten module (`.bincfi.sites`), and relaxing sites in a new copy.

Every indirect call, PLT jump and indirect jump of the original is translated into a call
to one of the module's lookup routines (runtime/lookup.s); which routine it calls is the
site's policy. `.bincfi.sites` is a non-allocated section (not mapped at run time) that
records, per site, the label the analysis gave it, the evidence for that label, and where
the call into the lookup routine is. That makes a policy decision visible, explainable, and
changeable without re-instrumenting: relaxing a jump retargets the rel32 of its call from
`__bincfi_tail`/`__bincfi_jtab` (CALL table only) to `__bincfi_ij` (CALL table, then RET
table). The three jump routines share one calling protocol, so the rest of the site stays
as it is. Returns have a single policy and no records.

Section layout (little-endian):

    header   char magic[4] "BCST", u16 version (1), u16 record size (16), u32 count, u32 0
    record   u32 site       original module offset of the branch
             u32 call       module offset of the `call rel32` into the lookup routine
             u8  kind       KIND_CODES
             u8  routine    index into ROUTINES: what the call targets now
             u8  evidence   analysis.targets.JumpEvidence bits (indirect jumps only)
             u8  flags      bit 0: relaxed by an override
             u32 0

Records are sorted by site. The binCFI header (rewrite/emit.py) gives the routines' entry
points and counts the relaxed sites.

Relaxing changes the file, never a running process: write the result to a new file and
rename it over the old one (a private mapping still follows the file for pages the process
has not written, so writing a mapped file in place would change code under running
processes). There is no run-time switch that relaxes a site.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from bincfi.analysis.targets import BranchKind, JumpEvidence
from bincfi.elf import ElfImage
from bincfi.elf import constants as C

SECTION = ".bincfi.sites"
MAGIC = b"BCST"
VERSION = 1
RECORD_SIZE = 16
_HEADER = struct.Struct("<4sHHII")
_RECORD = struct.Struct("<IIBBBBI")

# Lookup routines, by routine code, and where the binCFI header keeps their entry points.
ROUTINES = ("ret", "plt", "icall", "ij", "tail", "jtab")
ROUTINE_HEADER_OFFSET = {"ret": 48, "plt": 52, "icall": 56, "ij": 60, "tail": 72, "jtab": 76}
HEADER_RELAXED_COUNT = 80  # u32: number of relaxed sites

KIND_CODES = {BranchKind.IJ: 1, BranchKind.IC: 2, BranchKind.PLT: 3, BranchKind.TAIL: 4, BranchKind.JTAB: 5}
_KIND_BY_CODE = {v: k for k, v in KIND_CODES.items()}
DEFAULT_ROUTINE = {BranchKind.IJ: "ij", BranchKind.IC: "icall", BranchKind.PLT: "plt", BranchKind.TAIL: "tail", BranchKind.JTAB: "jtab"}
# Sites that use the jump protocol; any of them can be moved to __bincfi_ij.
RELAXABLE = frozenset({BranchKind.IJ, BranchKind.TAIL, BranchKind.JTAB})
RELAXED_ROUTINE = "ij"
FLAG_RELAXED = 1

ROUTINE_TABLES = {
    "ret": "RET",
    "plt": "CALL",
    "icall": "CALL",
    "ij": "CALL, then RET",
    "tail": "CALL",
    "jtab": "CALL",
}


class SiteError(Exception):
    pass


@dataclass(frozen=True)
class Site:
    site: int
    call: int
    kind: BranchKind
    routine: str
    evidence: JumpEvidence
    relaxed: bool

    @property
    def tables(self) -> str:
        return ROUTINE_TABLES[self.routine]


def record(site: int, call_expr: str, kind: BranchKind, routine: str, evidence: int, relaxed: bool) -> list[str]:
    """Assembler lines for one record; `call_expr` is the call's module offset as an
    expression `as` resolves."""
    return [
        f"\t.long {site:#x}, {call_expr}",
        f"\t.byte {KIND_CODES[kind]}, {ROUTINES.index(routine)}, {int(evidence)}, {FLAG_RELAXED if relaxed else 0}",
        "\t.long 0",
    ]


def header_lines(count: int) -> list[str]:
    return [f'\t.ascii "{MAGIC.decode()}"', f"\t.short {VERSION}, {RECORD_SIZE}", f"\t.long {count}, 0"]


def parse(blob: bytes) -> list[Site]:
    if len(blob) < _HEADER.size:
        raise SiteError(f"{SECTION} is truncated")
    magic, version, size, count, _ = _HEADER.unpack_from(blob)
    if magic != MAGIC or version != VERSION or size != RECORD_SIZE:
        raise SiteError(f"{SECTION}: unknown format (magic {magic!r}, version {version}, record size {size})")
    if len(blob) < _HEADER.size + count * RECORD_SIZE:
        raise SiteError(f"{SECTION} is truncated")
    out = []
    for k in range(count):
        site, call, kind, routine, evidence, flags, _ = _RECORD.unpack_from(blob, _HEADER.size + k * RECORD_SIZE)
        if kind not in _KIND_BY_CODE or routine >= len(ROUTINES):
            raise SiteError(f"{SECTION}: bad record for site {site:#x}")
        out.append(Site(site, call, _KIND_BY_CODE[kind], ROUTINES[routine], JumpEvidence(evidence), bool(flags & FLAG_RELAXED)))
    return out


class RewrittenModule:
    """A rewritten file's binCFI header and site records, read from its bytes."""

    def __init__(self, data: bytes, label: str = "<memory>"):
        self.data = data
        self.label = label
        self.image = ElfImage(data, label)
        hdr = [s for s in self.image.segments if s.type in (C.PT_BINCFI, "PT_BINCFI")]
        if not hdr:
            raise SiteError(f"{label}: not rewritten by binCFI (no PT_BINCFI)")
        self.header_offset = hdr[0].offset
        if data[self.header_offset : self.header_offset + 6] != b"BINCFI":
            raise SiteError(f"{label}: bad binCFI header")
        self.format = struct.unpack_from("<I", data, self.header_offset + 8)[0]
        sec = self.image.section(SECTION)
        if sec is None:
            raise SiteError(f"{label}: no {SECTION} section (rewritten by an older binCFI?)")
        self.section_offset = sec.offset
        self.sites = parse(data[sec.offset : sec.offset + sec.size])

    @classmethod
    def from_path(cls, path) -> RewrittenModule:
        with open(path, "rb") as f:
            return cls(f.read(), str(path))

    def header_u32(self, off: int) -> int:
        return struct.unpack_from("<I", self.data, self.header_offset + off)[0]

    def routine_entry(self, name: str) -> int:
        return self.header_u32(ROUTINE_HEADER_OFFSET[name])

    @property
    def relaxed_count(self) -> int:
        return self.header_u32(HEADER_RELAXED_COUNT)

    def site(self, addr: int) -> Site | None:
        for s in self.sites:
            if s.site == addr:
                return s
        return None

    def call_target(self, s: Site) -> int:
        """Module offset the site's call currently goes to, read from the code."""
        off = self.image.vaddr_to_offset(s.call)
        if off is None or self.data[off] != 0xE8:
            raise SiteError(f"{self.label}: site {s.site:#x}: no call at {s.call:#x}")
        return s.call + 5 + struct.unpack_from("<i", self.data, off + 1)[0]

    def with_relaxed(self, relaxed: set[int]) -> bytes:
        """The file's bytes with exactly the jumps in `relaxed` (original addresses) moved to
        __bincfi_ij and every other site on its label's routine."""
        by_site = {s.site: s for s in self.sites}
        for addr in sorted(relaxed):
            s = by_site.get(addr)
            if s is None:
                raise SiteError(f"{self.label}: {addr:#x} is not an indirect branch site")
            if s.kind not in RELAXABLE:
                raise SiteError(f"{self.label}: {addr:#x} is an {s.kind.value} site; only indirect jumps can be relaxed")
        out = bytearray(self.data)
        for k, s in enumerate(self.sites):
            want = RELAXED_ROUTINE if s.site in relaxed else DEFAULT_ROUTINE[s.kind]
            now = self.call_target(s)
            if now != self.routine_entry(s.routine):
                raise SiteError(f"{self.label}: site {s.site:#x}: its call does not reach __bincfi_{s.routine}")
            if want != s.routine:
                off = self.image.vaddr_to_offset(s.call)
                assert off is not None
                struct.pack_into("<i", out, off + 1, self.routine_entry(want) - (s.call + 5))
            rec = self.section_offset + _HEADER.size + k * RECORD_SIZE
            out[rec + 9] = ROUTINES.index(want)
            out[rec + 11] = FLAG_RELAXED if s.site in relaxed else 0
        struct.pack_into("<I", out, self.header_offset + HEADER_RELAXED_COUNT, len(relaxed))
        return bytes(out)


def describe(s: Site) -> str:
    ev = ", ".join(f.name.lower().replace("_", " ") for f in JumpEvidence if f in s.evidence) or "-"
    relaxed = " (relaxed)" if s.relaxed else ""
    return f"{s.site:#x}  {s.kind.value:<5s}  {s.tables:<15s}{relaxed}  evidence: {ev}"

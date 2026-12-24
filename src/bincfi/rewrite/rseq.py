# SPDX-License-Identifier: BSD-2-Clause
"""rseq critical sections (docs/syscalls.md §0, rseq; docs/cases.md LDR-25).

A thread registers a `struct rseq` with the kernel and a signature (RSEQ_SIG). To enter a
critical section the program stores the address of a descriptor {u32 version 0, u32 flags,
u64 start_ip, u64 post_commit_offset, u64 abort_ip} into the area's `rseq_cs` field. When the
kernel preempts or signals the thread with its RIP in [start_ip, start_ip +
post_commit_offset), it checks that the 4 bytes before abort_ip are the signature and moves
RIP to abort_ip.

Under binCFI the interrupted RIP is translated and a descriptor's range original, so the
kernel would never abort a section: silently, since kernels up to 6.18 check the signature
only for a RIP inside the range, and later ones clear an outside descriptor without a check.
A copy therefore makes the program store a translated descriptor instead:

  - abort handlers: the code-pointer targets (CK) with RSEQ_SIG in the 4 bytes before them;
  - descriptors: records in data that name an abort handler as abort_ip, with start_ip and
    post_commit_offset at instruction boundaries and abort_ip outside the range;
  - each descriptor's translation lives in the copy's link page, at LINK_AREA plus its
    distance from the first descriptor (so descriptors keep their relative places): start'
    and abort' are the translations of start_ip and abort_ip, post_commit' the length of the
    section's translation (translations are in address order, and nothing is placed inside
    one: emit.py). The rewriter writes them module-relative; the loader adds the load base
    when it fills the link page (rt.c fill_link);
  - every `lea` that materializes a descriptor's address gets its translation's instead.

The module is refused (RewriteError) when this cannot be complete: an abort handler that no
descriptor in data names, or whose address code takes (a descriptor built at run time); a
descriptor that other data points at (only `__rseq_cs_ptr_array`, a list for tools, may) or
that code uses other than through a `lea`; an instruction in a section that does not
translate to one instruction; more descriptors than fit.

The emitter also writes RSEQ_SIG before each translated abort handler, and nowhere else: a
copied `mov $RSEQ_SIG, %reg` becomes `mov $(RSEQ_SIG - 1), %reg; lea 1(%reg), %reg`, and the
rewriter reports any other occurrence in the executable segment (stray_signatures). The
loader lets threads register only RSEQ_SIG (rt.c), so a forged descriptor can send the
kernel only to a translated abort handler.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from bincfi.analysis.module import Analysis
from bincfi.analysis.targets import TargetClass
from bincfi.disasm import Flow
from bincfi.elf import constants as C

RSEQ_SIG = 0x53053053
SIGNATURE = struct.pack("<I", RSEQ_SIG)
DESCRIPTOR = 32
LINK_AREA = 2048  # offset of the translated descriptors in the link page (emit.py)
LINK_AREA_SIZE = 2048
POINTER_ARRAY = "__rseq_cs_ptr_array"
MAX_SECTION = 4096  # bytes: longer ranges are not taken for descriptors


class RseqError(Exception):
    pass


@dataclass(frozen=True)
class CriticalSection:
    descriptor: int
    flags: int
    start: int
    end: int  # start + post_commit_offset
    abort: int


@dataclass
class RseqPlan:
    sections: list[CriticalSection]
    first: int  # the lowest descriptor address
    # instruction -> (descriptor whose address it takes, the field holding it: "rip", "imm" or
    # "disp"), redirected to the descriptor's translation
    refs: dict[int, tuple[int, str]] = field(default_factory=dict)
    inside: set[int] = field(default_factory=set)  # instructions in a section

    def link_offset(self, descriptor: int) -> int:
        return LINK_AREA + descriptor - self.first

    @property
    def span(self) -> int:
        return max(self.link_offset(s.descriptor) for s in self.sections) + DESCRIPTOR - LINK_AREA


def _pointer_words(a: Analysis, lo: int, hi: int) -> dict[int, int]:
    """Data words holding an address in [lo, hi): location -> value. Relocations in a
    position-independent module, aligned words of the allocated data otherwise."""
    image = a.image
    out = {}
    if image.is_position_independent:
        for r in image.relocations:
            if r.type in C.LOCAL_ADDRESS_RELOCS:
                value = r.addend
            elif r.type == C.R_X86_64_64 and r.symbol is not None and r.symbol.defined and r.symbol.value:
                value = r.symbol.value + r.addend
            else:
                continue
            if lo <= value < hi:
                out[r.offset] = value
        return out
    for sec in image.sections:
        if not sec.allocated or sec.executable or sec.type == "SHT_NOBITS":
            continue
        start = (sec.addr + 7) & ~7
        data = image.read(start, max(0, sec.end - start) & ~7)
        for k, (value,) in enumerate(struct.iter_unpack("<Q", data)):
            if lo <= value < hi:
                out[start + 8 * k] = value
    return out


def _word(a: Analysis, words: dict[int, int], at: int) -> int:
    """A pointer-sized field: its relocation's value, or the bytes in the file."""
    return words[at] if at in words else a.image.read_u64(at)


def _section_of(a: Analysis, addr: int) -> str | None:
    return next((s.name for s in a.image.sections if s.allocated and s.contains(addr)), None)


def plan(a: Analysis) -> RseqPlan | None:
    """The module's critical sections, or None if it has no abort handler. Raises RseqError
    when they cannot all be translated."""
    image, dis = a.image, a.dis
    handlers = sorted(
        t for t, c in a.targets.classes.items()
        if c & TargetClass.CK and image.is_mapped(t - 4) and image.read(t - 4, 4) == SIGNATURE
    )
    if not handlers:
        return None
    code_lo = min(r.start for r in image.code_ranges)
    code_hi = max(r.end for r in image.code_ranges)
    code_words = _pointer_words(a, code_lo, code_hi)
    handler_set = set(handlers)

    sections: dict[int, CriticalSection] = {}
    for h in handlers:
        named = [w for w, v in code_words.items() if v == h]
        for w in named:
            d = w - 24
            try:
                version, flags = struct.unpack("<II", image.read(d, 8))
                start, length = _word(a, code_words, d + 8), image.read_u64(d + 16)
            except ValueError:
                continue
            end = start + length
            ok = (
                version == 0
                and 0 < length <= MAX_SECTION
                and dis.is_boundary(start)
                and (dis.is_boundary(end) or any(i.end == end for i in _range(dis, start, end)))
                and not start <= h < end
            )
            if not ok:
                raise RseqError(f"rseq: {h:#x} has the signature before it and is named at {w:#x}, which is no descriptor binCFI can translate")
            sections[d] = CriticalSection(d, flags, start, end, h)
        if not named:
            raise RseqError(f"rseq: abort handler at {h:#x} (signature before it) is named by no descriptor in data: one built at run time cannot be translated")

    # Code may take a handler's address only through a descriptor (else: built at run time)
    for insn in dis.insns:
        if insn.addr not in a.reachable:
            continue
        refs = {insn.rip_ref} if insn.rip_ref is not None else set()
        if not image.is_position_independent:
            refs |= {imm & 0xFFFFFFFFFFFFFFFF for imm in insn.imms}
        if refs & handler_set:
            raise RseqError(f"rseq: code at {insn.addr:#x} takes the address of abort handler {min(refs & handler_set):#x}: a descriptor built at run time cannot be translated")

    descs = sorted(sections)
    first = descs[0]
    p = RseqPlan([sections[d] for d in descs], first)
    for d in descs:
        if (d - first) % DESCRIPTOR or p.link_offset(d) + DESCRIPTOR > LINK_AREA + LINK_AREA_SIZE:
            raise RseqError(f"rseq: the descriptors at {first:#x}..{descs[-1]:#x} do not fit in the link page")

    # References to descriptors in code: every operand that takes exactly a descriptor's
    # address (a rip-relative `lea`; in position-dependent code an immediate, or a base-less
    # displacement in a `lea`, which may index the descriptors) is redirected to its
    # translation, so the program sees the descriptor moved wherever it takes that address:
    # crtstuff's empty TM clone table can end where a descriptor starts, and its code compares
    # both ends (docs/cases.md LDR-27). A field inside a descriptor, or a read or write of one,
    # is refused. In data, only the tools' pointer array may point at a descriptor.
    def descriptor_of(addr: int) -> int | None:
        return next((d for d in descs if d <= addr < d + DESCRIPTOR), None)

    for insn in dis.insns:
        if insn.addr not in a.reachable:
            continue
        found = []  # (address, field, taken as an address rather than accessed)
        if insn.rip_ref is not None:
            found.append((insn.rip_ref, "rip", insn.mnemonic == "lea"))
        if not image.is_position_independent:
            found += [(imm & 0xFFFFFFFFFFFFFFFF, "imm", True) for imm in insn.imms]
            m = insn.mem
            if m is not None and m.base is None and m.segment is None:
                found.append((m.disp & 0xFFFFFFFFFFFFFFFF, "disp", insn.mnemonic == "lea"))
        found = [(r, f, taken, descriptor_of(r)) for r, f, taken in found if descriptor_of(r) is not None]
        if not found:
            continue
        r, f, taken, d = found[0]
        if len(found) > 1 or r != d or not taken:
            raise RseqError(f"rseq: code at {insn.addr:#x} uses descriptor {d:#x} other than by taking its address")
        p.refs[insn.addr] = (d, f)
    for w, v in _pointer_words(a, first, descs[-1] + DESCRIPTOR).items():
        if descriptor_of(v) is not None and _section_of(a, w) != POINTER_ARRAY:
            raise RseqError(f"rseq: data at {w:#x} points at descriptor {descriptor_of(v):#x}: only {POINTER_ARRAY} may")

    # Each section translates instruction for instruction, so the kernel's range covers
    # exactly its translation and an abort sees the original state.
    for s in p.sections:
        for insn in _range(dis, s.start, s.end):
            if insn.flow not in (Flow.NONE, Flow.JCC, Flow.JMP) or insn.indirect:
                raise RseqError(f"rseq: the critical section at {s.start:#x} holds {insn}, which binCFI does not translate one for one")
            p.inside.add(insn.addr)
    return p


def _range(dis, start: int, end: int):
    k = dis.index_of(start)
    while k < len(dis.insns) and dis.insns[k].addr < end:
        yield dis.insns[k]
        k += 1


def descriptor_templates(p: RseqPlan, labels: dict[int, int], ends: dict[int, int]) -> bytes:
    """The link page's descriptor area (from LINK_AREA), module-relative: `labels` maps an
    original instruction to its translation, `ends` a section's start to the end of its
    translation."""
    area = bytearray(p.span)
    for s in p.sections:
        start = labels[s.start]
        struct.pack_into("<IIQQQ", area, p.link_offset(s.descriptor) - LINK_AREA, 0, s.flags, start, ends[s.start] - start, labels[s.abort])
    return bytes(area)


def stray_signatures(content: bytes, base: int, aborts: set[int]) -> list[int]:
    """Module-relative places in the executable segment's `content` (at `base`) where RSEQ_SIG
    appears other than right before a translated abort handler."""
    out, k = [], content.find(SIGNATURE)
    while k >= 0:
        if base + k + 4 not in aborts:
            out.append(base + k)
        k = content.find(SIGNATURE, k + 1)
    return out

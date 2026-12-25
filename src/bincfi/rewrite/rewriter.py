# SPDX-License-Identifier: BSD-2-Clause
"""Rewrite one module: analyze, emit, assemble, write a new file.

The original code is not changed at all: the copy keeps every original byte, and its
original segments are mapped without PROT_EXEC. Only the translated code runs; every
transfer into a module goes to a translation (docs/design.md, "No executable original
code").
"""

from __future__ import annotations

import os
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path

from bincfi.analysis.module import Analysis, analyze
from bincfi.elf import ElfImage, UnsupportedBinary
from bincfi.elf import writer
from bincfi.rewrite.assemble import assemble
from bincfi.rewrite import ehframe, jit, ldso, libffi, rseq, sites
from bincfi.rewrite.emit import HEADER_SIZE, EmitStats, emit_module, plan_layout


@dataclass
class RewriteResult:
    path: str
    output: str
    analysis: Analysis
    stats: EmitStats
    translation: dict[int, int]  # original -> translated, module-relative, every instruction
    segment: int
    code_start: int
    code_size: int
    original_code_bytes: int  # the original executable bytes, now mapped non-executable
    fdes_translated: int = 0  # translated FDEs in the copy's .eh_frame_hdr (rewrite/ehframe.py)
    fdes_skipped: dict[str, int] = field(default_factory=dict)  # reason -> original FDEs without one
    unwind_bytes: int = 0  # the new .eh_frame, LSDAs excluded, and .eh_frame_hdr
    rseq_sections: int = 0  # rseq critical sections given translated descriptors (rewrite/rseq.py)
    stray_signatures: list[int] = field(default_factory=list)  # RSEQ_SIG elsewhere than before an abort handler
    anchors: object = None  # M5d: analysis/anchors.py Anchors (hooks found, missing, unfollowed switches)
    jit: object = None  # rewrite/jit.py JitModule: a JIT engine's module, with entries at its allowed targets
    jit_report: str | None = None  # the engine line of the summary (also why a listed module is not one)
    exec_report: str | None = None  # requests of executable memory found (rewrite/jit.py exec_requests)
    seconds: dict[str, float] = field(default_factory=dict)

    def summary(self) -> str:
        a, s = self.analysis, self.stats
        kinds = ", ".join(f"{k} {v}" for k, v in sorted(s.kinds.items()))
        original = (
            f"unchanged but for {len(self.jit.entries)} JIT entries of 5 bytes, executable only in opted-in processes"
            if self.jit is not None
            else "unchanged and not executable"
        )
        lines = [
            f"{self.path} -> {self.output}",
            f"  {s.instructions} instructions: {kinds}",
            f"  new segment {self.segment:#x}, translated code + tables {self.code_size} bytes",
            f"  original code: {self.original_code_bytes} bytes, {original}; {len(a.targets.classes)} targets",
        ]
        if self.jit_report:
            lines.append(f"  JIT: {self.jit_report}")
        elif self.exec_report:
            lines.append(f"  {self.exec_report}; no JIT engine binCFI supports: denied at run time")
        skipped = sum(self.fdes_skipped.values())
        lines.append(
            f"  unwind tables: {self.fdes_translated} translated FDEs, {self.unwind_bytes} bytes"
            + (f"; {skipped} FDEs not translated (" + ", ".join(f"{k}: {v}" for k, v in sorted(self.fdes_skipped.items())) + ")" if skipped else "")
        )
        if self.rseq_sections:
            lines.append(f"  rseq: {self.rseq_sections} critical sections, translated descriptors in the link page")
        if self.stray_signatures:
            lines.append(
                f"  WARNING: the rseq signature appears at {len(self.stray_signatures)} other places in the executable segment"
                f" (first at {self.stray_signatures[0]:#x}): a forged rseq descriptor could enter there"
            )
        if self.anchors is not None:
            an = self.anchors
            if an.found:
                lines.append("  shadow stack anchors: " + ", ".join(f"{k} {len(v)}" for k, v in sorted(an.found.items())))
            for m in an.missing:
                lines.append(f"  WARNING: shadow stack: {m} (not followed: fails closed if it runs)")
            if an.switches:
                lines.append(
                    f"  WARNING: {len(an.switches)} stack switches binCFI does not follow (first at {an.switches[0]:#x}):"
                    " a return after one is a violation"
                )
        if s.unsupported_unreachable or s.bad_direct_targets or s.fallthrough_into_data:
            lines.append(
                f"  unreachable unsupported {len(s.unsupported_unreachable)}, branches to non-code "
                f"{len(s.bad_direct_targets)}, fall-through into data {len(s.fallthrough_into_data)}"
            )
        lines.append("  time " + ", ".join(f"{k} {v:.2f}s" for k, v in self.seconds.items()))
        return "\n".join(lines)


def rewrite(
    path: str | os.PathLike,
    output: str | os.PathLike,
    keep_asm: str | os.PathLike | None = None,
    annotate: bool = False,
    interp: str | None = None,
    relax: set[int] | frozenset[int] = frozenset(),
    debug_options: bool = False,
) -> RewriteResult:
    """`relax` lists indirect jumps (original addresses) that check both tables whatever
    their label (overrides; docs/design.md, "Policy"). `debug_options`: the runtime in the
    copy (ld.so's, or a static program's) honours BINCFI_DEBUG_SS."""
    path, output = Path(path), Path(output)
    if path.resolve() == output.resolve():
        raise ValueError("refusing to overwrite the original file")
    seconds: dict[str, float] = {}

    t = time.monotonic()
    original = path.read_bytes()
    image = ElfImage(original, path)
    a = analyze(image)
    seconds["analyze"] = time.monotonic() - t
    if a.kcfi_checks:
        raise UnsupportedBinary(
            f"{path}: built with kCFI (-fsanitize=kcfi), which binCFI does not support:"
            f" {len(a.kcfi_checks)} type-check site(s), the first at {a.kcfi_checks[0]:#x}, read hashes"
            " stored in the code before functions"
        )

    rt = None
    if ldso.is_ldso(image):
        layout = plan_layout(a, data_pages=1 + ldso.STATE_PAGES)
        rt = ldso.prepare(a, state=layout.data + ldso.PAGE)
    elif ldso.is_static_program(image):  # carries the runtime (docs/cases.md LDR-7)
        layout = plan_layout(a, data_pages=1 + ldso.STATE_PAGES)
        rt = ldso.prepare_static(a, state=layout.data + ldso.PAGE)
    else:
        layout = plan_layout(a)
    jm, jit_report = jit.identify(a) if rt is None else (None, None)
    exec_report = jit.request_summary(jit.exec_requests(a))

    t = time.monotonic()
    em = emit_module(
        a,
        layout,
        annotate=annotate or keep_asm is not None,
        ldso=rt,
        relax=frozenset(relax),
        ffi=libffi.find(a),
        debug_options=debug_options and rt is not None,
        jit=jm,
    )
    seconds["emit"] = time.monotonic() - t

    t = time.monotonic()
    asm = assemble(em.source, keep_asm)
    seconds["assemble"] = time.monotonic() - t

    t = time.monotonic()
    code = asm.text
    if code[:8] != b"BINCFI\0\0":
        raise AssertionError("assembled section does not start with the binCFI header")
    mapping = asm.sections[".bincfi.map"]
    translation = dict(struct.iter_unpack("<II", mapping))
    content, unwind = _unwind_tables(image, em, asm, translation)
    seg = writer.NewSegment(
        vaddr=em.layout.segment,
        phdr_space=em.layout.phdr_space,
        content=content,
        header_offset=0,
        header_size=HEADER_SIZE,
        extra_sections=[(".bincfi.map", mapping), (sites.SECTION, asm.sections[sites.SECTION])],
        code_size=len(code),
        alloc_sections=[(".bincfi.eh_frame", *unwind["eh_frame"]), (".bincfi.eh_frame_hdr", *unwind["hdr"])],
        eh_frame_hdr=unwind["hdr"],
    )
    link = bytearray(em.layout.data_size)
    if em.rseq is not None:
        # the translated rseq descriptors, module-relative: the loader adds the load base
        # when it fills the link page (rewrite/rseq.py; docs/cases.md LDR-25)
        ends = {s.start: em.layout.code + asm.symbols[f"__bincfi_rseq_end_{s.start:x}"] for s in em.rseq.sections}
        area = rseq.descriptor_templates(em.rseq, translation, ends)
        link[rseq.LINK_AREA : rseq.LINK_AREA + len(area)] = area
    aborts = {translation[s.abort] for s in em.rseq.sections} if em.rseq is not None else set()
    stray = rseq.stray_signatures(content, em.layout.code, aborts)
    rw = writer.DataSegment(vaddr=em.layout.data, content=bytes(link))
    entry = em.layout.code + asm.symbols["__bincfi_rt_start"] if rt is not None else None
    if jm is not None:
        original = jit.with_entries(image, original, {t: em.layout.code + asm.symbols[f"__bincfi_jit_g_{t:x}"] for t in jm.entries})
    data = writer.build(original, seg, rw, interp=interp, entry=entry)
    # Never setuid/setgid: granting privileges to the rewritten copy is the administrator's
    # decision (chmod), not a side effect of rewriting (docs/design.md, "Known gaps").
    writer.write_file(output, data, path.stat().st_mode & 0o1777)
    seconds["write"] = time.monotonic() - t

    return RewriteResult(
        path=str(path),
        output=str(output),
        analysis=a,
        stats=em.stats,
        translation=translation,
        segment=em.layout.segment,
        code_start=em.layout.code,
        code_size=len(code),
        original_code_bytes=sum(r.end - r.start for r in image.code_ranges),
        fdes_translated=unwind["translated"],
        fdes_skipped=unwind["skipped"],
        unwind_bytes=unwind["eh_frame"][1] + unwind["hdr"][1],
        rseq_sections=len(em.rseq.sections) if em.rseq is not None else 0,
        stray_signatures=stray,
        anchors=em.anchors,
        jit=jm,
        jit_report=jit_report,
        exec_report=exec_report,
        seconds=seconds,
    )


def _original_hdr_entries(image: ElfImage) -> list[tuple[int, int]] | None:
    """The original .eh_frame_hdr's table, (start, FDE address), if it has one: what unwinders
    searched before."""
    seg = next((s for s in image.segments if s.type == "PT_GNU_EH_FRAME"), None)
    if seg is None:
        return None
    try:
        version, ptr_enc, count_enc, table_enc = image.read(seg.vaddr, 4)
        if version != 1 or count_enc != ehframe.UDATA4 or table_enc != ehframe.DATAREL_SDATA4:
            return None
        c = ehframe._Cursor(image.read, seg.vaddr + 4)
        c.pointer(ptr_enc)
        n = c.fixed("<I")
        raw = image.read(c.addr, 8 * n)
        return [(seg.vaddr + a, seg.vaddr + b) for a, b in struct.iter_unpack("<ii", raw)]
    except (ehframe.Unsupported, ValueError, struct.error):
        return None


def _unwind_tables(image: ElfImage, em, asm, translation: dict[int, int]) -> tuple[bytes, dict]:
    """The segment's content: the assembled code, then the new .eh_frame (gas's, from the
    translated FDEs and binCFI's own routines), then the merged .eh_frame_hdr. Translated FDEs
    whose rows differ from the original's are left out of the table (rewrite/ehframe.py)."""
    code = asm.text
    base = em.layout.code  # module-relative address of the content
    eh_off = (len(code) + 7) & ~7
    eh = asm.eh_frame_at(eh_off) + bytes(4)  # with the terminator
    head = code + bytes(eh_off - len(code)) + eh

    def read(addr: int, n: int) -> bytes:
        return head[addr - base : addr - base + n] if addr >= base else b""

    new = ehframe.parse_eh_frame(read, base + eh_off, base + eh_off + len(eh))
    frames = em.frames
    bad = ehframe.verify(frames, new, translation, base)
    skipped = dict(frames.skipped)
    for reason in bad.values():
        key = f"rows differ: {reason.split(' at ')[0]}"
        skipped[key] = skipped.get(key, 0) + 1
    left_out = {translation[a] for a in bad if a in translation}
    original = _original_hdr_entries(image)
    if original is None:
        original = [(f.start, f.addr) for f in frames.fdes if f.end > f.start]
    entries = original + [(f.start, f.addr) for f in new if f.end > f.start and f.start not in left_out]
    hdr_off = (len(head) + 3) & ~3
    hdr = ehframe.build_hdr(entries, base + eh_off, base + hdr_off)
    content = head + bytes(hdr_off - len(head)) + hdr
    info = {
        "eh_frame": (eh_off, len(eh)),
        "hdr": (hdr_off, len(hdr)),
        "translated": len(frames.runs) - len(bad),
        "skipped": skipped,
    }
    return content, info

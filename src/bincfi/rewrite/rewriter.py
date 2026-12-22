# SPDX-License-Identifier: BSD-2-Clause
"""Rewrite one module: analyze, emit, assemble, overlay, write a new file."""

from __future__ import annotations

import os
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path

from bincfi.analysis.module import Analysis, analyze
from bincfi.disasm import Flow
from bincfi.elf import ElfImage, UnsupportedBinary
from bincfi.elf import writer
from bincfi.rewrite.assemble import assemble
from bincfi.rewrite import ldso, sites
from bincfi.rewrite.emit import HEADER_SIZE, EmitStats, emit_module, plan_layout
from bincfi.rewrite.overlay import Overlay, build_overlay, overlay_report


@dataclass
class RewriteResult:
    path: str
    output: str
    analysis: Analysis
    stats: EmitStats
    overlay: Overlay
    translation: dict[int, int]  # original -> translated, module-relative, every instruction
    segment: int
    code_start: int
    code_size: int
    data_refs_in_code: list[int]
    original_code: str = "int3"
    jump_reexec: bool = True  # checked jumps run the original jump again (runtime/lookup.s)
    seconds: dict[str, float] = field(default_factory=dict)

    def summary(self) -> str:
        a, s, o = self.analysis, self.stats, self.overlay
        kinds = ", ".join(f"{k} {v}" for k, v in sorted(s.kinds.items()))
        lines = [
            f"{self.path} -> {self.output}",
            f"  {s.instructions} instructions: {kinds}",
            f"  new segment {self.segment:#x}, translated code + tables {self.code_size} bytes",
            f"  original code ({self.original_code} mode): {len(a.targets.classes)} targets, "
            f"unreachable bytes kept {o.unreachable_bytes}",
            *overlay_report(o, a.targets.classes),
        ]
        if not self.jump_reexec:
            lines.append("  indirect jumps end in `ret $128`: some targets have no overlay jmp")
        if s.unsupported_unreachable or s.bad_direct_targets or s.fallthrough_into_data:
            lines.append(
                f"  unreachable unsupported {len(s.unsupported_unreachable)}, branches to non-code "
                f"{len(s.bad_direct_targets)}, fall-through into data {len(s.fallthrough_into_data)}"
            )
        if o.preserved_targets or self.data_refs_in_code:
            lines.append(
                f"  targets in preserved bytes {len(o.preserved_targets)}, data pointers into decoded code "
                f"{len(self.data_refs_in_code)}"
            )
        lines.append("  time " + ", ".join(f"{k} {v:.2f}s" for k, v in self.seconds.items()))
        return "\n".join(lines)


ORIGINAL_CODE_MODES = ("int3", "keep")


def _preserved_ranges(a: Analysis) -> list[tuple[int, int]]:
    """Bytes inside code ranges that the program reads as data: the overlay keeps them, in
    both --original-code modes. These are the operands of RIP-relative reads and every jump
    table the analysis found, even where the sweep decoded the table as reachable code (a
    table right after a call that never returns starts at a return address)."""
    image = a.image
    out = []
    for insn in a.dis:
        if insn.rip_ref is not None and insn.mem is not None and insn.mnemonic != "lea" and insn.flow is not Flow.CALL:
            if image.in_code(insn.rip_ref):
                out.append((insn.rip_ref, insn.rip_ref + max(insn.mem.size, 1)))
    for jt in a.jump_tables:
        f = jt.form
        if f.table is not None and image.in_code(f.table):
            entries = (f.bound if f.bound is not None else len(jt.targets)) if f.indexed else 1
            out.append((f.table, f.table + max(entries, 1) * (f.scale or f.size)))
    return out


def rewrite(
    path: str | os.PathLike,
    output: str | os.PathLike,
    keep_asm: str | os.PathLike | None = None,
    annotate: bool = False,
    original_code: str = "int3",
    interp: str | None = None,
    relax: set[int] | frozenset[int] = frozenset(),
) -> RewriteResult:
    """`original_code` is what happens to the original code bytes other than the jumps at
    indirect targets (and the islands and int3 fallbacks those need): "int3" overwrites the
    ones that belong to reachable instructions or padding, "keep" leaves them all as they are.
    `relax` lists indirect jumps (original addresses) that check both tables whatever their
    label (overrides; docs/design.md, "Policy")."""
    if original_code not in ORIGINAL_CODE_MODES:
        raise ValueError(f"original_code must be one of {', '.join(ORIGINAL_CODE_MODES)}")
    keep = original_code == "keep"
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
            " stored in the code before functions, which the rewritten copy may overwrite"
        )

    t = time.monotonic()
    rt = None
    if ldso.is_ldso(image):
        layout = plan_layout(a, data_pages=1 + ldso.STATE_PAGES)
        rt = ldso.prepare(a, state=layout.data + ldso.PAGE)
    else:
        layout = plan_layout(a)
    preserve = _preserved_ranges(a)
    jump_reexec = True
    while True:
        t = time.monotonic()
        em = emit_module(
            a,
            layout,
            annotate=annotate or keep_asm is not None,
            keep_original=keep,
            ldso=rt,
            relax=frozenset(relax),
            jump_reexec=jump_reexec,
        )
        seconds["emit"] = seconds.get("emit", 0.0) + time.monotonic() - t

        t = time.monotonic()
        asm = assemble(em.source, keep_asm)
        seconds["assemble"] = seconds.get("assemble", 0.0) + time.monotonic() - t

        t = time.monotonic()
        code = asm.text
        code_start = em.layout.code
        if code[:8] != b"BINCFI\0\0":
            raise AssertionError("assembled section does not start with the binCFI header")
        mapping = asm.sections[".bincfi.map"]
        translation = dict(struct.iter_unpack("<II", mapping))
        overlay = build_overlay(a.dis, a.targets.classes, translation, a.reachable, preserve, fill=not keep)
        # A checked indirect jump runs again into its target's overlay jmp (runtime/lookup.s).
        # A target without one (none in the modules measured) would trap there: such a module
        # gets jump routines that end in `ret $128` to the translation instead.
        if not jump_reexec or not (overlay.trapped or overlay.preserved_targets):
            break
        jump_reexec = False
    data_refs_in_code = sorted(x for x in a.targets.data_refs | set(a.targets.misaligned) if a.dis.containing(x))
    seg = writer.NewSegment(
        vaddr=em.layout.segment,
        phdr_space=em.layout.phdr_space,
        content=code,
        header_offset=0,
        header_size=HEADER_SIZE,
        extra_sections=[(".bincfi.map", mapping), (sites.SECTION, asm.sections[sites.SECTION])],
    )
    rw = writer.DataSegment(vaddr=em.layout.data, content=bytes(em.layout.data_size))
    entry = em.layout.code + asm.symbols["__bincfi_rt_start"] if rt is not None else None
    data = writer.build(original, overlay.patches, seg, rw, interp=interp, entry=entry)
    # Never setuid/setgid: granting privileges to the rewritten copy is the administrator's
    # decision (chmod), not a side effect of rewriting (docs/design.md, "Known gaps").
    writer.write_file(output, data, path.stat().st_mode & 0o1777)
    seconds["write"] = time.monotonic() - t

    return RewriteResult(
        path=str(path),
        output=str(output),
        analysis=a,
        stats=em.stats,
        overlay=overlay,
        translation=translation,
        segment=em.layout.segment,
        code_start=code_start,
        code_size=len(code),
        data_refs_in_code=data_refs_in_code,
        original_code=original_code,
        jump_reexec=jump_reexec,
        seconds=seconds,
    )

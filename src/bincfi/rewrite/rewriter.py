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
from bincfi.rewrite import ldso, libffi, sites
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
    seconds: dict[str, float] = field(default_factory=dict)

    def summary(self) -> str:
        a, s = self.analysis, self.stats
        kinds = ", ".join(f"{k} {v}" for k, v in sorted(s.kinds.items()))
        lines = [
            f"{self.path} -> {self.output}",
            f"  {s.instructions} instructions: {kinds}",
            f"  new segment {self.segment:#x}, translated code + tables {self.code_size} bytes",
            f"  original code: {self.original_code_bytes} bytes, unchanged and not executable;"
            f" {len(a.targets.classes)} targets",
        ]
        if s.kinds.get("gs_write"):
            lines.append(f"  writes %gs ({s.kinds['gs_write']} sites): the shadow stack is turned off when it is loaded")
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
    copy (ld.so's, or a static program's) honours BINCFI_DEBUG_RET and BINCFI_DEBUG_RING."""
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

    t = time.monotonic()
    em = emit_module(
        a,
        layout,
        annotate=annotate or keep_asm is not None,
        ldso=rt,
        relax=frozenset(relax),
        ffi=libffi.find(a),
        debug_options=debug_options and rt is not None,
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
        seconds=seconds,
    )

# SPDX-License-Identifier: BSD-2-Clause
"""Run GNU as on generated assembly and extract the section contents.

The generated code refers only to labels in its own section, so the object must contain no
relocations; any relocation means a reference `as` could not resolve, which is a bug. The
one exception is the .eh_frame gas writes from the `.cfi_*` directives: its pc-relative
references into .text are resolved here once its place after .text is known
(`Assembled.eh_frame_at`).
"""

from __future__ import annotations

import io
import shutil
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection


class AssemblyError(Exception):
    pass


R_X86_64_PC32 = 2


@dataclass
class Assembled:
    sections: dict[str, bytes]
    symbols: dict[str, int]  # named (non-.L) symbols: offset within their section
    eh_relocs: list[tuple[int, int]]  # .eh_frame's PC32 relocations: (offset, .text offset + addend)

    @property
    def text(self) -> bytes:
        return self.sections[".text"]

    def eh_frame_at(self, offset: int) -> bytes:
        """.eh_frame with its references resolved, for a place `offset` bytes after the start
        of .text (empty if the source has no CFI)."""
        data = bytearray(self.sections.get(".eh_frame", b""))
        for at, target in self.eh_relocs:
            struct.pack_into("<i", data, at, target - (offset + at))
        return bytes(data)


def assemble(source: str, keep_dir: str | Path | None = None) -> Assembled:
    """Assemble `source`. With `keep_dir`, the .s and .o files are left there for inspection."""
    asm = shutil.which("as")
    if asm is None:
        raise AssemblyError("GNU as not found (install binutils)")
    with tempfile.TemporaryDirectory(prefix="bincfi-as-") as tmp:
        work = Path(keep_dir) if keep_dir else Path(tmp)
        work.mkdir(parents=True, exist_ok=True)
        src, obj = work / "module.s", work / "module.o"
        src.write_text(source)
        proc = subprocess.run([asm, "--64", "-o", str(obj), str(src)], capture_output=True, text=True)
        if proc.returncode != 0:
            msg = "\n".join(proc.stderr.splitlines()[:20])
            raise AssemblyError(f"as failed:\n{msg}")
        data = obj.read_bytes()
    elf = ELFFile(io.BytesIO(data))
    sections: dict[str, bytes] = {}
    symbols: dict[str, int] = {}
    eh_relocs: list[tuple[int, int]] = []
    for sec in elf.iter_sections():
        if isinstance(sec, RelocationSection) and sec.num_relocations():
            if sec.name != ".rela.eh_frame":
                raise AssemblyError(f"unexpected relocations in {sec.name} ({sec.num_relocations()})")
            symtab = elf.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                sym = symtab.get_symbol(r["r_info_sym"])
                shndx = sym["st_shndx"]
                if r["r_info_type"] != R_X86_64_PC32 or not isinstance(shndx, int) or elf.get_section(shndx).name != ".text":
                    raise AssemblyError(f"unexpected relocation in .eh_frame at {r['r_offset']:#x}")
                eh_relocs.append((r["r_offset"], sym["st_value"] + r["r_addend"]))
        if isinstance(sec, SymbolTableSection):
            for sym in sec.iter_symbols():
                if sym.name and not sym.name.startswith(".L") and sym["st_shndx"] not in ("SHN_UNDEF", "SHN_ABS"):
                    symbols[sym.name] = sym["st_value"]
        elif sec["sh_type"] == "SHT_PROGBITS":
            sections[sec.name] = sec.data()
    return Assembled(sections, symbols, eh_relocs)

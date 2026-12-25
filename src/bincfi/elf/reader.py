# SPDX-License-Identifier: BSD-2-Clause
"""Read-only view of an x86-64 ELF file: segments, sections, dynamic information,
relocations (including packed DT_RELR), symbols and notes.

Everything binCFI needs to know about an input binary comes through `ElfImage`. The file is
read into memory once and never written. Dynamic information (relocations, dynamic
symbols, needed libraries) is read through PT_DYNAMIC, so it works even when section
headers are missing; sections are used when present (for example to tell `.text` from
`.plt`).
"""

from __future__ import annotations

import io
import os
import struct
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.dynamic import DynamicSegment
from elftools.elf.elffile import ELFFile

from bincfi.elf import constants as C


class UnsupportedBinary(Exception):
    """The file is not an x86-64 little-endian ELF executable or shared object."""


@dataclass(frozen=True)
class Segment:
    type: str  # "PT_LOAD", "PT_DYNAMIC", ...
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int
    align: int

    @property
    def executable(self) -> bool:
        return bool(self.flags & C.PF_X)

    @property
    def writable(self) -> bool:
        return bool(self.flags & C.PF_W)

    def contains(self, vaddr: int) -> bool:
        return self.vaddr <= vaddr < self.vaddr + self.memsz


@dataclass(frozen=True)
class Section:
    name: str
    type: str  # "SHT_PROGBITS", "SHT_NOBITS", ...
    flags: int
    addr: int
    offset: int
    size: int

    @property
    def executable(self) -> bool:
        return bool(self.flags & C.SHF_EXECINSTR)

    @property
    def allocated(self) -> bool:
        return bool(self.flags & C.SHF_ALLOC)

    @property
    def end(self) -> int:
        return self.addr + self.size

    def contains(self, vaddr: int) -> bool:
        return self.addr <= vaddr < self.addr + self.size


# pyelftools names the OS-specific values generically; binCFI uses the GNU names.
_GNU_TYPES = {"STT_LOOS": "STT_GNU_IFUNC"}
_GNU_BINDS = {"STB_LOOS": "STB_GNU_UNIQUE"}


@dataclass(frozen=True)
class Symbol:
    name: str
    value: int
    size: int
    type: str  # "STT_FUNC", "STT_OBJECT", "STT_GNU_IFUNC", ...
    bind: str  # "STB_GLOBAL", "STB_LOCAL", "STB_WEAK", ...
    visibility: str  # "STV_DEFAULT", "STV_HIDDEN", ...
    shndx: int | str  # section index, or "SHN_UNDEF" / "SHN_ABS" / ...

    @property
    def defined(self) -> bool:
        return self.shndx != "SHN_UNDEF"

    @property
    def is_function(self) -> bool:
        return self.type in ("STT_FUNC", "STT_GNU_IFUNC")


@dataclass(frozen=True)
class Relocation:
    offset: int  # address of the relocated location
    type: int  # R_X86_64_*
    addend: int  # explicit addend (RELA) or the implicit value stored in the file (RELR)
    symbol: Symbol | None  # None for symbol-less relocations such as RELATIVE
    table: str  # "RELA", "JMPREL" or "RELR"


@dataclass(frozen=True)
class CodeRange:
    """A contiguous range of executable bytes, normally one executable section."""

    name: str
    start: int
    end: int

    @property
    def size(self) -> int:
        return self.end - self.start

    def contains(self, vaddr: int) -> bool:
        return self.start <= vaddr < self.end


class ElfImage:
    """An x86-64 ELF file loaded into memory for analysis."""

    def __init__(self, data: bytes, path: str | os.PathLike | None = None):
        self.data = data
        self.path = Path(path) if path is not None else None
        try:
            self._elf = ELFFile(io.BytesIO(data))
        except ELFError as exc:
            raise UnsupportedBinary(f"{self._label}: not an ELF file ({exc})") from exc
        if self._elf.elfclass != 64 or not self._elf.little_endian:
            raise UnsupportedBinary(f"{self._label}: only 64-bit little-endian ELF is supported")
        if self._elf["e_machine"] != "EM_X86_64":
            raise UnsupportedBinary(f"{self._label}: machine {self._elf['e_machine']} is not x86-64")
        if self._elf["e_type"] not in ("ET_EXEC", "ET_DYN"):
            raise UnsupportedBinary(f"{self._label}: ELF type {self._elf['e_type']} is not an executable or shared object")

    @classmethod
    def from_path(cls, path: str | os.PathLike) -> ElfImage:
        with open(path, "rb") as f:
            return cls(f.read(), path)

    @property
    def _label(self) -> str:
        return str(self.path) if self.path else "<memory>"

    # ----- header and layout -------------------------------------------------------------

    @property
    def elf_type(self) -> str:
        """ "ET_EXEC" or "ET_DYN"."""
        return self._elf["e_type"]

    @property
    def entry(self) -> int:
        return self._elf["e_entry"]

    @cached_property
    def segments(self) -> list[Segment]:
        return [
            Segment(s["p_type"], s["p_flags"], s["p_offset"], s["p_vaddr"], s["p_filesz"], s["p_memsz"], s["p_align"])
            for s in self._elf.iter_segments()
        ]

    @cached_property
    def load_segments(self) -> list[Segment]:
        return [s for s in self.segments if s.type == "PT_LOAD"]

    @cached_property
    def sections(self) -> list[Section]:
        out = []
        for s in self._elf.iter_sections():
            h = s.header
            out.append(Section(s.name, h["sh_type"], h["sh_flags"], h["sh_addr"], h["sh_offset"], h["sh_size"]))
        return out

    def section(self, name: str) -> Section | None:
        for s in self.sections:
            if s.name == name:
                return s
        return None

    @cached_property
    def interp(self) -> str | None:
        for s in self.segments:
            if s.type == "PT_INTERP":
                return self.data[s.offset : s.offset + s.filesz].rstrip(b"\0").decode()
        return None

    # ----- kind of binary ------------------------------------------------------------------

    @property
    def is_pie(self) -> bool:
        """A position-independent executable (as opposed to a shared library)."""
        if self.elf_type != "ET_DYN":
            return False
        if self.flags_1 & C.DF_1_PIE:
            return True
        # Older linkers do not set DF_1_PIE: an ET_DYN with an interpreter and no soname.
        return self.interp is not None and self.soname is None

    @property
    def kind(self) -> str:
        """ "exec" (non-PIE executable), "pie", or "shared" (shared library, including ld.so)."""
        if self.elf_type == "ET_EXEC":
            return "exec"
        return "pie" if self.is_pie else "shared"

    @property
    def is_position_independent(self) -> bool:
        return self.elf_type == "ET_DYN"

    # ----- reading memory ------------------------------------------------------------------

    def segment_for(self, vaddr: int) -> Segment | None:
        for s in self.load_segments:
            if s.contains(vaddr):
                return s
        return None

    def vaddr_to_offset(self, vaddr: int) -> int | None:
        """File offset of a virtual address, or None if it is not backed by file bytes."""
        s = self.segment_for(vaddr)
        if s is None or vaddr - s.vaddr >= s.filesz:
            return None
        return s.offset + (vaddr - s.vaddr)

    def read(self, vaddr: int, size: int) -> bytes:
        """Bytes at a virtual address as the loader maps them (zeros past p_filesz, e.g. .bss)."""
        out = bytearray()
        addr = vaddr
        end = vaddr + size
        while addr < end:
            s = self.segment_for(addr)
            if s is None:
                raise ValueError(f"{self._label}: address {addr:#x} is not mapped")
            seg_end = min(end, s.vaddr + s.memsz)
            file_end = s.vaddr + s.filesz
            if addr < file_end:
                chunk_end = min(seg_end, file_end)
                off = s.offset + (addr - s.vaddr)
                out += self.data[off : off + (chunk_end - addr)]
                addr = chunk_end
            if addr < seg_end:
                out += bytes(seg_end - addr)
                addr = seg_end
        return bytes(out)

    def read_u64(self, vaddr: int) -> int:
        return struct.unpack("<Q", self.read(vaddr, 8))[0]

    def read_u32(self, vaddr: int) -> int:
        return struct.unpack("<I", self.read(vaddr, 4))[0]

    def read_i32(self, vaddr: int) -> int:
        return struct.unpack("<i", self.read(vaddr, 4))[0]

    def is_mapped(self, vaddr: int) -> bool:
        return self.segment_for(vaddr) is not None

    # ----- code ----------------------------------------------------------------------------

    @cached_property
    def code_ranges(self) -> list[CodeRange]:
        """Executable bytes to disassemble: executable sections, or executable PT_LOAD
        segments when there are no section headers."""
        secs = [s for s in self.sections if s.allocated and s.executable and s.size > 0 and s.type != "SHT_NOBITS"]
        if secs:
            return sorted((CodeRange(s.name, s.addr, s.end) for s in secs), key=lambda r: r.start)
        return [
            CodeRange(f"segment@{s.vaddr:#x}", s.vaddr, s.vaddr + s.filesz)
            for s in self.load_segments
            if s.executable and s.filesz > 0
        ]

    def in_code(self, vaddr: int) -> bool:
        return any(r.contains(vaddr) for r in self.code_ranges)

    # ----- dynamic section -----------------------------------------------------------------

    @cached_property
    def _dynamic(self) -> DynamicSegment | None:
        for seg in self._elf.iter_segments():
            if seg["p_type"] == "PT_DYNAMIC":
                return seg
        return None

    @cached_property
    def dynamic_tags(self) -> dict[str, list[int]]:
        tags: dict[str, list[int]] = {}
        if self._dynamic is None:
            return tags
        for t in self._dynamic.iter_tags():
            tag = t.entry.d_tag
            if tag == "DT_NULL":
                break
            tags.setdefault(str(tag), []).append(t.entry.d_val)
        return tags

    def dynamic_value(self, tag: str, default: int | None = None) -> int | None:
        values = self.dynamic_tags.get(tag)
        return values[0] if values else default

    @cached_property
    def needed(self) -> list[str]:
        if self._dynamic is None:
            return []
        return [t.needed for t in self._dynamic.iter_tags() if t.entry.d_tag == "DT_NEEDED"]

    @cached_property
    def runpath(self) -> list[str]:
        """The directories of DT_RUNPATH, else of DT_RPATH (ld.so ignores DT_RPATH when DT_RUNPATH
        is present), as written: `$ORIGIN` and the like unexpanded."""
        if self._dynamic is None:
            return []
        tags = list(self._dynamic.iter_tags())
        for kind, attr in (("DT_RUNPATH", "runpath"), ("DT_RPATH", "rpath")):
            for t in tags:
                if t.entry.d_tag == kind:
                    return [d for d in getattr(t, attr).split(":") if d]
        return []

    @cached_property
    def soname(self) -> str | None:
        if self._dynamic is None:
            return None
        for t in self._dynamic.iter_tags():
            if t.entry.d_tag == "DT_SONAME":
                return t.soname
        return None

    @property
    def flags(self) -> int:
        return self.dynamic_value("DT_FLAGS", 0) or 0

    @property
    def flags_1(self) -> int:
        return self.dynamic_value("DT_FLAGS_1", 0) or 0

    @property
    def bind_now(self) -> bool:
        return bool(self.flags & C.DF_BIND_NOW or self.flags_1 & C.DF_1_NOW)

    # ----- symbols -------------------------------------------------------------------------

    @staticmethod
    def _make_symbol(sym) -> Symbol:
        e = sym.entry
        return Symbol(
            sym.name,
            e["st_value"],
            e["st_size"],
            _GNU_TYPES.get(e["st_info"]["type"], e["st_info"]["type"]),
            _GNU_BINDS.get(e["st_info"]["bind"], e["st_info"]["bind"]),
            e["st_other"]["visibility"],
            e["st_shndx"],
        )

    @cached_property
    def dynamic_symbols(self) -> list[Symbol]:
        """The dynamic symbol table, indexed as relocations index it.

        Read through the .dynsym section header when there is one, as readelf does:
        pyelftools sizes the table from DT_GNU_HASH when reading through PT_DYNAMIC, and
        undercounts when no symbol is hashed (typical of small non-PIE executables).
        """
        sec = self._elf.get_section_by_name(".dynsym")
        if sec is not None and sec["sh_type"] == "SHT_DYNSYM":
            return [self._make_symbol(s) for s in sec.iter_symbols()]
        if self._dynamic is None:
            return []
        return [self._make_symbol(s) for s in self._dynamic.iter_symbols()]

    def _dynamic_symbol(self, index: int) -> Symbol | None:
        """Symbol `index`, decoded straight from DT_SYMTAB if the table read was too short."""
        if index < len(self.dynamic_symbols):
            return self.dynamic_symbols[index]
        symtab, strtab = self.dynamic_value("DT_SYMTAB"), self.dynamic_value("DT_STRTAB")
        if symtab is None or strtab is None or not self.is_mapped(symtab + 24 * index + 23):
            return None
        raw = self.read(symtab + 24 * index, 24)
        name_off, info, other, shndx = int.from_bytes(raw[0:4], "little"), raw[4], raw[5], int.from_bytes(raw[6:8], "little")
        name = self.read(strtab + name_off, 256).split(b"\0", 1)[0].decode(errors="replace")
        types = {0: "STT_NOTYPE", 1: "STT_OBJECT", 2: "STT_FUNC", 3: "STT_SECTION", 6: "STT_TLS", 10: "STT_GNU_IFUNC"}
        binds = {0: "STB_LOCAL", 1: "STB_GLOBAL", 2: "STB_WEAK", 10: "STB_GNU_UNIQUE"}
        vis = {0: "STV_DEFAULT", 1: "STV_INTERNAL", 2: "STV_HIDDEN", 3: "STV_PROTECTED"}
        return Symbol(
            name,
            int.from_bytes(raw[8:16], "little"),
            int.from_bytes(raw[16:24], "little"),
            types.get(info & 0xF, f"STT_{info & 0xF}"),
            binds.get(info >> 4, f"STB_{info >> 4}"),
            vis.get(other & 3, "STV_DEFAULT"),
            "SHN_UNDEF" if shndx == 0 else ("SHN_ABS" if shndx == 0xFFF1 else shndx),
        )

    @cached_property
    def static_symbols(self) -> list[Symbol]:
        """Symbols from .symtab: present only in unstripped files (used for ground truth)."""
        symtab = self._elf.get_section_by_name(".symtab")
        if symtab is None:
            return []
        return [self._make_symbol(s) for s in symtab.iter_symbols()]

    @cached_property
    def exported_functions(self) -> list[Symbol]:
        """Defined, visible functions in .dynsym: the paper's ES (exported symbol) class."""
        return [
            s
            for s in self.dynamic_symbols
            if s.defined and s.is_function and s.bind in ("STB_GLOBAL", "STB_WEAK") and s.visibility in ("STV_DEFAULT", "STV_PROTECTED")
        ]

    @cached_property
    def canonical_plt_entries(self) -> list[Symbol]:
        """Undefined functions in .dynsym with a nonzero value. In an executable that takes
        such a function's address in position-dependent code, the linker makes the
        executable's PLT entry the function's address for the whole process: the loader
        resolves other modules' non-PLT references (GOT entries, vtables) to it, and dlsym
        returns it. It is reached like an exported function."""
        return [s for s in self.dynamic_symbols if not s.defined and s.is_function and s.value]

    # ----- relocations ---------------------------------------------------------------------

    @cached_property
    def relocations(self) -> list[Relocation]:
        """All relocations the program applies at run time: the dynamic ones (RELA, JMPREL,
        RELR expanded), or, in a static executable without a dynamic segment, the allocated
        RELA sections its start-up code applies itself (`.rela.iplt`: glibc's `apply_irel`
        calls each IRELATIVE resolver through a pointer). Non-allocated RELA sections
        (`--emit-relocs`) are link-time records and are not read."""
        if self._dynamic is None:
            return self._static_relocations()
        out: list[Relocation] = []
        for table_name, table in self._dynamic.get_relocation_tables().items():
            if table_name == "REL":
                raise UnsupportedBinary(f"{self._label}: REL relocations are not used on x86-64")
            for r in table.iter_relocations():
                if table_name == "RELR":
                    # RELR entries are always relative; the addend is the value already in place.
                    off = r["r_offset"]
                    out.append(Relocation(off, C.R_X86_64_RELATIVE, self.read_u64(off), None, "RELR"))
                    continue
                sym_index = r["r_info_sym"]
                sym = self._dynamic_symbol(sym_index) if sym_index else None
                out.append(Relocation(r["r_offset"], r["r_info_type"], r["r_addend"], sym, table_name))
        out.sort(key=lambda rel: rel.offset)
        return out

    def _static_relocations(self) -> list[Relocation]:
        from elftools.elf.relocation import RelocationSection

        out: list[Relocation] = []
        for sec in self._elf.iter_sections():
            if not isinstance(sec, RelocationSection) or not sec["sh_flags"] & 2:  # SHF_ALLOC
                continue
            if sec["sh_type"] != "SHT_RELA":
                raise UnsupportedBinary(f"{self._label}: REL relocations are not used on x86-64")
            for r in sec.iter_relocations():
                # Symbol-less in practice (IRELATIVE); a symbol index would name .symtab.
                out.append(Relocation(r["r_offset"], r["r_info_type"], r["r_addend"], None, sec.name))
        out.sort(key=lambda rel: rel.offset)
        return out

    @cached_property
    def _relocation_at(self) -> dict[int, Relocation]:
        return {r.offset: r for r in self.relocations}

    def relocation_at(self, vaddr: int) -> Relocation | None:
        return self._relocation_at.get(vaddr)

    def pointer_at(self, vaddr: int) -> int | None:
        """The link-time value of an 8-byte pointer slot.

        Uses the dynamic relocation for the slot if there is one (the file contents of a
        relocated slot are not reliable in general), otherwise the bytes in the file. Returns
        None when the value refers to another module (a symbol relocation to an undefined
        symbol, or a TLS relocation).
        """
        rel = self.relocation_at(vaddr)
        if rel is None:
            return self.read_u64(vaddr)
        if rel.type in C.LOCAL_ADDRESS_RELOCS:
            return rel.addend
        if rel.type in (C.R_X86_64_64, C.R_X86_64_GLOB_DAT, C.R_X86_64_JUMP_SLOT):
            if rel.symbol is not None and rel.symbol.defined and rel.symbol.type != "STT_TLS":
                return rel.symbol.value + (rel.addend if rel.type == C.R_X86_64_64 else 0)
            return None
        return None

    def _pointer_array(self, tag: str, size_tag: str) -> list[int]:
        start = self.dynamic_value(tag)
        size = self.dynamic_value(size_tag, 0) or 0
        if start is None:
            return []
        values = []
        for i in range(size // 8):
            v = self.pointer_at(start + 8 * i)
            if v is not None:
                values.append(v)
        return values

    @property
    def init_array(self) -> list[int]:
        return self._pointer_array("DT_INIT_ARRAY", "DT_INIT_ARRAYSZ")

    @property
    def fini_array(self) -> list[int]:
        return self._pointer_array("DT_FINI_ARRAY", "DT_FINI_ARRAYSZ")

    @property
    def preinit_array(self) -> list[int]:
        return self._pointer_array("DT_PREINIT_ARRAY", "DT_PREINIT_ARRAYSZ")

    # ----- notes ---------------------------------------------------------------------------

    @cached_property
    def _notes(self) -> list:
        notes = []
        for seg in self._elf.iter_segments():
            if seg["p_type"] == "PT_NOTE":
                notes.extend(seg.iter_notes())
        return notes

    @cached_property
    def build_id(self) -> str | None:
        """The GNU build-id as a lowercase hex string."""
        for n in self._notes:
            if n["n_type"] == "NT_GNU_BUILD_ID":
                return n["n_desc"]
        return None

    @cached_property
    def x86_features(self) -> int:
        """GNU_PROPERTY_X86_FEATURE_1_AND bits (IBT = 1, SHSTK = 2); 0 if absent."""
        for n in self._notes:
            if n["n_type"] == "NT_GNU_PROPERTY_TYPE_0":
                for prop in n["n_desc"]:
                    if prop["pr_type"] == "GNU_PROPERTY_X86_FEATURE_1_AND":
                        return int(prop["pr_data"])
        return 0

"""Write a rewritten ELF file by appending to a copy of the original.

Every original byte keeps its file offset and virtual address (only bytes the caller
patches change), because translated code, the overlay, unwind tables and debug info all
refer to original addresses. Tools that add a segment by shifting the file (LIEF does, for
ET_DYN) cannot be used. Instead:

  - the new content goes at the end of the file, page aligned, as a new PT_LOAD placed
    after the last original PT_LOAD (the loader requires them in address order);
  - the program header table moves to the start of that segment (the kernel and ld.so
    find it through the PT_LOAD covering e_phoff, and PT_PHDR is updated to match);
  - a PT_BINCFI header points at the binCFI record inside the segment;
  - the section header table is rewritten at the end of the file with extra sections, so
    objdump, readelf and gdb show the new code;
  - the x86 IBT/SHSTK feature bits are cleared: transparent calls push original return
    addresses that a hardware shadow stack would reject.

The original file is only read.
"""

from __future__ import annotations

import os
import struct
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from bincfi.elf import constants as C

EHDR = struct.Struct("<16sHHIQQQIHHHHHH")
PHDR = struct.Struct("<IIQQQQQQ")
SHDR = struct.Struct("<IIQQQQIIQQ")
NOTE = struct.Struct("<III")

PT_LOAD = 1
PT_NOTE = 4
PT_PHDR = 6
PT_GNU_PROPERTY = 0x6474E553
SHT_PROGBITS = 1
SHT_STRTAB = 3
NT_GNU_PROPERTY_TYPE_0 = 5
GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002
X86_FEATURE_1_IBT = 1
X86_FEATURE_1_SHSTK = 2


class ElfWriteError(Exception):
    pass


@dataclass
class NewSegment:
    vaddr: int  # page aligned, above every original PT_LOAD
    phdr_space: int  # bytes reserved at vaddr for the program header table
    content: bytes  # placed at vaddr + phdr_space
    header_offset: int  # PT_BINCFI record: offset within `content`
    header_size: int
    flags: int = C.PF_R | C.PF_X
    section_name: str = ".bincfi.text"
    extra_sections: list[tuple[str, bytes]] = field(default_factory=list)  # non-allocated


def _align(x: int, a: int) -> int:
    return (x + a - 1) // a * a


def _clear_cet(out: bytearray, phdrs: list[list[int]]) -> bool:
    """Clear IBT and SHSTK in GNU_PROPERTY_X86_FEATURE_1_AND notes. True if anything changed."""
    changed = False
    spans = [(p[2], p[5], max(p[7], 4)) for p in phdrs if p[0] in (PT_NOTE, PT_GNU_PROPERTY)]
    for off, size, align in spans:
        pos, end = off, off + size
        while pos + NOTE.size <= end:
            namesz, descsz, ntype = NOTE.unpack_from(out, pos)
            name_at = pos + NOTE.size
            desc_at = pos + _align(NOTE.size + namesz, align)
            if ntype == NT_GNU_PROPERTY_TYPE_0 and out[name_at : name_at + namesz] == b"GNU\0":
                p, dend = desc_at, desc_at + descsz
                while p + 8 <= dend:
                    pr_type, pr_size = struct.unpack_from("<II", out, p)
                    if pr_type == GNU_PROPERTY_X86_FEATURE_1_AND and pr_size >= 4:
                        (bits,) = struct.unpack_from("<I", out, p + 8)
                        new = bits & ~(X86_FEATURE_1_IBT | X86_FEATURE_1_SHSTK)
                        if new != bits:
                            struct.pack_into("<I", out, p + 8, new)
                            changed = True
                    p += 8 + _align(pr_size, 8)
            pos = desc_at + _align(descsz, align)
    return changed


def build(original: bytes, patches: list[tuple[int, bytes]], seg: NewSegment, page: int = 0x1000) -> bytes:
    """The rewritten file's bytes."""
    if original[:4] != b"\x7fELF" or original[4] != 2 or original[5] != 1:
        raise ElfWriteError("not a 64-bit little-endian ELF file")
    eh = list(EHDR.unpack_from(original, 0))
    (_, _, _, _, _, phoff, shoff, _, _, phentsize, phnum, shentsize, shnum, shstrndx) = eh
    if phentsize != PHDR.size or (shnum and shentsize != SHDR.size):
        raise ElfWriteError("unexpected program or section header size")
    phdrs = [list(PHDR.unpack_from(original, phoff + i * PHDR.size)) for i in range(phnum)]
    loads = [p for p in phdrs if p[0] == PT_LOAD]
    if seg.vaddr % page or seg.vaddr < max(p[3] + p[6] for p in loads):
        raise ElfWriteError("new segment must be page aligned and above every PT_LOAD")

    out = bytearray(original)

    def file_offset(vaddr: int, size: int) -> int:
        for p in loads:
            if p[3] <= vaddr and vaddr + size <= p[3] + p[5]:
                return p[2] + vaddr - p[3]
        raise ElfWriteError(f"patch at {vaddr:#x} is not backed by file bytes")

    for vaddr, data in patches:
        off = file_offset(vaddr, len(data))
        out[off : off + len(data)] = data
    _clear_cet(out, phdrs)

    # The new segment.
    seg_off = _align(len(out), page)
    out += bytes(seg_off - len(out))
    new_phnum = phnum + 2
    if new_phnum * PHDR.size > seg.phdr_space:
        raise ElfWriteError("not enough room reserved for the program header table")
    seg_size = seg.phdr_space + len(seg.content)
    new_load = [PT_LOAD, seg.flags, seg_off, seg.vaddr, seg.vaddr, seg_size, seg_size, page]
    hdr_vaddr = seg.vaddr + seg.phdr_space + seg.header_offset
    bincfi = [C.PT_BINCFI, C.PF_R, seg_off + seg.phdr_space + seg.header_offset, hdr_vaddr, hdr_vaddr, seg.header_size, seg.header_size, 8]
    new_phdrs = []
    last_load = max(i for i, p in enumerate(phdrs) if p[0] == PT_LOAD)
    for i, p in enumerate(phdrs):
        if p[0] == PT_PHDR:
            size = new_phnum * PHDR.size
            p = [PT_PHDR, p[1], seg_off, seg.vaddr, seg.vaddr, size, size, 8]
        new_phdrs.append(p)
        if i == last_load:
            new_phdrs.append(new_load)
    new_phdrs.append(bincfi)
    table = b"".join(PHDR.pack(*p) for p in new_phdrs)
    out += table + bytes(seg.phdr_space - len(table)) + seg.content

    # Section headers: originals, the new code section, extra non-allocated sections, and a
    # new .shstrtab holding the added names.
    if shnum:
        shdrs = [list(SHDR.unpack_from(original, shoff + i * SHDR.size)) for i in range(shnum)]
        old_strtab = shdrs[shstrndx]
        names = bytearray(original[old_strtab[4] : old_strtab[4] + old_strtab[5]])

        def name(s: str) -> int:
            at = len(names)
            names.extend(s.encode() + b"\0")
            return at

        code_off = seg_off + seg.phdr_space
        shdrs.append(
            [name(seg.section_name), SHT_PROGBITS, C.SHF_ALLOC | C.SHF_EXECINSTR, seg.vaddr + seg.phdr_space, code_off, len(seg.content), 0, 0, 64, 0]
        )
        for sec_name, data in seg.extra_sections:
            at = _align(len(out), 8)
            out += bytes(at - len(out)) + data
            shdrs.append([name(sec_name), SHT_PROGBITS, 0, 0, at, len(data), 0, 0, 8, 0])
        strtab_off = len(out)
        out += names
        shdrs[shstrndx][4], shdrs[shstrndx][5] = strtab_off, len(names)
        new_shoff = _align(len(out), 8)
        out += bytes(new_shoff - len(out))
        out += b"".join(SHDR.pack(*s) for s in shdrs)
        eh[6], eh[12] = new_shoff, len(shdrs)

    eh[5], eh[10] = seg_off, new_phnum
    EHDR.pack_into(out, 0, *eh)
    return bytes(out)


def write_file(path: str | os.PathLike, data: bytes, mode: int) -> None:
    """Write atomically (temporary file + rename) with the given permission bits."""
    path = Path(path)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise

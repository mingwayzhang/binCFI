# SPDX-License-Identifier: BSD-2-Clause
"""Write a rewritten ELF file by appending to a copy of the original.

Every original byte keeps its file offset and virtual address and its value, because
translated code, unwind tables, debug info and the program's own data refer to original
addresses. Tools that add a segment by shifting the file (LIEF does, for ET_DYN) cannot be
used. Instead:

  - the new content goes after the end of the file, as new PT_LOADs placed after the last
    original PT_LOAD (the loader requires them in address order): an optional read-write
    data segment (the module's link page; ld.so's runtime state), then the read-execute
    code segment;
  - the program header table moves to the start of that segment (the kernel and ld.so
    find it through the PT_LOAD covering e_phoff, and PT_PHDR is updated to match);
  - the new segments keep the first PT_LOAD's vaddr - offset (the file is zero padded up
    to there), so the ELF header plus e_phoff is the table's address in memory too: glibc's
    ld.so finds its own table that way, and so do kernels before 5.18 for AT_PHDR
    (docs/cases.md LDR-10);
  - the original PT_LOADs lose PF_X: the original code stays readable (data inside code,
    unwinders reading it) but never runs; only the new segment is executable;
  - PT_GNU_STACK loses PF_X, and a read-write one is added if the original had none (glibc
    takes a missing one as executable): code on the stack is never allowed under binCFI, and
    the marker would make glibc ask for executable thread stacks, which deny mode refuses,
    and kernels before 5.8 set READ_IMPLIES_EXEC for the program (docs/cases.md LDR-24);
  - a PT_BINCFI header points at the binCFI record inside the segment;
  - PT_GNU_EH_FRAME points at the segment's .eh_frame_hdr, whose table lists the original
    FDEs and the translated ones (rewrite/ehframe.py); one is added if the original had none;
  - the section header table is rewritten at the end of the file with extra sections, so
    objdump, readelf and gdb show the new code;
  - the x86 IBT/SHSTK feature bits are cleared: transparent calls push original return
    addresses that a hardware shadow stack would reject;
  - PT_INTERP can be pointed at another loader whose path is no longer than the original:
    the string is rewritten in place (the kernel reads it up to the first NUL).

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
PT_INTERP = 3
PT_NOTE = 4
PT_PHDR = 6
PT_GNU_EH_FRAME = 0x6474E550
PT_GNU_PROPERTY = 0x6474E553
PT_GNU_STACK = 0x6474E551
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
    code_size: int | None = None  # bytes of `content` the code section covers (all if None)
    alloc_sections: list[tuple[str, int, int]] = field(default_factory=list)  # (name, offset in content, size)
    eh_frame_hdr: tuple[int, int] | None = None  # (offset in content, size): PT_GNU_EH_FRAME


@dataclass
class DataSegment:
    vaddr: int  # page aligned, above every original PT_LOAD and below the code segment
    content: bytes  # a whole number of pages, file-backed (ld.so's hooks see it mapped)
    section_name: str = ".bincfi.data"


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


def build(
    original: bytes,
    seg: NewSegment,
    data: DataSegment | None = None,
    interp: str | None = None,
    entry: int | None = None,
    page: int = 0x1000,
) -> bytes:
    """The rewritten file's bytes. `data`, if given, becomes a read-write PT_LOAD below the
    code segment; `interp` replaces the PT_INTERP path, in place."""
    if original[:4] != b"\x7fELF" or original[4] != 2 or original[5] != 1:
        raise ElfWriteError("not a 64-bit little-endian ELF file")
    eh = list(EHDR.unpack_from(original, 0))
    (_, _, _, _, _, phoff, shoff, _, _, phentsize, phnum, shentsize, shnum, shstrndx) = eh
    if phentsize != PHDR.size or (shnum and shentsize != SHDR.size):
        raise ElfWriteError("unexpected program or section header size")
    phdrs = [list(PHDR.unpack_from(original, phoff + i * PHDR.size)) for i in range(phnum)]
    loads = [p for p in phdrs if p[0] == PT_LOAD]
    top = max(p[3] + p[6] for p in loads)
    if seg.vaddr % page or seg.vaddr < top:
        raise ElfWriteError("new segment must be page aligned and above every PT_LOAD")
    if data is not None and (
        data.vaddr % page or len(data.content) % page or data.vaddr < top or data.vaddr + len(data.content) > seg.vaddr
    ):
        raise ElfWriteError("data segment must be whole pages between the original image and the code segment")

    out = bytearray(original)
    _clear_cet(out, phdrs)
    if interp is not None:
        pi = next((p for p in phdrs if p[0] == PT_INTERP), None)
        if pi is None:
            raise ElfWriteError("cannot set an interpreter: the file has no PT_INTERP")
        new = interp.encode()
        if len(new) + 1 > pi[5] or b"\0" in new:
            raise ElfWriteError(f"interpreter path {interp!r} is longer than the original ({pi[5] - 1} bytes)")
        out[pi[2] : pi[2] + pi[5]] = new + bytes(pi[5] - len(new))

    # The new segments: data (read-write), then code, each at vaddr - delta when the file
    # does not extend past that (emit.plan_layout places them so), else at the next page.
    delta = loads[0][3] - loads[0][2]

    def place(vaddr: int) -> int:
        off = vaddr - delta
        return off if delta % page == 0 and off >= len(out) else _align(len(out), page)

    new_loads = []
    data_off = None
    if data is not None:
        data_off = place(data.vaddr)
        out += bytes(data_off - len(out)) + data.content
        size = len(data.content)
        new_loads.append([PT_LOAD, C.PF_R | C.PF_W, data_off, data.vaddr, data.vaddr, size, size, page])
    seg_off = place(seg.vaddr)
    out += bytes(seg_off - len(out))
    has_eh = any(p[0] == PT_GNU_EH_FRAME for p in phdrs)
    has_stack = any(p[0] == PT_GNU_STACK for p in phdrs)
    new_phnum = phnum + 1 + len(new_loads) + 1 + (seg.eh_frame_hdr is not None and not has_eh) + (not has_stack)
    if new_phnum * PHDR.size > seg.phdr_space:
        raise ElfWriteError("not enough room reserved for the program header table")
    content = seg.content
    seg_size = seg.phdr_space + len(content)
    new_loads.append([PT_LOAD, seg.flags, seg_off, seg.vaddr, seg.vaddr, seg_size, seg_size, page])
    hdr_vaddr = seg.vaddr + seg.phdr_space + seg.header_offset
    bincfi = [C.PT_BINCFI, C.PF_R, seg_off + seg.phdr_space + seg.header_offset, hdr_vaddr, hdr_vaddr, seg.header_size, seg.header_size, 8]
    ehp = None
    if seg.eh_frame_hdr is not None:
        at, size = seg.eh_frame_hdr
        ehp = [PT_GNU_EH_FRAME, C.PF_R, seg_off + seg.phdr_space + at, seg.vaddr + seg.phdr_space + at, seg.vaddr + seg.phdr_space + at, size, size, 4]
    new_phdrs = []
    last_load = max(i for i, p in enumerate(phdrs) if p[0] == PT_LOAD)
    for i, p in enumerate(phdrs):
        if p[0] == PT_PHDR:
            size = new_phnum * PHDR.size
            p = [PT_PHDR, p[1], seg_off, seg.vaddr, seg.vaddr, size, size, 8]
        elif p[0] == PT_LOAD:
            p = [p[0], p[1] & ~C.PF_X, *p[2:]]
        elif p[0] == PT_GNU_EH_FRAME and ehp is not None:
            p = ehp
        elif p[0] == PT_GNU_STACK:
            p = [p[0], p[1] & ~C.PF_X, *p[2:]]
        new_phdrs.append(p)
        if i == last_load:
            new_phdrs.extend(new_loads)
    if ehp is not None and not has_eh:
        new_phdrs.append(ehp)
    if not has_stack:
        new_phdrs.append([PT_GNU_STACK, C.PF_R | C.PF_W, 0, 0, 0, 0, 0, 16])
    new_phdrs.append(bincfi)
    table = b"".join(PHDR.pack(*p) for p in new_phdrs)
    out += table + bytes(seg.phdr_space - len(table)) + content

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
        if data is not None:
            shdrs.append(
                [name(data.section_name), SHT_PROGBITS, C.SHF_ALLOC | C.SHF_WRITE, data.vaddr, data_off, len(data.content), 0, 0, page, 0]
            )
        code_size = len(seg.content) if seg.code_size is None else seg.code_size
        shdrs.append(
            [name(seg.section_name), SHT_PROGBITS, C.SHF_ALLOC | C.SHF_EXECINSTR, seg.vaddr + seg.phdr_space, code_off, code_size, 0, 0, 64, 0]
        )
        for sec_name, at, size in seg.alloc_sections:
            shdrs.append([name(sec_name), SHT_PROGBITS, C.SHF_ALLOC, seg.vaddr + seg.phdr_space + at, code_off + at, size, 0, 0, 4, 0])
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
    if entry is not None:
        eh[4] = entry
    EHDR.pack_into(out, 0, *eh)
    return bytes(out)


def write_file(path: str | os.PathLike, data: bytes, mode: int) -> None:
    """Write atomically (temporary file + rename) with the given permission bits. Runs of
    zero pages are left as holes: the padding before the new segments (up to the image's
    gaps and .bss, 2 MiB on binaries linked with that page size) takes no disk space."""
    path = Path(path)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            view, zero, chunk = memoryview(data), bytes(1 << 16), 1 << 16
            for at in range(0, len(data), chunk):
                part = view[at : at + chunk]
                if len(part) == chunk and part == zero:
                    f.seek(chunk, os.SEEK_CUR)
                else:
                    f.write(part)
            f.truncate(len(data))
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise

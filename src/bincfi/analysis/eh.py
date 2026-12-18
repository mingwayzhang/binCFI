"""Exception-handling metadata: .eh_frame FDE ranges and C++ landing pads.

FDE start addresses are strong evidence of function starts; the disassembler uses them as
anchors. Landing pads (from each FDE's LSDA in .gcc_except_table) are the paper's EH target
class: the unwinder transfers control to them, so they must be valid targets of returns and
indirect jumps.

The LSDA format is the one GCC and Clang emit (see the Itanium C++ ABI and libgcc's
unwind-pe.h): a header with an optional LPStart, an optional type-table offset, and a
call-site table whose entries give a code range, a landing pad, and an action.
"""

from __future__ import annotations

import bisect

import io
import struct
from dataclasses import dataclass
from functools import cached_property

from elftools.common.exceptions import DWARFError, ELFError
from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile

from bincfi.elf import ElfImage

# DW_EH_PE_* pointer encodings: low nibble is the format, high nibble the application.
DW_EH_PE_omit = 0xFF
DW_EH_PE_absptr = 0x00
DW_EH_PE_uleb128 = 0x01
DW_EH_PE_udata2 = 0x02
DW_EH_PE_udata4 = 0x03
DW_EH_PE_udata8 = 0x04
DW_EH_PE_sleb128 = 0x09
DW_EH_PE_sdata2 = 0x0A
DW_EH_PE_sdata4 = 0x0B
DW_EH_PE_sdata8 = 0x0C
DW_EH_PE_pcrel = 0x10
DW_EH_PE_datarel = 0x30
DW_EH_PE_indirect = 0x80


class LsdaError(Exception):
    pass


@dataclass(frozen=True)
class FrameEntry:
    """One FDE: the code range [start, end) it describes, and its LSDA address if any.

    A signal-frame FDE (CIE augmentation "S", e.g. glibc's __restore_rt) starts one byte
    before the code it describes, so that an unwinder's pc-1 lookup from a signal frame
    still finds it; `code_start` is where the code actually begins.
    """

    start: int
    end: int
    lsda: int | None
    signal_frame: bool = False

    @property
    def code_start(self) -> int:
        return self.start + 1 if self.signal_frame else self.start


@dataclass(frozen=True)
class CallSite:
    start: int  # absolute address
    end: int
    landing_pad: int | None  # absolute address, None if the call site has no handler
    action: int


class _Reader:
    """Sequential reader over module memory, for LSDA decoding."""

    def __init__(self, image: ElfImage, addr: int):
        self.image = image
        self.addr = addr

    def u8(self) -> int:
        v = self.image.read(self.addr, 1)[0]
        self.addr += 1
        return v

    def uleb128(self) -> int:
        result = shift = 0
        while True:
            b = self.u8()
            result |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                return result

    def sleb128(self) -> int:
        result = shift = 0
        while True:
            b = self.u8()
            result |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                if b & 0x40:
                    result -= 1 << shift
                return result

    def _fixed(self, fmt: str) -> int:
        size = struct.calcsize(fmt)
        v = struct.unpack(fmt, self.image.read(self.addr, size))[0]
        self.addr += size
        return v

    def encoded(self, enc: int) -> int:
        """Read a DW_EH_PE-encoded value (pcrel and absolute applications only)."""
        if enc == DW_EH_PE_omit:
            raise LsdaError("omitted value read")
        if enc & DW_EH_PE_indirect:
            raise LsdaError("indirect encoding is not expected in an LSDA")
        here = self.addr
        fmt = enc & 0x0F
        if fmt == DW_EH_PE_absptr:
            v = self._fixed("<Q")
        elif fmt == DW_EH_PE_uleb128:
            v = self.uleb128()
        elif fmt == DW_EH_PE_udata2:
            v = self._fixed("<H")
        elif fmt == DW_EH_PE_udata4:
            v = self._fixed("<I")
        elif fmt == DW_EH_PE_udata8:
            v = self._fixed("<Q")
        elif fmt == DW_EH_PE_sleb128:
            v = self.sleb128()
        elif fmt == DW_EH_PE_sdata2:
            v = self._fixed("<h")
        elif fmt == DW_EH_PE_sdata4:
            v = self._fixed("<i")
        elif fmt == DW_EH_PE_sdata8:
            v = self._fixed("<q")
        else:
            raise LsdaError(f"unknown pointer format {enc:#x}")
        app = enc & 0x70
        if app == DW_EH_PE_pcrel:
            v = (v + here) & 0xFFFFFFFFFFFFFFFF
        elif app != 0:
            raise LsdaError(f"unsupported pointer application {enc:#x}")
        return v


def parse_lsda(image: ElfImage, lsda: int, function_start: int) -> list[CallSite]:
    """Decode the call-site table of one LSDA."""
    r = _Reader(image, lsda)
    lpstart_enc = r.u8()
    lpstart = function_start if lpstart_enc == DW_EH_PE_omit else r.encoded(lpstart_enc)
    ttype_enc = r.u8()
    if ttype_enc != DW_EH_PE_omit:
        r.uleb128()  # offset of the type table; not needed for landing pads
    cs_enc = r.u8()
    cs_len = r.uleb128()
    end = r.addr + cs_len
    sites = []
    while r.addr < end:
        start = r.encoded(cs_enc)
        length = r.encoded(cs_enc)
        pad = r.encoded(cs_enc)
        action = r.uleb128()
        sites.append(
            CallSite(
                function_start + start,
                function_start + start + length,
                lpstart + pad if pad else None,
                action,
            )
        )
    if r.addr != end:
        raise LsdaError(f"call-site table at {lsda:#x} overran its length")
    return sites


class EhInfo:
    """Frame entries and landing pads of one module."""

    def __init__(self, image: ElfImage):
        self.image = image

    @cached_property
    def frame_entries(self) -> list[FrameEntry]:
        if self.image.section(".eh_frame") is None:
            # Without section headers we would locate .eh_frame through PT_GNU_EH_FRAME;
            # not needed for any binary we have met so far.
            return []
        try:
            elf = ELFFile(io.BytesIO(self.image.data))
            dwarf = elf.get_dwarf_info(relocate_dwarf_sections=False)
            entries = dwarf.EH_CFI_entries() if dwarf.has_EH_CFI() else []
        except (DWARFError, ELFError, ValueError) as exc:
            raise LsdaError(f"cannot parse .eh_frame: {exc}") from exc
        out = []
        for e in entries:
            if isinstance(e, FDE):
                start = e.header["initial_location"]
                signal = b"S" in (e.cie.header.get("augmentation") or b"")
                out.append(FrameEntry(start, start + e.header["address_range"], e.lsda_pointer, signal))
        out.sort(key=lambda f: f.start)
        return out

    @cached_property
    def _sorted_frames(self) -> tuple[list[int], list[FrameEntry]]:
        frames = [f for f in self.frame_entries if f.end > f.start]
        return [f.start for f in frames], frames

    def frame_entries_containing(self, addr: int) -> list[FrameEntry]:
        """FDEs whose range contains `addr` (normally zero or one)."""
        starts, frames = self._sorted_frames
        i = bisect.bisect_right(starts, addr)
        out = []
        while i > 0:
            i -= 1
            f = frames[i]
            if f.start <= addr < f.end:
                out.append(f)
            elif addr - f.start > 0x100000:
                break
        return out

    @cached_property
    def function_starts(self) -> set[int]:
        return {f.code_start for f in self.frame_entries if f.end > f.code_start}

    @cached_property
    def call_sites(self) -> list[CallSite]:
        sites = []
        for f in self.frame_entries:
            if f.lsda is not None:
                sites.extend(parse_lsda(self.image, f.lsda, f.start))
        return sites

    @cached_property
    def landing_pads(self) -> set[int]:
        return {s.landing_pad for s in self.call_sites if s.landing_pad is not None}

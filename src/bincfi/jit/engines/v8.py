# SPDX-License-Identifier: BSD-2-Clause
"""V8 (Node.js's libnode): its embedded blob (docs/cases.md JIT-7).

V8 compiles its builtins (JSEntry, the bytecode handlers, the interpreter's entry, ...) when
V8 itself is built, and links them into the module's text as one blob, the embedded blob's
code. It reaches each builtin at the blob's start plus an offset from its own tables. So the
blob has no FDE and no symbol, and the only code pointer to it is its start: binCFI's
analysis finds none of V8's entry points in it, and the call from C++ into JSEntry is a
violation in every process, `node --jitless` included.

Finding the blob takes V8's own facts, and V8 exports them (libnode, Node.js's library): two
accessors, `v8::internal::DefaultEmbeddedBlobCode()` and `DefaultEmbeddedBlobCodeSize()`,
each a load of a variable (the blob's start, a relocated pointer; its size, a 32-bit
constant). The range they give is then checked against the binary: it lies in the
file-backed part of an executable segment, no FDE covers any of it, all of it is decoded, and
no instruction outside it branches into it directly. A module whose facts do not hold has no
blob found; its summary says which fact failed.

This is analysis only: the rewrite of a module with a V8 blob is unchanged; `bincfi analyze`
and the rewrite summary report it (jit/__init__.py).
"""

from __future__ import annotations

from dataclasses import dataclass

from bincfi.analysis.targets import TargetClass
from bincfi.disasm import Flow
from bincfi.jit.core import export

V8_BLOB_CODE = "_ZN2v88internal23DefaultEmbeddedBlobCodeEv"  # v8::internal::DefaultEmbeddedBlobCode()
V8_BLOB_CODE_SIZE = "_ZN2v88internal27DefaultEmbeddedBlobCodeSizeEv"  # v8::internal::DefaultEmbeddedBlobCodeSize()


class V8BlobError(Exception):
    """V8's facts about its embedded blob do not hold in this binary."""


@dataclass(frozen=True)
class V8Blob:
    start: int
    end: int
    pointers: tuple[int, ...]  # code pointers the module takes to it (CK targets inside)
    exits: tuple[int, ...]  # targets outside it of its own direct branches

    def summary(self) -> str:
        return (
            f"V8 embedded blob at {self.start:#x}-{self.end:#x} ({self.end - self.start} bytes),"
            f" entered at addresses V8 computes: {len(self.pointers)} code pointer(s) to it,"
            f" {len(self.exits)} direct branch target(s) outside"
        )


def _variable(a, name: str, size: int) -> int:
    """The variable an exported accessor returns: `[endbr64;] mov X(%rip),REG; ret` or
    `[endbr64;] lea X(%rip),R; mov (R),REG; ret`, with REG of `size` bytes."""
    insn = a.dis.at(export(a, name))
    if insn is not None and insn.mnemonic == "endbr64":
        insn = a.dis.next_insn(insn)
    body = []
    while insn is not None and insn.flow != Flow.RET and len(body) < 2:
        body.append(insn)
        insn = a.dis.next_insn(insn)
    if insn is not None and insn.flow == Flow.RET:
        first, last = body[0] if body else None, body[-1] if body else None
        if len(body) == 1 and first.mnemonic == "mov" and first.mem is not None and first.mem.base == "rip" and first.mem.size == size:
            return first.rip_ref
        if (
            len(body) == 2
            and first.mnemonic == "lea"
            and first.rip_ref is not None
            and last.mnemonic == "mov"
            and last.mem is not None
            and last.mem.base == first.reg_ops[0]
            and last.mem.index is None
            and last.mem.disp == 0
            and last.mem.size == size
        ):
            return first.rip_ref
    raise V8BlobError(f"{name} is no load of a variable")


def find_v8_blob(a) -> tuple[V8Blob | None, str | None]:
    """(V8's embedded blob, None); (None, None) for a module without V8's accessors;
    (None, why) when they are there and a fact does not hold."""
    if export(a, V8_BLOB_CODE) is None or export(a, V8_BLOB_CODE_SIZE) is None:
        return None, None
    try:
        slot = _variable(a, V8_BLOB_CODE, 8)
        start = a.image.pointer_at(slot)
        if start is None:
            raise V8BlobError(f"no pointer at {slot:#x}")
        size_var = _variable(a, V8_BLOB_CODE_SIZE, 4)
        if a.image.relocation_at(size_var) is not None or not any(
            s.vaddr <= size_var and size_var + 4 <= s.vaddr + s.filesz for s in a.image.load_segments
        ):
            raise V8BlobError(f"the size at {size_var:#x} is no constant in the file")
        end = start + a.image.read_u32(size_var)
        if end == start or not any(
            s.executable and s.vaddr <= start and end <= s.vaddr + s.filesz for s in a.image.load_segments
        ):
            raise V8BlobError(f"{start:#x}-{end:#x} is not in the module's code")
        fde = next((f for f in a.eh.frame_entries if f.code_start < end and start < f.end and f.end > f.code_start), None)
        if fde is not None:
            raise V8BlobError(f"an FDE covers {max(fde.code_start, start):#x}")
        # all of it decoded: a gap would hide its branches, or a branch into it from outside
        # (a direct target inside one of its instructions makes the disassembler leave a gap)
        gap = next((g for g in a.dis.gaps if g.start < end and start < g.end), None)
        if gap is not None:
            raise V8BlobError(f"{max(gap.start, start):#x} is not decoded ({gap.reason})")
        exits = set()
        for insn in a.dis.insns:
            if insn.target is None:
                continue
            inside, into = start <= insn.addr < end, start <= insn.target < end
            if into and not inside:
                raise V8BlobError(f"{insn.addr:#x} branches to {insn.target:#x} directly")
            if inside and not into:
                exits.add(insn.target)
    except V8BlobError as e:
        return None, f"V8 embedded blob not found ({e})"
    pointers = tuple(sorted(t for t, c in a.targets.classes.items() if c & TargetClass.CK and start <= t < end))
    return V8Blob(start, end, pointers, tuple(sorted(exits))), None


def _hex(addrs) -> list[str]:
    return [f"{x:#x}" for x in addrs]


def report_json(a) -> dict | None:
    """`bincfi analyze -o`'s "v8_blob": the blob, why it was not found, or None."""
    blob, why = find_v8_blob(a)
    if blob is None:
        return {"problem": why} if why else None
    return {"start": f"{blob.start:#x}", "end": f"{blob.end:#x}", "pointers": _hex(blob.pointers), "exits": _hex(blob.exits)}


def analyze_line(a) -> str | None:
    blob, why = find_v8_blob(a)
    return f"V8            {blob.summary() if blob else why}" if blob is not None or why else None


def rewrite_line(a) -> str | None:
    blob, why = find_v8_blob(a)
    if blob is None:
        return why
    return f"{blob.summary()}; binCFI finds none of V8's entry points in it, so a call into it is a violation (docs/cases.md JIT-7)"

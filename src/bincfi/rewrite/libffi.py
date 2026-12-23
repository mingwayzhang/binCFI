# SPDX-License-Identifier: BSD-2-Clause
"""libffi closures without executable generated code (docs/cases.md LDR-8).

A libffi closure (ctypes callbacks, GObject introspection, Ruby FFI) is a small trampoline
libffi writes into executable memory it maps itself:

    endbr64; lea -11(%rip), %r10; jmp *7(%rip); nopl 0(%rax); .quad <closure entry>

(16 bytes and `.quad` at +16 without endbr64; libffi 3.3 to 3.5). Before 3.3 (3.1 in RHEL 8),
`ffi_prep_closure_loc` writes it with stores instead of copying a template:

    movabs $ffi_closure_unix64, %r11; movabs $closure, %r10; clc|stc; jmp *%r11

and the carry flag tells `ffi_closure_unix64` whether to save the SSE argument registers.
binCFI never runs it. In libffi's copy:

  - every transfer through libffi's GOT slot for `mmap` first sets MAP_FFI in the flags
    argument (%ecx). The loader's runtime grants such a request without PROT_EXEC and
    records the memory as libffi's (rt.c ffi_memory);
  - the header lists libffi's closure entries (`ffi_closure_unix64` and its variants: the
    code addresses `ffi_prep_closure_loc` writes after the template, flag FLAG_FFI). Before
    3.3 it lists `ffi_closure_unix64` and two stubs in the translated code that set and
    clear the carry flag before they jump to its translation (flag FLAG_FFI_CARRY).

A call or jump to libffi's memory is then interpreted by the dispatcher (rt.c ffi_target):
if the bytes are the template and the address after it is one of the listed entries, it
goes to that entry's translation with %r10 = the trampoline, as running it would have
(before 3.3: to the stub for the trampoline's clc or stc, with %r10 = its closure; LDR-14).
MAP_FFI only tells libffi's requests apart from JIT compilers' (which fall back when
`mmap` refuses PROT_EXEC and must keep getting -EACCES); it is not a security boundary: the
interpretation allows nothing a direct call to a CALL-class target does not.
"""

from __future__ import annotations

from dataclasses import dataclass

from bincfi.analysis.module import Analysis
from bincfi.analysis.targets import CALL_CLASS
from bincfi.elf import constants as C

MAP_FFI = 0x1000000  # mmap flags bit 24: unused by Linux (rt.c MAP_FFI)
# `lea -11(%rip),%r10; jmp *7(%rip)` without the jump's last displacement byte (with endbr64),
# and its 16-byte variant: in the file as the template's data (libffi 3.4 builds the last
# bytes from an immediate).
TEMPLATE_CORES = (bytes.fromhex("4c8d15f5ffffffff25070000"), bytes.fromhex("4c8d15f9ffffffff25030000"))
MAX_ENTRIES = 3  # header room (rewrite/emit.py)
# The halfwords libffi before 3.3 stores into a trampoline: `movabs ..,%r11`, `movabs ..,%r10`,
# `clc` and the jump's REX prefix (+1 for `stc`), `jmp *%r11`.
CARRY_FORM_HALFWORDS = frozenset({0xBB49, 0xBA49, 0x49F8, 0xE3FF})


@dataclass(frozen=True)
class Libffi:
    entries: tuple[int, ...]  # closure entries, module-relative
    mmap_slots: frozenset[int]  # GOT slots for mmap
    carry: bool = False  # before 3.3: one entry, which takes the carry flag (stubs set it)


def _static_trampoline_entry(a: Analysis, addr: int) -> bool:
    """An entry for libffi's static trampolines (`ffi_closure_unix64_alt`: `[endbr64;] mov
    8(%rsp),%r10; add $16,%rsp; jmp ...`), which take the closure from the stack where the
    trampoline pushed it. The loader refuses the executable file mapping those trampolines
    need, so libffi uses the template instead (docs/cases.md LDR-12); these entries are
    never listed."""
    i = a.dis.at(addr)
    if i is not None and i.mnemonic == "endbr64":
        i = a.dis.at(i.end)
    return (
        i is not None
        and i.mnemonic == "mov"
        and i.reg_ops[:1] == ("r10",)
        and i.mem is not None
        and i.mem.base == "rsp"
        and i.mem.disp == 8
    )


def find(a: Analysis) -> Libffi | None:
    """libffi's closure entries and mmap slots, or None if this is not libffi (or a build
    whose trampoline binCFI does not know: closures then stay unsupported)."""
    image = a.image
    prep = next((s for s in image.dynamic_symbols if s.name == "ffi_prep_closure_loc" and s.defined), None)
    if prep is None or not prep.size:
        return None
    classes = a.targets.classes
    slots = frozenset(
        r.offset
        for r in image.relocations
        if r.type in (C.R_X86_64_JUMP_SLOT, C.R_X86_64_GLOB_DAT) and r.symbol is not None and r.symbol.name in ("mmap", "mmap64")
    )
    if not any(core in image.data for core in TEMPLATE_CORES):
        return _carry_form(a, prep.value, prep.value + prep.size, slots)
    entries = sorted(
        {
            i.rip_ref
            for i in a.dis
            if prep.value <= i.addr < prep.value + prep.size
            and i.mnemonic == "lea"
            and i.rip_ref is not None
            and classes.get(i.rip_ref, 0) & CALL_CLASS
            and not _static_trampoline_entry(a, i.rip_ref)
        }
    )
    if not 1 <= len(entries) <= MAX_ENTRIES or not slots:
        return None
    return Libffi(tuple(entries), slots)


def _carry_form(a: Analysis, lo: int, hi: int, slots: frozenset[int]) -> Libffi | None:
    """libffi before 3.3: `ffi_prep_closure_loc` stores the trampoline's halfwords, and the
    one entry is the exported `ffi_closure_unix64` (docs/cases.md LDR-14)."""
    halfwords = {imm & 0xFFFF for i in a.dis if lo <= i.addr < hi for imm in i.imms}
    entry = next((s.value for s in a.image.dynamic_symbols if s.name == "ffi_closure_unix64" and s.defined), None)
    if not CARRY_FORM_HALFWORDS <= halfwords or entry is None or not slots:
        return None
    if not a.targets.classes.get(entry, 0) & CALL_CLASS:
        return None
    return Libffi((entry,), slots, carry=True)

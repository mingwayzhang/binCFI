# SPDX-License-Identifier: BSD-2-Clause
"""rseq critical sections in a copy (rewrite/rseq.py; docs/cases.md LDR-25), and UD1's length
(docs/cases.md DIS-8). The kernel's side runs in tests/e2e/test_kernel_interfaces.py."""

from __future__ import annotations

import struct
import subprocess

import capstone
import pytest

from bincfi.disasm.insn import decode, make_decoder
from bincfi.elf import ElfImage
from bincfi.rewrite import rseq
from bincfi.rewrite.emit import RewriteError
from bincfi.rewrite.rewriter import rewrite

# librseq's shape: the descriptor in __rseq_cs, its address in __rseq_cs_ptr_array, the
# abort handler after a ud1 whose displacement is the signature.
SECTION = r"""
    .text
    .globl f
    .type f, @function
f:
    leaq 3f(%rip), %rax
    movq %rax, 8(%rdi)
1:  movq (%rsi), %rax
    addq $1, %rax
    {inside}
    movq %rax, (%rsi)
2:  xor %eax, %eax
    ret
abort:
    mov $-1, %eax
    ret
    .size f, . - f
    .pushsection __rseq_failure, "ax"
    .byte 0x0f, 0xb9, 0x3d
    .long 0x53053053
4:  jmp abort
    .popsection
    .pushsection __rseq_cs, "aw"
    .balign 32
3:  .long 0, 0
    .quad 1b, 2b - 1b, 4b
    .popsection
    .pushsection __rseq_cs_ptr_array, "aw"
    .quad 3b
    .popsection
{extra}
"""


def build(assemble, inside="nop", extra=""):
    return assemble(SECTION.replace("{inside}", inside).replace("{extra}", extra))


def symbol(path, name) -> int:
    out = subprocess.run(["nm", str(path)], capture_output=True, text=True, check=True).stdout
    return next(int(line.split()[0], 16) for line in out.splitlines() if line.split()[-1] == name)


def test_descriptor_is_translated(assemble, tmp_path):
    lib = build(assemble)
    copy = tmp_path / "lib.cfi"
    result = rewrite(lib, copy)
    assert result.rseq_sections == 1 and result.stray_signatures == [], result.summary()
    image = ElfImage.from_path(copy)
    orig = ElfImage.from_path(lib)
    desc = orig.section("__rseq_cs").addr
    # the original descriptor, from its relocations
    relocs = {r.offset: r.addend for r in orig.relocations}
    start, length, abort = relocs[desc + 8], orig.read_u64(desc + 16), relocs[desc + 24]
    t = result.translation
    # the link page holds its translation, module-relative (the loader adds the load base)
    link = struct.unpack_from("<I", image.read(result.code_start, 136), 64)[0]  # header: the link page
    version, flags, start2, length2, abort2 = struct.unpack("<IIQQQ", image.read(link + rseq.LINK_AREA, 32))
    assert (version, flags) == (0, 0)
    assert start2 == t[start] and abort2 == t[abort]
    # the range is the section's translation: every instruction in it, nothing else
    assert length2 == t[start + length] - t[start]
    assert image.read(abort2 - 4, 4) == rseq.SIGNATURE
    # the `lea` takes the translated descriptor's address
    lea = symbol(lib, "f")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insn = next(md.disasm(image.read(t[lea], 16), t[lea], 1))
    assert insn.mnemonic == "lea"
    assert insn.address + insn.size + insn.disp == link + rseq.LINK_AREA
    # RSEQ_SIG only right before the translated abort handler
    seg = next(s for s in image.load_segments if s.executable)
    content = image.read(seg.vaddr, seg.filesz)
    assert rseq.stray_signatures(content, seg.vaddr, {abort2}) == []


@pytest.mark.parametrize(
    "inside, extra, why",
    [
        ("call f@PLT", "", "does not translate one for one"),  # @PLT: SUSE's as (docs/cases.md TC-5)
        ("syscall", "", "does not translate one for one"),
        ("nop", "    .data\n    .quad 3b\n", "only __rseq_cs_ptr_array may"),
        ("movq 3f+8(%rip), %rcx", "", "other than by taking its address"),
        ("leaq 4f(%rip), %rcx", "", "takes the address of abort handler"),
    ],
)
def test_untranslatable_sections_are_refused(assemble, tmp_path, inside, extra, why):
    """docs/cases.md LDR-25: what binCFI cannot translate completely is refused, never left
    silently non-atomic."""
    lib = build(assemble, inside, extra)
    with pytest.raises(RewriteError, match=why):
        rewrite(lib, tmp_path / "lib.cfi")


def test_descriptor_built_at_run_time_is_refused(assemble, tmp_path):
    lib = assemble(
        r"""
    .text
    .globl f
    .type f, @function
f:
    leaq 4f(%rip), %rax
    movq %rax, 24(%rdi)
    ret
    .byte 0x0f, 0xb9, 0x3d
    .long 0x53053053
4:  ret
"""
    )
    with pytest.raises(RewriteError, match="named by no descriptor"):
        rewrite(lib, tmp_path / "lib.cfi")


# Position-dependent code taking a descriptor's address before its section: {before}.
POSITION_DEPENDENT = r"""
    .globl _start
_start:
    {before}
1:  nop
2:  mov $60, %eax
    xor %edi, %edi
    syscall
bad:
    mov $60, %eax
    mov $1, %edi
    syscall
    .pushsection __rseq_failure, "ax"
    .byte 0x0f, 0xb9, 0x3d
    .long 0x53053053
4:  jmp bad
    .popsection
    .pushsection __rseq_cs, "aw"
    .balign 32
3:  .long 0, 0
    .quad 1b, 2b - 1b, 4b
    .popsection
"""


def test_every_use_of_a_descriptor_address_is_redirected(assemble, tmp_path):
    """docs/cases.md LDR-27: in position-dependent code an immediate, or a displacement that
    indexes the descriptors, can hold a descriptor's address. crtstuff compares the two ends
    of its empty TM clone table, which can sit at a descriptor's address. Every such operand
    names the translated descriptor, so comparisons between them still hold, and the pointer
    reaches a descriptor whose abort handler follows the signature, natively and in the copy."""
    before = r"""
    mov $3f, %eax
    cmp $3f, %rax
    jne bad
    xor %edx, %edx
    lea 3f(,%rdx,8), %rsi
    cmp %rsi, %rax
    jne bad
    mov 24(%rsi), %rcx
    mov $0x53053052, %ebx
    inc %ebx
    cmp %ebx, -4(%rcx)
    jne bad
"""
    prog = assemble(POSITION_DEPENDENT.replace("{before}", before), kind="exec")
    copy = tmp_path / "prog.cfi"
    result = rewrite(prog, copy)
    assert result.rseq_sections == 1 and result.stats.kinds["rseq_descriptor"] == 3, result.summary()
    assert subprocess.run([prog]).returncode == 0
    assert subprocess.run([copy]).returncode == 0


@pytest.mark.parametrize("before", ["mov 3f+8, %rax", "mov 3f, %eax", "movq 3f+24(,%rdx,1), %rax"])
def test_descriptor_contents_used_by_absolute_address_are_refused(assemble, tmp_path, before):
    prog = assemble(POSITION_DEPENDENT.replace("{before}", "xor %edx, %edx\n    " + before), kind="exec")
    with pytest.raises(RewriteError, match="other than by taking its address"):
        rewrite(prog, tmp_path / "prog.cfi")


@pytest.mark.parametrize("kind", ["exec", "static-pie"])
def test_signature_load_keeps_its_value(assemble, tmp_path, kind):
    """glibc's registration loads RSEQ_SIG into %r10d: the copy computes it instead, so the
    signature appears in no translated code (rewrite/rseq.py)."""
    prog = assemble(
        r"""
    .globl _start
_start:
    cmp %eax, %eax
    mov $0x53053053, %r10d
    jne 1f
    mov %r10d, %edi
    shr $24, %edi
    mov $60, %eax
    syscall
1:  ud2
""",
        kind=kind,
    )
    copy = tmp_path / "prog.cfi"
    result = rewrite(prog, copy)
    assert result.stats.kinds["rseq_signature"] == 1 and result.stray_signatures == []
    assert subprocess.run([prog]).returncode == 0x53
    assert subprocess.run([copy]).returncode == 0x53


@pytest.mark.parametrize(
    "code, size",
    [
        ("0fb93d53300553", 7),  # librseq: ud1 0x53053053(%rip), %edi
        ("0fb9c8", 3),  # register operand
        ("0fb94c2408", 5),  # SIB, disp8
        ("0fb9042500000000", 8),  # SIB without base, disp32
    ],
)
def test_ud1_takes_a_modrm_byte(code, size):
    """docs/cases.md DIS-8: Capstone 5 decodes UD1 as two bytes; the SDM gives it ModRM."""
    insns = decode(make_decoder(), bytes.fromhex(code) + b"\x90", 0x1000)
    assert [(i.mnemonic, i.size) for i in insns] == [("ud1", size), ("nop", 1)]

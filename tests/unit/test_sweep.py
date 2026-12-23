# SPDX-License-Identifier: BSD-2-Clause
"""Linear sweep with error correction: small hand-written cases, then real system binaries."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from tests.system import resolver_jumps, system_lib

from bincfi.analysis.eh import EhInfo
from bincfi.disasm import Flow, disassemble
from bincfi.elf import ElfImage
from bincfi.elf.constants import R_X86_64_IRELATIVE, R_X86_64_RELATIVE

LIBC = system_lib("libc.so.6")
LDSO = Path(os.path.realpath("/lib64/ld-linux-x86-64.so.2"))


def strong_anchors(img: ElfImage, eh: EhInfo) -> set[int]:
    return (
        set(eh.function_starts)
        | {s.value for s in img.exported_functions}
        | {img.entry}
        | set(img.init_array)
        | set(img.fini_array)
    )


def run_sweep(path: Path):
    img = ElfImage.from_path(path)
    eh = EhInfo(img)
    cands = {r.addend for r in img.relocations if r.type in (R_X86_64_RELATIVE, R_X86_64_IRELATIVE)}
    return img, eh, disassemble(img, strong_anchors(img, eh), cands)


def symbol(img: ElfImage, name: str) -> int:
    for s in img.dynamic_symbols:
        if s.name == name:
            return s.value
    raise KeyError(name)


FUNC = """
    .globl {name}
    .type {name},@function
{name}:
    .cfi_startproc
"""
END = "    .cfi_endproc\n"


def test_lock_prefix_skip_is_split_not_an_error(assemble):
    src = (
        "    .data\ncounter: .long 0\n    .text\n"
        + FUNC.format(name="f_lock")
        + """
    cmpl $0, counter(%rip)
    je 1f
    lock
1:  cmpxchgl %ecx, counter(%rip)
    ret
"""
        + END
    )
    img, _, dis = run_sweep(assemble(src))
    f = symbol(img, "f_lock")
    assert dis.gaps == []
    je = dis.at(f + 7)
    assert je is not None and je.flow is Flow.JCC
    prefix = dis.at(je.end)
    assert prefix is not None and prefix.mnemonic == ".byte" and prefix.op_str == "0xf0"
    bare = dis.at(je.target)
    assert bare is not None and bare.mnemonic == "cmpxchg" and bare.prefixes == ""
    assert prefix.end == bare.addr


def test_data_after_ret_becomes_a_gap(assemble):
    # 0x06/0x07 are invalid opcodes in 64-bit mode.
    src = (
        "    .text\n"
        + FUNC.format(name="f_a")
        + "    ret\n"
        + END
        + "    .byte 0x06, 0x07, 0x06, 0x07\n"
        + FUNC.format(name="f_b")
        + "    xor %eax, %eax\n    ret\n"
        + END
    )
    img, _, dis = run_sweep(assemble(src))
    a, b = symbol(img, "f_a"), symbol(img, "f_b")
    assert [(g.start, g.end) for g in dis.gaps] == [(a + 1, b)]
    assert dis.is_boundary(b) and dis.at(b).mnemonic == "xor"


def test_unreachable_branch_into_an_instruction_is_blamed(assemble):
    # Bytes after f_a's ret decode as `jmp .+5`, which lands inside f_b's movabs.
    src = (
        "    .text\n"
        + FUNC.format(name="f_a")
        + "    ret\n"
        + END
        + "    .byte 0xeb, 0x03\n"
        + FUNC.format(name="f_b")
        + "    movabs $0x1122334455667788, %rax\n    ret\n"
        + END
    )
    img, _, dis = run_sweep(assemble(src))
    a, b = symbol(img, "f_a"), symbol(img, "f_b")
    assert [(g.start, g.end) for g in dis.gaps] == [(a + 1, b)]
    assert dis.at(b).mnemonic == "movabs"


def test_reachable_branch_into_an_instruction_wins(assemble):
    # Like glibc's ____longjmp_chk: garbage after a noreturn call swallows the start of the
    # branch target. The branch is reachable from the function start, so it is trusted.
    src = (
        "    .text\n"
        + FUNC.format(name="die")
        + "    ud2\n"
        + END
        + FUNC.format(name="f_c")
        + """
    test %eax, %eax
    jne 1f
    call die@PLT  # SUSE's as gives a bare call R_X86_64_PC32, refused in a shared object (TC-5)
    .byte 0x05, 0x05, 0x05
1:  mov %r10, %rdi
    ret
"""
        + END
    )
    img, _, dis = run_sweep(assemble(src))
    f = symbol(img, "f_c")
    jne = dis.at(f + 2)
    assert jne.flow is Flow.JCC
    target = dis.at(jne.target)
    assert target is not None and target.mnemonic == "mov"
    assert [(g.end - g.start) for g in dis.gaps] == [3]
    assert dis.gaps[0].end == jne.target


def test_signal_frame_fde_starts_one_byte_early(assemble):
    # glibc's __restore_rt: the FDE starts on the last byte of the preceding 4-byte nop.
    src = (
        "    .text\n"
        + FUNC.format(name="f_a")
        + "    ret\n"
        + END
        + """
    .byte 0x0f, 0x1f, 0x40
    .cfi_startproc simple
    .cfi_signal_frame
    .byte 0x00
    .globl restore_rt
    .type restore_rt,@function
restore_rt:
    mov $15, %rax
    syscall
    .cfi_endproc
"""
    )
    img, eh, dis = run_sweep(assemble(src))
    r = symbol(img, "restore_rt")
    signal = [f for f in eh.frame_entries if f.signal_frame]
    assert len(signal) == 1 and signal[0].start == r - 1 and signal[0].code_start == r
    assert r in eh.function_starts and r - 1 not in eh.function_starts
    assert dis.gaps == []
    nop = dis.containing(r - 1)
    assert nop.mnemonic == "nop" and nop.end == r


def test_reachability_excludes_data_that_decodes(assemble):
    # A table after `ret` that happens to decode cleanly (0x90 = nop) is not an error,
    # but it is not reachable either.
    src = (
        "    .text\n"
        + FUNC.format(name="f_t")
        + """
    lea table(%rip), %rax
    ret
table:
    .quad 0x9090909090909090
"""
        + END
    )
    img, eh, dis = run_sweep(assemble(src))
    f = symbol(img, "f_t")
    assert dis.gaps == []
    reach = dis.reachable_from(strong_anchors(img, eh))
    lea = dis.at(f)
    assert lea.rip_ref == lea.end + 1  # table is right after the 1-byte ret
    assert {f, lea.end} <= reach
    assert not any(lea.rip_ref <= a < lea.rip_ref + 8 for a in reach)


def test_exec_kind(assemble):
    src = "    .text\n" + FUNC.format(name="_start") + "    mov $60, %eax\n    syscall\n    hlt\n" + END
    img, _, dis = run_sweep(assemble(src, kind="exec"))
    assert img.kind == "exec"
    assert dis.at(img.entry).mnemonic == "mov"
    assert dis.insns[-1].flow is Flow.HALT


# -- real binaries -----------------------------------------------------------------------


@pytest.fixture(scope="module")
def libc_sweep():
    return run_sweep(LIBC)


@pytest.fixture(scope="module")
def ldso_sweep():
    return run_sweep(LDSO)


@pytest.mark.parametrize("which", ["libc_sweep", "ldso_sweep"])
def test_system_modules(which, request):
    img, eh, dis = request.getfixturevalue(which)
    starts = [a for a in eh.function_starts if img.in_code(a)]
    assert starts and all(dis.is_boundary(a) for a in starts)
    assert sum(g.end - g.start for g in dis.gaps) < 16  # glibc has almost no data in code
    insns = dis.insns
    assert all(a.end <= b.addr for a, b in zip(insns, insns[1:]))  # sorted, no overlap
    # glibc up to 2.40 skips `lock` prefixes when single-threaded (docs/cases.md DIS-1); the
    # disassembly must find them where the bytes show them
    skips = sum(img.read(r.start, r.end - r.start).count(b"\x74\x01\xf0") for r in img.code_ranges)  # je .+1; lock
    assert any(i.mnemonic == ".byte" for i in insns) or not skips


def test_libc_exports_and_landing_pads_are_boundaries(libc_sweep):
    img, eh, dis = libc_sweep
    assert all(dis.is_boundary(s.value) for s in img.exported_functions if img.in_code(s.value))
    pads = eh.landing_pads
    assert pads and all(dis.is_boundary(p) for p in pads)


def test_ldso_resolver_jumps(ldso_sweep):
    _, _, dis = ldso_sweep
    r11 = [i for i in dis if i.flow is Flow.JMP and i.indirect and i.reg_ops == ("r11",)]
    assert len(r11) == resolver_jumps(LDSO) >= 4

# SPDX-License-Identifier: BSD-2-Clause
"""The original-code overlay (rewrite/overlay.py)."""

from __future__ import annotations

import subprocess

import pytest

from bincfi.elf import ElfImage
from bincfi.rewrite.rewriter import rewrite

PROGRAM = r"""
    .globl _start
_start:
    lea t1(%rip), %rax          # t1 and t2 become code-pointer targets
    lea t2(%rip), %rax
    call f
ra: nop                         # return address with 1 byte of room before t1
t1: nop                         # target with 1 byte of room before t2
t2: mov $60, %eax               # target; the chain from ra/t1 can end at its jmp
    xor %edi, %edi
    syscall
f:  call g
    ret
g:  mov $1, %ecx                # the return address before g may borrow g's first bytes
    mov $2, %edx
    mov $3, %esi
    ret
    .data
    .byte 0
"""


def _rewritten(assemble, tmp_path):
    original = assemble(PROGRAM, kind="exec")
    copy = tmp_path / "copy"
    result = rewrite(original, copy)
    return original, copy, result


def _addr(path, name):
    out = subprocess.run(["nm", str(path)], capture_output=True, text=True, check=True).stdout
    return next(int(line.split()[0], 16) for line in out.splitlines() if line.split()[-1] == name)


def test_tight_targets_fall_through_original_bytes_into_a_jump(assemble, tmp_path):
    original, copy, result = _rewritten(assemble, tmp_path)
    img = ElfImage.from_path(copy)
    ra, t1, t2 = (_addr(original, n) for n in ("ra", "t1", "t2"))
    assert img.read(ra, 2) == b"\x90\x90"  # ra and t1 keep their nops ...
    assert img.read(t2, 1) == b"\xe9"  # ... and run into t2's jmp
    assert result.overlay.trapped == []
    assert result.overlay.chained >= 2
    assert subprocess.run([str(copy)]).returncode == 0


def test_untargeted_instruction_bytes_become_int3(assemble, tmp_path):
    original, copy, _ = _rewritten(assemble, tmp_path)
    img = ElfImage.from_path(copy)
    g = _addr(original, "g")  # reached only by a direct call: no target, so int3
    assert img.read(g + 10, 6) == b"\xcc" * 6


def test_keep_mode_changes_only_target_jumps(assemble, tmp_path):
    original = assemble(PROGRAM, kind="exec")
    copy = tmp_path / "copy"
    result = rewrite(original, copy, original_code="keep")
    img, orig = ElfImage.from_path(copy), ElfImage.from_path(original)
    g, t2 = _addr(original, "g"), _addr(original, "t2")
    assert img.read(g + 10, 6) == orig.read(g + 10, 6)  # untargeted bytes as they were
    assert img.read(t2, 1) == b"\xe9"  # targets still jump to their translation
    o = result.overlay
    assert o.modified_bytes <= 5 * o.direct + 7 * o.via_island + len(o.trapped)
    assert subprocess.run([str(copy)]).returncode == 0


ISLAND_PROGRAM = r"""
    .globl _start
_start:
    call h                      # h is reachable, so the padding before it is overwritable
    lea t3(%rip), %rax          # t3 and t4 become code-pointer targets
    lea t4(%rip), %rax
    mov $1, %ecx                # reachable, untargeted: the nearest free bytes before t3
    mov $2, %edx
t3: xor %eax, %eax              # 2 bytes before t4: needs a jmp rel8 to an island
t4: mov $60, %eax
    xor %edi, %edi
    syscall
    .fill 16, 1, 0x90           # padding: farther from t3 than the two movs, but preferred
h:  ret
"""


@pytest.mark.parametrize("mode", ["int3", "keep"])
def test_islands_go_into_padding_first(assemble, tmp_path, mode):
    original = assemble(ISLAND_PROGRAM, kind="exec")
    copy = tmp_path / "copy"
    result = rewrite(original, copy, original_code=mode)
    assert result.overlay.via_island == 1
    img = ElfImage.from_path(copy)
    t3, h = _addr(original, "t3"), _addr(original, "h")
    assert img.read(t3, 1) == b"\xeb"
    island = t3 + 2 + int.from_bytes(img.read(t3 + 1, 1), "little", signed=True)
    assert h - 16 <= island and island + 5 <= h  # inside the nop padding
    assert subprocess.run([str(copy)]).returncode == 0


TABLE_PROGRAM = r"""
    .globl _start
_start:
    mov $2, %edi
    call dispatch
    cmp $22, %eax
    jne 1f
    mov $0, %edi
    mov $60, %eax
    syscall
1:  mov $1, %edi
    mov $60, %eax
    syscall
dispatch:
    cmp $3, %edi
    ja dflt
    lea table(%rip), %rdx
    movslq (%rdx,%rdi,4), %rax
    add %rdx, %rax
    jmp *%rax
dflt:
    call die                    # never returns: the return address is the table
table:                          # entries 0x10..0x28 decode cleanly (adc/sbb/and/sub with [rax])
    .long c0-table, c1-table, c2-table, c3-table
c0: mov $10, %eax               # every case is 8 bytes, so the offsets are 0x10, 0x18, 0x20, 0x28
    ret
    .byte 0xcc, 0xcc
c1: mov $11, %eax
    ret
    .byte 0xcc, 0xcc
c2: mov $22, %eax
    ret
    .byte 0xcc, 0xcc
c3: mov $33, %eax
    ret
die:
    mov $3, %edi
    mov $60, %eax
    syscall
"""


@pytest.mark.parametrize("mode", ["int3", "keep"])
def test_jump_table_inside_code_is_untouched(assemble, tmp_path, mode):
    """Even where the table looks like reachable code (it follows a call that never returns,
    so the return address points at it), its bytes stay as they are."""
    original = assemble(TABLE_PROGRAM, kind="exec")
    copy = tmp_path / "copy"
    rewrite(original, copy, original_code=mode)
    table = _addr(original, "table")
    assert ElfImage.from_path(copy).read(table, 16) == ElfImage.from_path(original).read(table, 16)
    assert subprocess.run([str(original)]).returncode == 0
    assert subprocess.run([str(copy)]).returncode == 0


# 160 `syscall` instructions, each an indirect target (a pointer in .data), 2 bytes apart:
# no room for a jmp rel32, and the jmp rel8s of the others leave no free bytes for islands.
SYSCALLS = 160
SYSCALL_PROGRAM = (
    "    .globl _start\n_start:\n    mov $0, %edi\n    mov $60, %eax\n    syscall\n"
    + "".join(f"s{k}: syscall\n" for k in range(SYSCALLS))
    + "last: mov $60, %eax\n    xor %edi, %edi\n    syscall\n"
    + "    .data\n    .quad " + ", ".join([f"s{k}" for k in range(SYSCALLS)] + ["last"]) + "\n"
)


def test_chains_do_not_run_a_syscall_in_place(assemble, tmp_path):
    """docs/cases.md OVL-4: run in place, a `syscall` would skip the system-call hook its
    translation may have; a target with no room whose chain would start with one traps."""
    original = assemble(SYSCALL_PROGRAM, kind="exec")
    copy = tmp_path / "copy"
    result = rewrite(original, copy)
    o = result.overlay
    img = ElfImage.from_path(copy)
    starts = {img.read(_addr(original, f"s{k}"), 1) for k in range(SYSCALLS)}
    assert starts <= {b"\xe9", b"\xeb", b"\xcc"}  # a jmp or a trap, never the syscall
    assert o.trapped and o.chained == 0
    assert not result.jump_reexec  # a target without an overlay jmp: jumps go to the translation
    assert subprocess.run([str(copy)]).returncode == 0


def test_accounting_adds_up(assemble, tmp_path):
    """overlay_report's numbers: every target is served one way, and every changed byte is
    an entry jmp, an island, a trap or fill."""
    original, copy, result = _rewritten(assemble, tmp_path)
    o, classes = result.overlay, result.analysis.targets.classes
    assert set(o.served) == set(classes)
    kinds = list(o.served.values())
    assert o.code_bytes == sum(r.size for r in ElfImage.from_path(original).code_ranges)
    assert o.modified_bytes <= 5 * kinds.count("direct") + 7 * kinds.count("island") + kinds.count("trap") + o.fill_bytes
    assert o.chain_bytes >= kinds.count("chain") >= 2  # ra and t1 (test_tight_targets_...)
    from bincfi.rewrite.overlay import overlay_report

    assert any("relied on at run time" in line for line in overlay_report(o, classes))

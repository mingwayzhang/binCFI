# SPDX-License-Identifier: BSD-2-Clause
"""kCFI (-fsanitize=kcfi) binaries are detected and refused.

Their type checks read a hash stored in the code just before each callee, which the rewritten
copy may overwrite (see bincfi/analysis/kcfi.py), so binCFI does not support them.
"""

from __future__ import annotations

import shutil
import subprocess

import pytest

from bincfi.analysis.module import analyze
from bincfi.elf import ElfImage, UnsupportedBinary
from bincfi.rewrite.rewriter import rewrite

KINDS = ["exec", "static-pie"]

# A freestanding program with one indirect call guarded the way clang's kCFI guards it.
# -0xfffaf86c mod 2^32 = 0x00050794, the hash stored before f.
KCFI_CALL = r"""
    .globl _start
_start:
    lea f(%rip), %rax
    mov $0xfffaf86c, %{reg}
    add -4(%rax), %{reg}
    je 1f
    ud2
1:  call *%rax
    mov $1, %edi
    lea ok(%rip), %rsi
    mov $3, %edx
    mov $1, %eax
    syscall
    mov $0, %edi
    mov $60, %eax
    syscall
    .p2align 4
    .fill 11, 1, 0x90
    mov $0x00050794, %eax
f:  ret
    .section .rodata
ok: .ascii "ok\n"
"""


def run(path) -> subprocess.CompletedProcess:
    return subprocess.run([str(path)], capture_output=True, timeout=30, check=False)


@pytest.mark.parametrize("kind", KINDS)
def test_kcfi_check_is_detected_and_refused(assemble, tmp_path, kind):
    original = assemble(KCFI_CALL.replace("{reg}", "r10d"), kind=kind)
    assert run(original).stdout == b"ok\n", "the test program's own check fails"
    a = analyze(ElfImage.from_path(original))
    assert len(a.kcfi_checks) == 1
    copy = tmp_path / "copy"
    with pytest.raises(UnsupportedBinary, match="kCFI"):
        rewrite(original, copy)
    assert not copy.exists()


@pytest.mark.parametrize("kind", KINDS)
def test_similar_sequence_without_the_kcfi_register_is_not_refused(assemble, tmp_path, kind):
    """kCFI always compares in %r10d; the same shape in another register is not refused.
    (The copy is not run: this program reads code bytes through a register, which binCFI
    does not support whether or not the reads come from kCFI.)"""
    original = assemble(KCFI_CALL.replace("{reg}", "r11d"), kind=kind)
    assert analyze(ElfImage.from_path(original)).kcfi_checks == []
    copy = tmp_path / "copy"
    rewrite(original, copy)
    assert copy.exists()


C_SOURCE = r"""
typedef int (*fp)(int);
__attribute__((noinline)) int inc(int x) { return x + 1; }
__attribute__((noinline)) int tail(fp f, int x) { return f(x); }
__attribute__((noinline)) int nontail(fp f, int x) { return f(x) * 2; }
int main(int argc, char **argv) { volatile fp p = inc; return tail(p, argc) + nontail(p, argc) - 6; }
"""


def clang_has_kcfi() -> bool:
    """clang supports -fsanitize=kcfi from version 16 on."""
    if shutil.which("clang") is None:
        return False
    probe = subprocess.run(["clang", "-fsanitize=kcfi", "-x", "c", "-c", "-o", "/dev/null", "-"], input=b"int f(void){return 0;}", capture_output=True)
    return probe.returncode == 0


@pytest.mark.skipif(not clang_has_kcfi(), reason="needs clang with -fsanitize=kcfi (clang >= 16)")
@pytest.mark.parametrize("opt", ["-O0", "-O2"])
def test_clang_kcfi_build_is_refused(tmp_path, opt):
    src = tmp_path / "k.c"
    src.write_text(C_SOURCE)
    kcfi, plain = tmp_path / "kcfi", tmp_path / "plain"
    subprocess.run(["clang", opt, "-fsanitize=kcfi", "-o", kcfi, src], check=True)
    subprocess.run(["clang", opt, "-o", plain, src], check=True)
    assert len(analyze(ElfImage.from_path(kcfi)).kcfi_checks) == 2  # the call and the tail call
    assert analyze(ElfImage.from_path(plain)).kcfi_checks == []
    with pytest.raises(UnsupportedBinary, match="kCFI"):
        rewrite(kcfi, tmp_path / "kcfi.cfi")

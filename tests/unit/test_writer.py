# SPDX-License-Identifier: BSD-2-Clause
"""The append-only ELF writer (elf/writer.py)."""

from __future__ import annotations

import dataclasses
import signal
import subprocess
from pathlib import Path

import pytest
from tests.system import system_prog

from bincfi.elf import ElfImage
from bincfi.elf import constants as C
from bincfi.elf import writer

PAGE = 0x1000


def add_inert_segment(src: Path, dst: Path) -> bytes:
    """Rewrite `src` with a new segment that nothing uses."""
    original = src.read_bytes()
    image = ElfImage(original, src)
    vaddr = -(-max(s.vaddr + s.memsz for s in image.load_segments) // PAGE) * PAGE
    content = b"BINCFI\0\0" + bytes(88) + b"\xcc" * 64
    seg = writer.NewSegment(vaddr, 0x400, content, 0, 96, extra_sections=[(".bincfi.map", b"\1\2\3\4")])
    data = writer.build(original, seg)
    writer.write_file(dst, data, src.stat().st_mode & 0o7777)
    return original


@pytest.mark.parametrize("program", ["echo", "ls"])
def test_rewritten_file_keeps_original_bytes(tmp_path, program):
    src, dst = system_prog(program), tmp_path / program
    original = add_inert_segment(src, dst)
    out = dst.read_bytes()
    before = ElfImage(original, src)
    after = ElfImage(out, dst)

    # Only the ELF header and the CET property bits change among the original bytes.
    prop = before.section(".note.gnu.property")
    allowed = set(range(64)) | (set(range(prop.offset, prop.offset + prop.size)) if prop else set())
    changed = {i for i in range(len(original)) if out[i] != original[i]}
    assert changed <= allowed
    # The original segments are still there, without PF_X: only the new segment runs.
    stripped = [dataclasses.replace(s, flags=s.flags & ~C.PF_X) for s in before.load_segments]
    for s in stripped:
        assert s in after.load_segments
    new = [s for s in after.load_segments if s not in stripped]
    assert len(new) == 1 and new[0].flags == C.PF_R | C.PF_X
    assert after.load_segments == sorted(after.load_segments, key=lambda s: s.vaddr)

    # The program header table moved into the new segment, and PT_PHDR says so.
    phdr = [s for s in after.segments if s.type == "PT_PHDR"]
    if phdr:
        assert phdr[0].vaddr == new[0].vaddr and phdr[0].offset == new[0].offset
    readelf = subprocess.run(["readelf", "-lW", str(dst)], capture_output=True, text=True, check=True).stdout
    assert "LOOS+0x2434649" in readelf  # PT_BINCFI

    # Section headers still describe the original sections, plus the new ones.
    names = [s.name for s in after.sections]
    assert names[: len(before.sections)] == [s.name for s in before.sections]
    assert ".bincfi.text" in names and ".bincfi.map" in names

    # Nothing in the inert segment replaces the original code, which no longer runs: the
    # loader's jump to the original entry point faults (a copy fails closed outside binCFI).
    run = subprocess.run([str(dst), "--version"], capture_output=True, check=False)
    assert run.returncode == -signal.SIGSEGV and run.stdout == b"", run


def test_cet_feature_bits_are_cleared(tmp_path):
    src = system_prog("true")
    if not ElfImage.from_path(src).x86_features & 3:
        pytest.skip("system binaries are not built with IBT/SHSTK")
    dst = tmp_path / "true"
    add_inert_segment(src, dst)
    assert ElfImage.from_path(dst).x86_features & 3 == 0


def test_rejects_segments_below_the_image(tmp_path):
    src = system_prog("true")
    seg = writer.NewSegment(0x1000, 0x400, b"x", 0, 1)
    with pytest.raises(writer.ElfWriteError):
        writer.build(src.read_bytes(), seg)


def test_atomic_write_preserves_mode(tmp_path):
    dst = tmp_path / "f"
    writer.write_file(dst, b"abc", 0o755)
    assert dst.read_bytes() == b"abc" and (dst.stat().st_mode & 0o777) == 0o755
    assert [p.name for p in tmp_path.iterdir()] == ["f"]  # no temporary file left behind


@pytest.mark.parametrize("marker", ["executable", "missing", "read-write"])
def test_copies_never_ask_for_an_executable_stack(tmp_path, assemble, marker):
    """docs/cases.md LDR-24: a copy's PT_GNU_STACK has no PF_X, and one is added if the
    original had none (glibc takes a missing one as executable). Thread stacks would
    otherwise be mapped executable, which deny mode refuses, and kernels before 5.8 would set
    READ_IMPLIES_EXEC for the program."""
    from bincfi.rewrite.rewriter import rewrite

    elf = assemble("\t.globl _start\n_start:\n\tmov $60, %eax\n\txor %edi, %edi\n\tsyscall\n", kind="exec")
    data = bytearray(elf.read_bytes())
    phoff, phnum = int.from_bytes(data[32:40], "little"), int.from_bytes(data[56:58], "little")
    for i in range(phnum):
        at = phoff + i * writer.PHDR.size
        p = list(writer.PHDR.unpack_from(data, at))
        if p[0] == writer.PT_GNU_STACK:
            if marker == "executable":
                p[1] |= C.PF_X
            elif marker == "missing":
                p[0] = 0  # PT_NULL: ignored by the kernel and ld.so
            writer.PHDR.pack_into(data, at, *p)
    original = tmp_path / "prog"
    original.write_bytes(bytes(data))
    original.chmod(0o755)
    before = [s for s in ElfImage.from_path(original).segments if s.type == "PT_GNU_STACK"]
    assert len(before) == (marker != "missing")
    rewrite(original, tmp_path / "copy")
    after = [s for s in ElfImage.from_path(tmp_path / "copy").segments if s.type == "PT_GNU_STACK"]
    assert len(after) == 1 and after[0].flags == C.PF_R | C.PF_W, after

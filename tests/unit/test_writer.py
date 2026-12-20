# SPDX-License-Identifier: BSD-2-Clause
"""The append-only ELF writer (elf/writer.py)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from bincfi.elf import ElfImage
from bincfi.elf import constants as C
from bincfi.elf import writer

PAGE = 0x1000


def add_inert_segment(src: Path, dst: Path, patches=()) -> bytes:
    """Rewrite `src` with a new segment that nothing uses."""
    original = src.read_bytes()
    image = ElfImage(original, src)
    vaddr = -(-max(s.vaddr + s.memsz for s in image.load_segments) // PAGE) * PAGE
    content = b"BINCFI\0\0" + bytes(88) + b"\xcc" * 64
    seg = writer.NewSegment(vaddr, 0x400, content, 0, 96, extra_sections=[(".bincfi.map", b"\1\2\3\4")])
    data = writer.build(original, list(patches), seg)
    writer.write_file(dst, data, src.stat().st_mode & 0o7777)
    return original


@pytest.mark.parametrize("program", ["/usr/bin/echo", "/usr/bin/ls"])
def test_rewritten_file_runs_and_keeps_original_bytes(tmp_path, program):
    src, dst = Path(program), tmp_path / Path(program).name
    original = add_inert_segment(src, dst)
    out = dst.read_bytes()
    before = ElfImage(original, src)
    after = ElfImage(out, dst)

    # Only the ELF header and the CET property bits change among the original bytes.
    prop = before.section(".note.gnu.property")
    allowed = set(range(64)) | (set(range(prop.offset, prop.offset + prop.size)) if prop else set())
    changed = {i for i in range(len(original)) if out[i] != original[i]}
    assert changed <= allowed
    for s in before.load_segments:
        assert s in after.load_segments
    new = [s for s in after.load_segments if s not in before.load_segments]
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

    run = subprocess.run([str(dst), "--version"], capture_output=True, check=False)
    ref = subprocess.run([str(src), "--version"], capture_output=True, check=False)
    assert (run.returncode, run.stdout) == (ref.returncode, ref.stdout)


def test_cet_feature_bits_are_cleared(tmp_path):
    src = Path("/usr/bin/true")
    if not ElfImage.from_path(src).x86_features & 3:
        pytest.skip("system binaries are not built with IBT/SHSTK")
    dst = tmp_path / "true"
    add_inert_segment(src, dst)
    assert ElfImage.from_path(dst).x86_features & 3 == 0
    assert subprocess.run([str(dst)]).returncode == 0


def test_patches_land_at_their_virtual_address(tmp_path):
    src = Path("/usr/bin/true")
    image = ElfImage.from_path(src)
    text = image.section(".text")
    dst = tmp_path / "true"
    add_inert_segment(src, dst, patches=[(text.addr + 16, b"\x90\x90\x90")])
    assert ElfImage.from_path(dst).read(text.addr + 16, 3) == b"\x90\x90\x90"


def test_rejects_segments_below_the_image(tmp_path):
    src = Path("/usr/bin/true")
    seg = writer.NewSegment(0x1000, 0x400, b"x", 0, 1)
    with pytest.raises(writer.ElfWriteError):
        writer.build(src.read_bytes(), [], seg)


def test_atomic_write_preserves_mode(tmp_path):
    dst = tmp_path / "f"
    writer.write_file(dst, b"abc", 0o755)
    assert dst.read_bytes() == b"abc" and (dst.stat().st_mode & 0o777) == 0o755
    assert [p.name for p in tmp_path.iterdir()] == ["f"]  # no temporary file left behind

# SPDX-License-Identifier: BSD-2-Clause
"""ElfImage against system binaries, using readelf as the reference."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest
from tests.system import system_lib, system_prog

from bincfi.elf import ElfImage, UnsupportedBinary
from bincfi.elf import constants as C

LS = system_prog("ls")
LIBC = system_lib("libc.so.6")
LDSO = Path(os.path.realpath("/lib64/ld-linux-x86-64.so.2"))
SYSTEM_BINARIES = [LS, LIBC, LDSO]


def _require(path: Path) -> None:
    if not path.exists():
        pytest.skip(f"{path} not present on this system")


@pytest.fixture(scope="module", params=SYSTEM_BINARIES, ids=lambda p: p.name)
def system_image(request) -> ElfImage:
    _require(request.param)
    return ElfImage.from_path(request.param)


def readelf(*args: str) -> str:
    return subprocess.run(["readelf", "-W", *args], capture_output=True, text=True, check=True).stdout


def test_kinds() -> None:
    for p in SYSTEM_BINARIES:
        _require(p)
    ls, libc, ldso = (ElfImage.from_path(p) for p in SYSTEM_BINARIES)
    assert ls.kind == "pie" and ls.is_pie
    assert libc.kind == "shared" and libc.soname == "libc.so.6"
    assert ldso.kind == "shared" and ldso.interp is None
    assert ls.interp == "/lib64/ld-linux-x86-64.so.2"


def test_build_id_matches_readelf(system_image: ElfImage) -> None:
    m = re.search(r"Build ID: ([0-9a-f]+)", readelf("-n", str(system_image.path)))
    assert m and system_image.build_id == m.group(1)


def test_relocation_count_matches_readelf(system_image: ElfImage) -> None:
    out = readelf("-r", str(system_image.path))
    expected = 0
    relr = 0
    for header, count, located in re.findall(
        r"Relocation section '([^']+)' at offset \S+ contains (\d+) entr\w+(?: which relocate (\d+) locations)?", out
    ):
        if header.startswith(".relr"):
            relr += int(located or 0)  # binutils >= 2.44 gives the count in the header
            continue
        expected += int(count)
    # binutils < 2.44 lists RELR entries as "N offsets" lines instead
    expected += relr or sum(int(n) for n in re.findall(r"^\s*(\d+) offsets", out, re.M))
    assert len(system_image.relocations) == expected


def test_relr_relocations_point_into_the_module() -> None:
    _require(LIBC)
    libc = ElfImage.from_path(LIBC)
    relr = [r for r in libc.relocations if r.table == "RELR"]
    if not relr:
        pytest.skip("this libc is not linked with DT_RELR (Ubuntu's is from glibc 2.36 on)")
    assert all(r.type == C.R_X86_64_RELATIVE for r in relr)
    assert all(libc.is_mapped(r.addend) for r in relr)


def test_needed_and_flags() -> None:
    """Checked against readelf: distributions differ in hardening (Debian and SUSE do not link
    ls with BIND_NOW; Ubuntu 26.04's ls is the Rust coreutils, without CET marks)."""
    _require(LS)
    ls = ElfImage.from_path(LS)
    assert "libc.so.6" in ls.needed
    dyn = readelf("-d", str(LS))
    assert ls.bind_now == bool(re.search(r"\(BIND_NOW\)|Flags:.*\bNOW\b|FLAGS_1\).*\bNOW\b", dyn))
    notes = readelf("-n", str(LS))
    assert bool(ls.x86_features & C.GNU_PROPERTY_X86_FEATURE_1_IBT) == bool(re.search(r"x86 feature: .*IBT", notes))
    assert bool(ls.x86_features & C.GNU_PROPERTY_X86_FEATURE_1_SHSTK) == bool(re.search(r"x86 feature: .*SHSTK", notes))


def test_code_ranges(system_image: ElfImage) -> None:
    names = [r.name for r in system_image.code_ranges]
    assert ".text" in names
    assert system_image.in_code(system_image.entry)
    ranges = system_image.code_ranges
    assert all(a.end <= b.start for a, b in zip(ranges, ranges[1:])), "ranges must be sorted and disjoint"


def test_init_array_points_into_code() -> None:
    _require(LS)
    ls = ElfImage.from_path(LS)
    assert ls.init_array, "a PIE has at least frame_dummy in .init_array"
    assert all(ls.in_code(p) for p in ls.init_array)


def test_read_returns_zeros_for_bss() -> None:
    _require(LS)
    ls = ElfImage.from_path(LS)
    bss = ls.section(".bss")
    assert bss is not None
    assert ls.read(bss.addr, 16) == bytes(16)
    assert ls.vaddr_to_offset(bss.addr + 8) is None


def test_read_matches_file_bytes() -> None:
    _require(LS)
    ls = ElfImage.from_path(LS)
    text = ls.section(".text")
    assert text is not None
    assert ls.read(text.addr, 32) == LS.read_bytes()[text.offset : text.offset + 32]


def test_exported_functions_include_libc_api() -> None:
    _require(LIBC)
    libc = ElfImage.from_path(LIBC)
    names = {s.name for s in libc.exported_functions}
    assert {"printf", "qsort", "system"} <= names  # and dlopen from glibc 2.34 on (before: libdl)
    assert all(libc.in_code(s.value) for s in libc.exported_functions if s.type == "STT_FUNC")


def test_stripped_binary_has_no_static_symbols() -> None:
    _require(LS)
    assert ElfImage.from_path(LS).static_symbols == []


def test_rejects_non_elf() -> None:
    with pytest.raises(UnsupportedBinary):
        ElfImage(b"definitely not an ELF file" * 4)


def test_rejects_32_bit_elf() -> None:
    header = bytearray(64)
    header[:7] = b"\x7fELF\x01\x01\x01"  # ELFCLASS32, little-endian, version 1
    header[16:18] = (2).to_bytes(2, "little")  # ET_EXEC
    header[18:20] = (3).to_bytes(2, "little")  # EM_386
    with pytest.raises(UnsupportedBinary):
        ElfImage(bytes(header) + bytes(64))


def test_dynamic_symbols_when_nothing_is_hashed(tmp_path):
    """A non-PIE executable whose dynamic symbols are all undefined: DT_GNU_HASH hashes none
    of them, and reading the table through PT_DYNAMIC alone undercounts it."""
    import shutil

    if shutil.which("gcc") is None:
        pytest.skip("needs gcc")
    c = tmp_path / "t.c"
    c.write_text('#include <stdio.h>\nint main(void){ printf("%d\\n", 42); return 0; }\n')
    exe = tmp_path / "t"
    subprocess.run(["gcc", "-O2", "-fno-pie", "-no-pie", "-o", exe, c], check=True)
    img = ElfImage.from_path(exe)
    readelf = subprocess.check_output(["readelf", "--dyn-syms", "-W", exe], text=True)
    count = sum(1 for line in readelf.splitlines() if re.match(r"\s*\d+:", line))
    assert len(img.dynamic_symbols) == count > 1
    slots = [r for r in img.relocations if r.type == C.R_X86_64_JUMP_SLOT]
    assert slots and all(r.symbol is not None and not r.symbol.defined for r in slots)

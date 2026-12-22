# SPDX-License-Identifier: BSD-2-Clause
"""docs/cases.md LDR-8: recognising libffi, its closure entries and its mmap GOT slot."""

from __future__ import annotations

from pathlib import Path

import pytest

from bincfi.analysis.module import analyze
from bincfi.analysis.targets import CALL_CLASS
from bincfi.elf import ElfImage
from bincfi.rewrite import libffi

LIBFFI = Path("/usr/lib/x86_64-linux-gnu/libffi.so.8")


@pytest.mark.skipif(not LIBFFI.exists(), reason="needs libffi")
def test_system_libffi_is_recognised():
    a = analyze(ElfImage.from_path(LIBFFI))
    f = libffi.find(a)
    assert f is not None
    # ffi_closure_unix64, its SSE variant, and (3.4) the Windows-ABI entry
    assert 1 <= len(f.entries) <= libffi.MAX_ENTRIES
    assert all(a.targets.classes[e] & CALL_CLASS for e in f.entries)
    sites = [i for i in a.dis if i.indirect and i.rip_ref in f.mmap_slots]
    assert sites, "libffi reaches mmap through its GOT"


def test_other_modules_are_not_libffi():
    a = analyze(ElfImage.from_path("/lib/x86_64-linux-gnu/libc.so.6"))
    assert libffi.find(a) is None

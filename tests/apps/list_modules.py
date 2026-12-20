# SPDX-License-Identifier: BSD-2-Clause
"""Print how many modules the app suite will rewrite for the scenarios BINCFI_APPS selects
(all by default), and the largest by code size: run before the suite in CI, where a single
huge module (libLLVM through lldb's Python bindings) once ran the runner out of memory.

    uv run python -m tests.apps.list_modules [N]
"""

from __future__ import annotations

import sys

from elftools.elf.elffile import ELFFile

from bincfi import deploy
from tests.apps.conftest import selected, selected_modules


def code_size(path) -> int:
    with open(path, "rb") as f:
        return sum(s["sh_size"] for s in ELFFile(f).iter_sections() if s["sh_flags"] & 0x4)  # SHF_EXECINSTR


def main(top: int = 15) -> None:
    programs, manifest = selected_modules()
    modules = deploy.prewarm_modules(programs, manifest)
    sizes = sorted(((code_size(p), str(p)) for _, p in modules if p is not None), reverse=True)
    missing = [name for name, p in modules if p is None]
    print(f"{len(selected())} scenarios: {len(modules)} modules, {sum(s for s, _ in sizes) / 2**20:.0f} MB of code")
    for size, path in sizes[:top]:
        print(f"  {size / 2**20:6.1f} MB  {path}")
    if missing:
        print(f"  not found: {', '.join(missing)}")


if __name__ == "__main__":
    main(*map(int, sys.argv[1:2]))

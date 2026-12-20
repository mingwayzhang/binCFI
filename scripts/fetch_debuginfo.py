#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Download detached debug files (with .symtab) for installed binaries from Ubuntu's public
debuginfod server, by build-id, into ~/.cache/bincfi/debuginfo/. Ground-truth tests use them
for binaries without a -dbg package (e.g. coreutils). Only the build-id is sent.

    uv run scripts/fetch_debuginfo.py $(dpkg -L coreutils | grep /usr/bin/)
"""

from __future__ import annotations

import os
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from bincfi.elf import ElfImage, UnsupportedBinary

SERVER = os.environ.get("BINCFI_DEBUGINFOD", "https://debuginfod.ubuntu.com")
CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "bincfi" / "debuginfo"


def fetch(path: str) -> str:
    try:
        bid = ElfImage.from_path(os.path.realpath(path)).build_id
    except (OSError, UnsupportedBinary) as exc:
        return f"skip {path}: {exc}"
    if not bid:
        return f"skip {path}: no build-id"
    out = CACHE / f"{bid}.debug"
    if out.exists():
        return f"cached {path}"
    try:
        with urllib.request.urlopen(f"{SERVER}/buildid/{bid}/debuginfo", timeout=120) as resp:
            data = resp.read()
    except OSError as exc:
        return f"fail {path}: {exc}"
    tmp = out.with_suffix(".tmp")
    tmp.write_bytes(data)
    tmp.rename(out)
    return f"fetched {path} ({len(data)} bytes)"


def main(paths: list[str]) -> int:
    CACHE.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(8) as ex:
        results = list(ex.map(fetch, paths))
    for r in results:
        print(r)
    return 1 if any(r.startswith("fail") for r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

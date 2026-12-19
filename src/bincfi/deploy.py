"""Deployment: the system-wide instrumented loader, and checking a program against the store
(docs/design.md, "Deployment").
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from bincfi import store
from bincfi.elf import ElfImage

LOADER = Path("/lib64/ld-bincfi64.so.2")  # the instrumented loader, installed by root
SYSTEM_LOADER = Path("/lib64/ld-linux-x86-64.so.2")


def install_loader(dest: Path = LOADER, source: Path = SYSTEM_LOADER, **rewrite_options) -> Path:
    """Rewrite `source` and put it at `dest` atomically (a temporary file in the same
    directory, renamed). Writing to /lib64 needs root."""
    from bincfi.rewrite.rewriter import rewrite

    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{dest.name}.", dir=dest.parent)
    os.close(fd)
    try:
        rewrite(source, tmp, **rewrite_options)
        os.chmod(tmp, 0o755)
        os.replace(tmp, dest)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return dest


def dependencies(program: Path, loader: Path = SYSTEM_LOADER) -> list[tuple[str, Path | None]]:
    """The modules the loader would load for `program`, as (name, resolved path or None if not
    found), from `ld.so --list` (it maps them without running any of their code). The vDSO
    and the loader itself are left out."""
    out = subprocess.run([str(loader), "--list", str(program)], capture_output=True, text=True, timeout=60)
    deps = []
    for line in out.stdout.splitlines():
        line = line.strip()
        if m := re.match(r"(\S+) => not found", line):
            deps.append((m.group(1), None))
        elif m := re.match(r"(\S+) => (\S+) \(0x[0-9a-f]+\)", line):
            deps.append((m.group(1), Path(m.group(2))))
    return deps


@dataclass
class AuditEntry:
    name: str
    path: Path | None
    status: str  # "instrumented", "missing" (not in the store), "no build-id", "not found"
    store_path: Path | None = None


def audit(program: Path, root: Path) -> list[AuditEntry]:
    """The program and the modules it needs, each with its store status."""
    entries = []
    for name, path in [(program.name, program), *dependencies(program)]:
        if path is None:
            entries.append(AuditEntry(name, None, "not found"))
            continue
        bid = ElfImage.from_path(path).build_id
        if not bid:
            entries.append(AuditEntry(name, path, "no build-id"))
            continue
        hit = store.lookup(root, path)
        entries.append(AuditEntry(name, path, "instrumented" if hit else "missing", hit))
    return entries

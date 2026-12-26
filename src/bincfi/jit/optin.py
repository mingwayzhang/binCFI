# SPDX-License-Identifier: BSD-2-Clause
"""The deploy-time opt-in (`bincfi jit enable PROGRAM [ENGINE...]`; docs/design.md, "JIT engines").

A record, `<store>/jit/<the program's absolute path, symbolic links resolved>`, opts one
program in to JIT engines: the engines' names, one per line. It is keyed by path rather than
build-id, so it outlives a package upgrade. store.put sets the program copy's header word
`jit_engines` from it (`word`, `with_word`), and `apply` patches the store copy that exists;
the loader reads only that word, from the main program's header (runtime/ldso/jit.c).
Launching is unchanged: no parameter, no environment variable.

Also the notes for prewarm and audit: programs known to need an engine they are not opted in
to (jit/catalog.py NOTES). A note never enables anything.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

from bincfi.elf import ElfImage
from bincfi.jit.catalog import ENGINE_BY_NAME, listed, notes_for
from bincfi.jit.emit import HEADER_JIT_ENGINES

JIT_DIR = "jit"


def path_of(root: str | os.PathLike, program: str | os.PathLike) -> Path:
    return Path(root) / JIT_DIR / os.path.realpath(program).lstrip("/")


def read(root: str | os.PathLike, program: str | os.PathLike) -> list[str]:
    """The engines `program` is opted in to."""
    p = path_of(root, program)
    if not p.is_file():
        return []
    return [w for line in p.read_text().splitlines() if (w := line.strip()) and not w.startswith("#")]


def write(root: str | os.PathLike, program: str | os.PathLike, engines: list[str]) -> Path:
    from bincfi.store import atomic

    for e in engines:
        if e not in ENGINE_BY_NAME:
            raise ValueError(f"no JIT engine {e!r} (known: {', '.join(ENGINE_BY_NAME)})")
    p = path_of(root, program)
    if not engines:
        p.unlink(missing_ok=True)
        return p
    text = "".join(f"{e}\n" for e in sorted(set(engines)))
    atomic(p, lambda tmp: Path(tmp).write_text(text), mode=0o644)
    return p


def records(root: str | os.PathLike) -> dict[str, list[str]]:
    """Every opted-in program: its path -> its engines."""
    top = Path(root) / JIT_DIR
    out = {}
    for p in sorted(top.rglob("*")) if top.is_dir() else ():
        if p.is_file() and not p.name.startswith("."):
            program = "/" + str(p.relative_to(top))
            out[program] = read(root, program)
    return out


def word(root: str | os.PathLike, build_id: str) -> int:
    """The header word for the copy of `build_id`: the engines of every opted-in program that
    is this file now (two paths with one build-id share a store copy)."""
    w = 0
    for program, engines in records(root).items():
        try:
            same = ElfImage.from_path(program).build_id == build_id
        except (OSError, ValueError):
            continue
        if same:
            for e in engines:
                if e in ENGINE_BY_NAME:
                    w |= 1 << (ENGINE_BY_NAME[e].id - 1)
    return w


def copy_word(path: str | os.PathLike) -> int:
    """The opt-in word a rewritten copy carries."""
    from bincfi.rewrite.sites import RewrittenModule

    return RewrittenModule.from_path(path).header_u32(HEADER_JIT_ENGINES)


def with_word(data: bytearray, w: int, label: str) -> bytes:
    """A rewritten copy's bytes with its opt-in word set to `w`."""
    from bincfi.rewrite.sites import RewrittenModule

    off = RewrittenModule(bytes(data), label).header_offset + HEADER_JIT_ENGINES
    data[off : off + 4] = w.to_bytes(4, "little")
    return bytes(data)


def apply(root: str | os.PathLike, build_id: str) -> Path | None:
    """Make the store copy of `build_id` (if there is one) carry its programs' opt-in, in a
    new file renamed over the old one. Returns the store path, or None without a copy."""
    from bincfi.store import atomic, path_for

    dst = path_for(root, build_id)
    if not dst.is_file():
        return None
    data = with_word(bytearray(dst.read_bytes()), word(root, build_id), str(dst))
    atomic(dst, lambda tmp: Path(tmp).write_bytes(data))
    return dst


def engines_loaded(program: Path) -> list[str]:
    """The JIT engines among the program and the libraries it loads, by name only (the
    rewrite verifies the rest)."""
    from bincfi.deploy import dependencies
    from bincfi.elf import UnsupportedBinary

    out: list[str] = []
    for _, path in [(program.name, program), *dependencies(program)]:
        if path is None:
            continue
        try:
            e = listed(ElfImage.from_path(path))
        except (OSError, UnsupportedBinary, ValueError):
            continue
        if e is not None and e.name not in out:
            out.append(e.name)
    return out


def notes(programs: Iterable[Path], root: Path) -> list[str]:
    """A note for each program known to need a JIT engine it is not opted in to."""
    out = []
    for prog in programs:
        enabled = read(root, prog)
        for engine, what in notes_for(prog):
            if engine not in enabled:
                out.append(f"note: {prog} uses the {engine} JIT engine; unless `bincfi jit enable {prog}`, {what}")
    return out

# SPDX-License-Identifier: BSD-2-Clause
"""The store of rewritten modules (docs/design.md, "Deployment").

Layout, shared with the instrumented ld.so (runtime/ldso/rt.c, swap_in):

    <root>/f10/<first two hex digits of the build-id>/<remaining hex digits>
    <root>/overrides/<build-id>
    <root>/jit/<the program's absolute path, symbolic links resolved>

`f10` is the binCFI header format the loader understands. The loader looks a module up by
the build-id of the file it opened and uses the store copy only if it is a regular file
owned by the user (or root), not writable by group or others, and carries the same build-id
in its binCFI header.

An overrides file lists indirect jumps of one original (by build-id and original address)
that must check both tables whatever the analysis labelled them, one per line:
`0x<site> <reason>`. It is the record of those decisions: `put` applies it whenever it
rewrites the module, and `relax` patches the store copy that exists. The loader never reads
it.

A jit file opts one program in to JIT engines (`bincfi jit enable`, rewrite/jit.py): the
engines' names, one per line. It is keyed by path rather than build-id, so it outlives a
package upgrade. `put` sets the program copy's header word `jit_engines` from it, and
`apply_jit` patches the store copy that exists; the loader reads only that word, from the
main program's header.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from bincfi.elf import ElfImage

FORMAT_DIR = "f10"
OVERRIDES_DIR = "overrides"
JIT_DIR = "jit"


def default_root() -> Path:
    """The store root, chosen the way the loader chooses it."""
    if os.environ.get("BINCFI_STORE"):
        return Path(os.environ["BINCFI_STORE"])
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg and xdg.startswith("/"):
        return Path(xdg) / "bincfi" / "store"
    return Path.home() / ".cache" / "bincfi" / "store"


def path_for(root: str | os.PathLike, build_id: str) -> Path:
    if len(build_id) < 4 or any(c not in "0123456789abcdef" for c in build_id):
        raise ValueError(f"not a build-id: {build_id!r}")
    return Path(root) / FORMAT_DIR / build_id[:2] / build_id[2:]


def lookup(root: str | os.PathLike, original: str | os.PathLike) -> Path | None:
    """The store copy of `original`, if there is one."""
    bid = ElfImage.from_path(original).build_id
    if not bid:
        return None
    p = path_for(root, bid)
    return p if p.is_file() else None


def build_id_of(original: str | os.PathLike) -> str:
    bid = ElfImage.from_path(original).build_id
    if not bid:
        raise ValueError(f"{original}: no build-id; the loader cannot find it in the store")
    return bid


def _atomic(dst: Path, produce, mode: int = 0o755) -> None:
    """Write `dst` through a temporary file in its directory: `produce(tmp_path)` fills it,
    then it is renamed over `dst`. Readers see the old file or the new one, never a partial
    one, and a process that has the old file mapped keeps it."""
    dst.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    fd, tmp = tempfile.mkstemp(prefix=f".{dst.name[:8]}.", dir=dst.parent)
    os.close(fd)
    try:
        produce(tmp)
        os.chmod(tmp, mode)
        os.replace(tmp, dst)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def put(
    root: str | os.PathLike, original: str | os.PathLike, loader: str | os.PathLike | None = None, **rewrite_options
) -> Path:
    """Rewrite `original` into the store (atomically) and return the store path. The
    store's overrides for it are applied.

    The copy of a dynamically linked executable gets the binCFI loader (`loader`, default
    the system-wide path) as its interpreter, like `bincfi rewrite` output, so it also runs
    on its own. Under `bincfi run` the loader is already running: ld.so only records the
    name as its own."""
    from bincfi.deploy import LOADER, interpreter_for
    from bincfi.rewrite.rewriter import rewrite

    image = ElfImage.from_path(original)
    bid = image.build_id
    if not bid:
        raise ValueError(f"{original}: no build-id; the loader cannot find it in the store")
    dst = path_for(root, bid)
    relaxed = set(rewrite_options.pop("relax", ())) | set(read_overrides(root, bid))
    interp = interpreter_for(image, loader if loader is not None else LOADER)
    word = jit_word(root, bid)

    def produce(tmp):
        rewrite(original, tmp, relax=relaxed, interp=interp, **rewrite_options)
        if word:
            with open(tmp, "r+b") as f:
                data = bytearray(f.read())
                f.seek(0)
                f.write(with_jit_word(data, word, str(original)))

    _atomic(dst, produce)
    return dst


# -- overrides ---------------------------------------------------------------------------


def overrides_path(root: str | os.PathLike, build_id: str) -> Path:
    path_for(root, build_id)  # validates the build-id
    return Path(root) / OVERRIDES_DIR / build_id


def read_overrides(root: str | os.PathLike, build_id: str) -> dict[int, str]:
    """Relaxed sites of one original: original address -> reason."""
    p = overrides_path(root, build_id)
    if not p.is_file():
        return {}
    out = {}
    for n, line in enumerate(p.read_text().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        site, _, reason = line.partition(" ")
        try:
            out[int(site, 16)] = reason.strip()
        except ValueError:
            raise ValueError(f"{p}:{n}: expected `0x<site> <reason>`, got {line!r}") from None
    return out


def write_overrides(root: str | os.PathLike, build_id: str, entries: dict[int, str]) -> Path:
    p = overrides_path(root, build_id)
    if not entries:
        p.unlink(missing_ok=True)
        return p
    text = "".join(f"{site:#x} {reason}".rstrip() + "\n" for site, reason in sorted(entries.items()))
    _atomic(p, lambda tmp: Path(tmp).write_text(text), mode=0o644)
    return p


def relax(root: str | os.PathLike, build_id: str) -> Path | None:
    """Make the store copy of `build_id` (if there is one) match its overrides file, by
    retargeting site calls (rewrite/sites.py) in a new file renamed over the old one.
    Returns the store path, or None if there is no store copy."""
    from bincfi.rewrite.sites import RewrittenModule

    dst = path_for(root, build_id)
    if not dst.is_file():
        return None
    module = RewrittenModule.from_path(dst)
    data = module.with_relaxed(set(read_overrides(root, build_id)))
    _atomic(dst, lambda tmp: Path(tmp).write_bytes(data))
    return dst


# -- JIT opt-in ------------------------------------------------------------------------------


def jit_path(root: str | os.PathLike, program: str | os.PathLike) -> Path:
    return Path(root) / JIT_DIR / os.path.realpath(program).lstrip("/")


def read_jit(root: str | os.PathLike, program: str | os.PathLike) -> list[str]:
    """The engines `program` is opted in to."""
    p = jit_path(root, program)
    if not p.is_file():
        return []
    return [w for line in p.read_text().splitlines() if (w := line.strip()) and not w.startswith("#")]


def write_jit(root: str | os.PathLike, program: str | os.PathLike, engines: list[str]) -> Path:
    from bincfi.rewrite.jit import ENGINE_BY_NAME

    for e in engines:
        if e not in ENGINE_BY_NAME:
            raise ValueError(f"no JIT engine {e!r} (known: {', '.join(ENGINE_BY_NAME)})")
    p = jit_path(root, program)
    if not engines:
        p.unlink(missing_ok=True)
        return p
    text = "".join(f"{e}\n" for e in sorted(set(engines)))
    _atomic(p, lambda tmp: Path(tmp).write_text(text), mode=0o644)
    return p


def jit_records(root: str | os.PathLike) -> dict[str, list[str]]:
    """Every opted-in program: its path -> its engines."""
    top = Path(root) / JIT_DIR
    out = {}
    for p in sorted(top.rglob("*")) if top.is_dir() else ():
        if p.is_file() and not p.name.startswith("."):
            program = "/" + str(p.relative_to(top))
            out[program] = read_jit(root, program)
    return out


def jit_word(root: str | os.PathLike, build_id: str) -> int:
    """The header word for the copy of `build_id`: the engines of every opted-in program that
    is this file now (two paths with one build-id share a store copy)."""
    from bincfi.rewrite.jit import ENGINE_BY_NAME

    word = 0
    for program, engines in jit_records(root).items():
        try:
            same = ElfImage.from_path(program).build_id == build_id
        except (OSError, ValueError):
            continue
        if same:
            for e in engines:
                if e in ENGINE_BY_NAME:
                    word |= 1 << (ENGINE_BY_NAME[e].id - 1)
    return word


def with_jit_word(data: bytearray, word: int, label: str) -> bytes:
    from bincfi.rewrite.emit import HEADER_JIT_ENGINES
    from bincfi.rewrite.sites import RewrittenModule

    off = RewrittenModule(bytes(data), label).header_offset + HEADER_JIT_ENGINES
    data[off : off + 4] = word.to_bytes(4, "little")
    return bytes(data)


def apply_jit(root: str | os.PathLike, build_id: str) -> Path | None:
    """Make the store copy of `build_id` (if there is one) carry its programs' opt-in, in a
    new file renamed over the old one. Returns the store path, or None without a copy."""
    dst = path_for(root, build_id)
    if not dst.is_file():
        return None
    data = with_jit_word(bytearray(dst.read_bytes()), jit_word(root, build_id), str(dst))
    _atomic(dst, lambda tmp: Path(tmp).write_bytes(data))
    return dst


# SPDX-License-Identifier: BSD-2-Clause
"""The store of rewritten modules (docs/design.md, "Deployment").

Layout, shared with the instrumented ld.so (runtime/ldso/rt.c, swap_in):

    <root>/f11/<first two hex digits of the build-id>/<remaining hex digits>
    <root>/overrides/<build-id>
    <root>/jit/<the program's absolute path, symbolic links resolved>   (jit/optin.py)

`f11` is the binCFI header format the loader understands. The loader looks a module up by
the build-id of the file it opened and uses the store copy only if it is a regular file
owned by the user (or root), not writable by group or others, and carries the same build-id
in its binCFI header.

An overrides file lists indirect jumps of one original (by build-id and original address)
that must check both tables whatever the analysis labelled them, one per line:
`0x<site> <reason>`. It is the record of those decisions: `put` applies it whenever it
rewrites the module, and `relax` patches the store copy that exists. The loader never reads
it.

A jit record opts one program in to JIT engines (`bincfi jit enable`): jit/optin.py, which
`put` asks for the program copy's opt-in word.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from bincfi.elf import ElfImage

FORMAT_DIR = "f11"
OVERRIDES_DIR = "overrides"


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


def atomic(dst: Path, produce, mode: int = 0o755) -> None:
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
    from bincfi.jit import optin
    from bincfi.rewrite.rewriter import rewrite

    image = ElfImage.from_path(original)
    bid = image.build_id
    if not bid:
        raise ValueError(f"{original}: no build-id; the loader cannot find it in the store")
    dst = path_for(root, bid)
    relaxed = set(rewrite_options.pop("relax", ())) | set(read_overrides(root, bid))
    interp = interpreter_for(image, loader if loader is not None else LOADER)
    word = optin.word(root, bid)

    def produce(tmp):
        rewrite(original, tmp, relax=relaxed, interp=interp, **rewrite_options)
        if word:  # the program's JIT opt-in (jit/optin.py)
            with open(tmp, "r+b") as f:
                data = bytearray(f.read())
                f.seek(0)
                f.write(optin.with_word(data, word, str(original)))

    atomic(dst, produce)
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
    atomic(p, lambda tmp: Path(tmp).write_text(text), mode=0o644)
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
    atomic(dst, lambda tmp: Path(tmp).write_bytes(data))
    return dst

"""The store of rewritten modules (docs/design.md, "Deployment").

Layout, shared with the instrumented ld.so (runtime/ldso/rt.c, swap_in):

    <root>/f2/<first two hex digits of the build-id>/<remaining hex digits>

`f2` is the binCFI header format the loader understands. The loader looks a module up by
the build-id of the file it opened and uses the store copy only if it is a regular file
owned by the user (or root), not writable by group or others, and carries the same build-id
in its binCFI header.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from bincfi.elf import ElfImage

FORMAT_DIR = "f2"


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


def put(root: str | os.PathLike, original: str | os.PathLike, **rewrite_options) -> Path:
    """Rewrite `original` into the store (atomically) and return the store path."""
    from bincfi.rewrite.rewriter import rewrite

    bid = ElfImage.from_path(original).build_id
    if not bid:
        raise ValueError(f"{original}: no build-id; the loader cannot find it in the store")
    dst = path_for(root, bid)
    dst.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    # Written under a temporary name and renamed: a loader never sees a partial file.
    fd, tmp = tempfile.mkstemp(prefix=f".{dst.name[:8]}.", dir=dst.parent)
    os.close(fd)
    try:
        rewrite(original, tmp, **rewrite_options)
        os.chmod(tmp, 0o755)
        os.replace(tmp, dst)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return dst

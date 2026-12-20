# SPDX-License-Identifier: BSD-2-Clause
"""The app suite's runtime: the instrumented loader and a store with every module the apps
load, rewritten by the code under test (`bincfi prewarm` with the built-in manifests).

Rewriting ~200 modules takes about a minute on 8 cores, so the result is kept under
~/.cache/bincfi/test-apps/<hash of src/bincfi>/ and reused until the tool changes; older
trees are removed when a new one is made.

Store copies of the programs name the loader as their interpreter, so they also run on their
own. /lib64/ld-bincfi64.so.2 is not installed by the tests; a short symlink in /tmp
(`short_loader`) stands in for it.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
from pathlib import Path

import pytest

from tests.e2e.harness import hash_files

SRC = Path(__file__).resolve().parents[2] / "src" / "bincfi"
CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "bincfi" / "test-apps"
SYSTEM_LOADER = Path("/lib64/ld-linux-x86-64.so.2")

# Programs the scenarios run; the ones not installed are skipped (tests/apps/README.md).
APPS = [
    "/usr/bin/bash",
    "/usr/bin/perl",
    "/usr/bin/python3.12",
    "/usr/bin/vim.basic",
    "/usr/bin/git",
    "/usr/bin/curl",
    "/usr/bin/openssl",
    "/usr/bin/ssh",
    "/usr/bin/ssh-keygen",
    "/usr/bin/pdftotext",
    "/usr/bin/pdfinfo",
    "/usr/bin/objdump",
    "/usr/bin/readelf",
    "/usr/bin/nm",
    "/usr/bin/x86_64-linux-gnu-as",
    "/usr/bin/x86_64-linux-gnu-ld.bfd",
    "/usr/bin/lynx",
    "/usr/bin/tshark",
    "/usr/bin/sqlite3",
    # C++ programs (libstdc++ under real workloads: STL, exceptions, iostreams, locales)
    "/usr/bin/gdb",
    "/usr/bin/apt-cache",
    "/usr/bin/apt-config",
    "/usr/bin/troff",
    "/usr/bin/grotty",
    "/usr/bin/tbl",
    "/usr/bin/eqn",
    "/usr/bin/pic",
    "/usr/bin/preconv",
    "/usr/bin/uconv",
    "/usr/bin/genrb",
    "/usr/bin/derb",
    "/usr/sbin/sgdisk",
    "/usr/bin/pdftoppm",
    "/usr/bin/pdftocairo",
    "/usr/bin/pdffonts",
    "/usr/bin/pdftohtml",
    # children the "children" scenario starts (M5: exec following)
    "/usr/bin/dash",
    "/usr/bin/sort",
    "/usr/bin/uniq",
    "/usr/bin/head",
    "/usr/bin/grep",
    "/usr/bin/tr",
    "/usr/bin/env",
    "/usr/bin/wc",
    "/usr/bin/cat",
]
MANIFESTS = ["perl", "python3", "binutils", "gconv"]  # gconv: iconv in gdb, preconv


def tool_hash() -> str:
    h = hashlib.sha256()
    for p in sorted(SRC.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            h.update(str(p.relative_to(SRC)).encode() + b"\0" + p.read_bytes())
    return h.hexdigest()[:16]


def short_loader(target: Path) -> Path:
    """A path for the loader short enough for an in-place PT_INTERP edit (at most 27 bytes):
    /tmp/bc<uid>-<tool hash>/ld, a symlink to `target`. The directory must be the user's own
    and closed to others, or the suite stops (another user could plant a loader there)."""
    uid = os.getuid()
    for old in Path("/tmp").glob(f"bc{uid}-*"):
        if not old.name.endswith(tool_hash()[:6]) and old.lstat().st_uid == uid:
            shutil.rmtree(old, ignore_errors=True)
    d = Path(f"/tmp/bc{uid}-{tool_hash()[:6]}")
    d.mkdir(mode=0o700, exist_ok=True)
    st = d.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or st.st_mode & 0o077:
        pytest.fail(f"{d} is not a private directory of this user")
    link = d / "ld"
    if not link.is_symlink() or link.readlink() != target:
        link.unlink(missing_ok=True)
        link.symlink_to(target)
    assert len(str(link)) <= len("/lib64/ld-linux-x86-64.so.2"), link
    return link


class AppRuntime:
    """Two ways to run a program protected: through the loader (`bincfi run`: the loader
    swaps in the store copy when it opens the program), and directly (the store copy itself,
    started by the kernel, which runs the loader named by its PT_INTERP). Each returns the
    argv and the file to execute."""

    def __init__(self, loader: Path, store: Path):
        self.loader = loader
        self.store = store

    def env(self, base: dict[str, str]) -> dict[str, str]:
        env = {k: v for k, v in base.items() if not k.startswith("BINCFI_")}
        env.update(BINCFI_STORE=str(self.store), BINCFI_UNINSTRUMENTED="deny")
        return env

    def through_loader(self, program: str, args: list[str]) -> tuple[list[str], None]:
        return [str(self.loader), "--argv0", program, program, *args], None

    def directly(self, program: str, args: list[str]) -> tuple[list[str], str]:
        from bincfi import store

        copy = store.lookup(self.store, program)
        assert copy is not None, f"{program} is not in the store"
        return [program, *args], str(copy)


@pytest.fixture(scope="session")
def app_runtime() -> AppRuntime:
    from bincfi import deploy
    from bincfi.rewrite.rewriter import rewrite

    tree = CACHE / tool_hash()
    loader, store = tree / "ld.so.cfi", tree / "store"
    if not loader.exists():
        if CACHE.is_dir():
            for old in CACHE.iterdir():
                shutil.rmtree(old, ignore_errors=True)
        tree.mkdir(parents=True)
        rewrite(SYSTEM_LOADER, tree / "ld.so.tmp")
        (tree / "ld.so.tmp").rename(loader)
    programs = [Path(a) for a in APPS if Path(a).exists()]
    manifest = deploy.default_manifest()
    for name in MANIFESTS:
        manifest += deploy.read_manifest(name)
    # BINCFI_PREWARM_JOBS overrides deploy.default_jobs() (half the cores): CI runners have
    # 4 cores and memory for more than 2 rewrites at once.
    jobs = int(os.environ["BINCFI_PREWARM_JOBS"]) if os.environ.get("BINCFI_PREWARM_JOBS") else None
    entries = deploy.prewarm(programs, store, manifest=manifest, loader=short_loader(loader), jobs=jobs)
    failed = [f"{e.path or e.name}: {e.status} {e.error}" for e in entries if not e.ok]
    assert not failed, "prewarm failed:\n" + "\n".join(failed)
    originals = [e.path for e in entries]
    before = hash_files(originals)
    yield AppRuntime(loader, store)
    assert hash_files(originals) == before, "an original module changed during the app suite"

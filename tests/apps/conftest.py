"""The app suite's runtime: the instrumented loader and a store with every module the apps
load, rewritten by the code under test (`bincfi prewarm` with the built-in manifests).

Rewriting ~200 modules takes about a minute on 8 cores, so the result is kept under
~/.cache/bincfi/test-apps/<hash of src/bincfi>/ and reused until the tool changes; older
trees are removed when a new one is made.
"""

from __future__ import annotations

import hashlib
import os
import shutil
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
]
MANIFESTS = ["perl", "python3", "binutils", "gconv"]  # gconv: iconv in gdb, preconv


def tool_hash() -> str:
    h = hashlib.sha256()
    for p in sorted(SRC.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            h.update(str(p.relative_to(SRC)).encode() + b"\0" + p.read_bytes())
    return h.hexdigest()[:16]


class AppRuntime:
    def __init__(self, loader: Path, store: Path):
        self.loader = loader
        self.store = store

    def env(self, base: dict[str, str]) -> dict[str, str]:
        env = {k: v for k, v in base.items() if not k.startswith("BINCFI_")}
        env.update(BINCFI_STORE=str(self.store), BINCFI_UNINSTRUMENTED="deny")
        return env

    def argv(self, program: str, args: list[str]) -> list[str]:
        return [str(self.loader), "--argv0", program, program, *args]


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
    entries = deploy.prewarm(programs, store, manifest=manifest)
    failed = [f"{e.path or e.name}: {e.status} {e.error}" for e in entries if not e.ok]
    assert not failed, "prewarm failed:\n" + "\n".join(failed)
    originals = [e.path for e in entries]
    before = hash_files(originals)
    yield AppRuntime(loader, store)
    assert hash_files(originals) == before, "an original module changed during the app suite"

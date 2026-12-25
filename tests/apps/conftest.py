# SPDX-License-Identifier: BSD-2-Clause
"""The app suite's runtime: the instrumented loader and a store with every module the apps
load, rewritten by the code under test (`bincfi prewarm` with the built-in manifests).

Rewriting the ~560 modules of all scenarios takes a few minutes on 8 cores, so the result is
kept under ~/.cache/bincfi/test-apps/<hash of src/bincfi>/ and reused until the tool changes;
older trees are removed when a new one is made. BINCFI_APPS=name,... selects scenarios (CI
runs a subset): only their programs and manifests are rewritten, into a tree of their own.

Store copies of the programs name the loader as their interpreter, so they also run on their
own. /lib64/ld-bincfi64.so.2 is not installed by the tests; a short symlink in /tmp
(`short_loader`) stands in for it.
"""

from __future__ import annotations

import glob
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

# The scenarios' PATH: the system's directories only (inside a distribution root the test
# environment's own bin directory comes first, and its python3 is in no store).
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def installed(*names: str) -> str:
    """The first of `names` that exists: an absolute path, or a program name looked up in
    the system's bin and sbin directories (Debian 11 keeps bash and grep in /bin, RHEL
    sgdisk in /usr/sbin). Otherwise the first candidate, and its scenario skips."""
    cands = [n if n.startswith("/") else d + n for n in names
             for d in (("",) if n.startswith("/") else ("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"))]
    return next((c for c in cands if os.path.exists(c)), cands[0])


def _python() -> str:
    """The system's python3 (python3.12 on Ubuntu 24.04, python3.6 on RHEL 8, ...)."""
    p = os.path.realpath("/usr/bin/python3")
    return p if os.path.exists(p) else "/usr/bin/python3.12"


PYTHON = _python()
# A BFD plugin for nm's --plugin: libdep (binutils >= 2.36), else gcc's LTO plugin.
NM_PLUGIN = next(
    (p for g in ("/usr/lib/x86_64-linux-gnu/bfd-plugins/libdep.so", "/usr/lib64/bfd-plugins/libdep.so",
                 "/usr/lib/gcc/x86_64-linux-gnu/*/liblto_plugin.so", "/usr/libexec/gcc/x86_64-*-linux/*/liblto_plugin.so",
                 "/usr/lib64/gcc/x86_64-suse-linux/*/liblto_plugin.so")
     for p in sorted(glob.glob(g))),
    "/usr/lib/x86_64-linux-gnu/bfd-plugins/libdep.so",
)

# The BFD plugins the binutils scenarios need: libdep and gcc's LTO plugin, not the whole
# `binutils` manifest, which takes every plugin, LLVMgold too on a system with LLVM (GitHub's
# runners): libLLVM's rewrite takes about 14 GB (docs/cases.md DEP-6). nm runs with --plugin.
BFD_PLUGINS = ("/usr/lib/x86_64-linux-gnu/bfd-plugins/libdep.so", "/usr/lib64/bfd-plugins/libdep.so",
               "/usr/lib/bfd-plugins/liblto_plugin.so", "/usr/lib64/bfd-plugins/liblto_plugin.so",
               "/usr/lib/gcc/x86_64-linux-gnu/*/liblto_plugin.so", "/usr/libexec/gcc/x86_64-*-linux/*/liblto_plugin.so",
               "/usr/lib64/gcc/x86_64-suse-linux/*/liblto_plugin.so")

# Per scenario: the programs it runs protected (the ones not installed are skipped,
# tests/apps/README.md) and the modules they load with dlopen: a built-in manifest name
# (src/bincfi/manifests) or a glob. The first program is the one the scenario runs
# (test_apps.py). Paths are resolved for the system the suite runs on (installed()).
SCENARIOS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "bash": ((installed("bash"),), ()),
    # M5: children followed through exec; python3's subprocess needs lib-dynload modules
    # (not the whole python3 manifest: on GitHub's runners its dist-packages glob reaches
    # lldb, i.e. libLLVM and libclang-cpp).
    "children": (tuple(installed(p) for p in ("bash", "dash", "sort", "uniq", "head", "grep", "tr", "env", "wc", "cat",
                                              "perl")) + (PYTHON,),
                 (f"/usr/lib*/{os.path.basename(PYTHON)}/lib-dynload/*.so",)),
    "perl": ((installed("perl"),), ("perl",)),
    "python3": ((PYTHON,), ("python3",)),
    "vim": ((installed("vim.basic", "vim"),), ()),
    "git": ((installed("git"),), ()),
    "curl": ((installed("curl"),), ()),
    "lynx": ((installed("lynx"), installed("dash")), ()),  # dash: mailcap tests run through sh
    "openssl": ((installed("openssl"),), ()),
    "ssh": ((installed("ssh"),), ()),
    "ssh-keygen": ((installed("ssh-keygen"),), ()),
    "pdftotext": ((installed("pdftotext"),), ()),
    "pdfinfo": ((installed("pdfinfo"),), ()),
    "objdump": ((installed("objdump"),), BFD_PLUGINS),
    "readelf": ((installed("readelf"),), BFD_PLUGINS),
    "nm": ((installed("nm"),), BFD_PLUGINS),
    "as": ((installed("x86_64-linux-gnu-as", "as"),), BFD_PLUGINS),
    "ld": ((installed("x86_64-linux-gnu-ld.bfd", "ld.bfd"),), BFD_PLUGINS),
    # C++ programs (libstdc++ under real workloads: STL, exceptions, iostreams, locales)
    # gconv: iconv; libdebuginfod: elfutils 0.178's libdw loads it with dlopen (Fedora 30);
    # lib-dynload: the embedded Python's extension modules, where Fedora keeps _heapq & co.
    "gdb": ((installed("gdb"),), ("gconv", "/usr/lib64/libdebuginfod-*.so", "/usr/lib*/python3*/lib-dynload/*.so")),
    "apt-cache": ((installed("apt-cache"),), ()),
    "apt-config": ((installed("apt-config"),), ()),
    "troff": ((installed("troff"),), ()),
    "grotty": ((installed("grotty"),), ()),
    "tbl": ((installed("tbl"),), ()),
    "eqn": ((installed("eqn"),), ()),
    "pic": ((installed("pic"),), ()),
    "preconv": ((installed("preconv"),), ("gconv",)),
    "uconv": ((installed("uconv"),), ()),
    "genrb": ((installed("genrb"),), ()),
    "derb": ((installed("derb"),), ()),
    "sgdisk": ((installed("sgdisk"),), ()),
    "pdftoppm": ((installed("pdftoppm"),), ()),
    "pdftocairo": ((installed("pdftocairo"),), ()),
    "pdffonts": ((installed("pdffonts"),), ()),
    "pdftohtml": ((installed("pdftohtml"),), ()),
}


def selected() -> list[str]:
    """Scenario names from BINCFI_APPS (comma-separated), or all of them."""
    spec = os.environ.get("BINCFI_APPS", "").strip()
    if not spec:
        return list(SCENARIOS)
    names = [n.strip() for n in spec.split(",") if n.strip()]
    unknown = [n for n in names if n not in SCENARIOS]
    if unknown:
        raise pytest.UsageError(f"BINCFI_APPS: unknown scenarios {unknown}; known: {', '.join(SCENARIOS)}")
    return names


def selected_modules() -> tuple[list[Path], list[Path]]:
    """The selected scenarios' installed programs and their dlopen modules."""
    from bincfi import deploy

    programs: dict[str, Path] = {}
    manifest: list[Path] = deploy.default_manifest()
    seen: set[str] = set()
    for name in selected():
        progs, extra = SCENARIOS[name]
        programs.update((p, Path(p)) for p in progs if Path(p).exists())
        for spec in extra:
            if spec in seen:
                continue
            seen.add(spec)
            manifest += [Path(m) for m in sorted(glob.glob(spec))] if spec.startswith("/") else deploy.read_manifest(spec)
    return list(programs.values()), manifest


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
        # Every message on stderr, where the scenarios compare output (by default a warning
        # goes there only on a terminal: docs/cases.md LDR-29).
        env.update(BINCFI_STORE=str(self.store), BINCFI_UNINSTRUMENTED="deny", BINCFI_LOG="stderr")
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

    names = selected()
    tag = tool_hash()
    if names != list(SCENARIOS):  # a subset gets its own tree: the full store would hide a missing module
        tag += "-" + hashlib.sha256(",".join(sorted(names)).encode()).hexdigest()[:8]
    tree = CACHE / tag
    loader, store = tree / "ld.so.cfi", tree / "store"
    if not loader.exists():
        if CACHE.is_dir():
            for old in CACHE.iterdir():
                if not old.name.startswith(tool_hash()):
                    shutil.rmtree(old, ignore_errors=True)
        tree.mkdir(parents=True, exist_ok=True)
        rewrite(SYSTEM_LOADER, tree / "ld.so.tmp")
        (tree / "ld.so.tmp").rename(loader)
    programs, manifest = selected_modules()
    # BINCFI_PREWARM_JOBS overrides deploy.default_jobs() (half the cores): CI runners have
    # 4 cores and memory for more than 2 rewrites at once.
    jobs = int(os.environ["BINCFI_PREWARM_JOBS"]) if os.environ.get("BINCFI_PREWARM_JOBS") else None
    entries = deploy.prewarm(programs, store, manifest=manifest, loader=short_loader(loader), jobs=jobs)
    failed = [f"{e.path or e.name}: {e.status} {e.error}" for e in entries if not e.ok]
    assert not failed, "prewarm failed:\n" + "\n".join(failed)
    if "python3" in names:  # its `-X perf` step needs the cpython-perf engine (`bincfi jit enable`)
        from bincfi import store as stores
        from bincfi.elf import ElfImage

        stores.write_jit(store, PYTHON, ["cpython-perf"])
        stores.apply_jit(store, ElfImage.from_path(PYTHON).build_id)
    originals = [e.path for e in entries]
    before = hash_files(originals)
    yield AppRuntime(loader, store)
    assert hash_files(originals) == before, "an original module changed during the app suite"

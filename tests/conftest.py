# SPDX-License-Identifier: BSD-2-Clause
"""Shared pytest fixtures: locating the compiled test corpus."""

from __future__ import annotations

from pathlib import Path

import pytest
from tests.system import GLIBC_COMPANIONS, system_lib

CORPUS_DIR = Path(__file__).parent / "corpus"
CORPUS_BUILD = CORPUS_DIR / "build"


def corpus_configs() -> list[Path]:
    """Built corpus configuration directories, e.g. build/gcc-pie-O2."""
    if not CORPUS_BUILD.is_dir():
        return []
    return sorted(p for p in CORPUS_BUILD.iterdir() if p.is_dir())


def corpus_programs() -> list[Path]:
    """Stripped corpus executables (not ground-truth .gt files, not shared libraries)."""
    progs = []
    for config in corpus_configs():
        for p in sorted(config.iterdir()):
            if p.suffix in (".gt", ".so") or p.name.endswith(".so.gt"):
                continue
            if p.is_file() and p.stat().st_mode & 0o111:
                progs.append(p)
    return progs


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--apps",
        action="store_true",
        help="run the app suite (tests/apps): real programs, every module rewritten, deny mode; "
        "the first run after a code change rewrites ~200 modules",
    )
    parser.addoption(
        "--pairing",
        action="store_true",
        help="run the pairing tracer (tests/pairing): single-steps rewritten programs and checks "
        "that every ret goes where its call pushed",
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    for marker, option, reason in (
        ("apps", "--apps", "app suite: run with --apps"),
        ("pairing", "--pairing", "pairing tracer: run with --pairing"),
    ):
        if config.getoption(option):
            continue
        skip = pytest.mark.skip(reason=reason)
        for item in items:
            if marker in item.keywords:
                item.add_marker(skip)


def program_id(path: Path) -> str:
    return f"{path.parent.name}/{path.name}"


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if "corpus_program" in metafunc.fixturenames:
        progs = corpus_programs()
        if not progs:
            metafunc.parametrize(
                "corpus_program",
                [pytest.param(None, marks=pytest.mark.skip(reason="corpus not built: run make -C tests/corpus"))],
            )
        else:
            metafunc.parametrize("corpus_program", progs, ids=[program_id(p) for p in progs])


@pytest.fixture(scope="session")
def assemble(tmp_path_factory: pytest.TempPathFactory):
    """Assemble and link a GNU-as source into a small ELF file, without a C compiler.

    `kind` is "shared" (ET_DYN, -shared), "exec" (ET_EXEC, static, entry `_start`) or
    "static-pie" (ET_DYN without an interpreter, entry `_start`; it runs only if it needs
    no relocations, i.e. uses RIP-relative addressing throughout).
    """
    import subprocess

    workdir = tmp_path_factory.mktemp("asm")
    counter = iter(range(1_000_000))

    def build(source: str, kind: str = "shared", ldflags: tuple[str, ...] = ()) -> Path:
        n = next(counter)
        src, obj, out = workdir / f"t{n}.s", workdir / f"t{n}.o", workdir / f"t{n}.elf"
        src.write_text(source)
        subprocess.run(["as", "--64", "-o", obj, src], check=True)
        flags = {
            "shared": ["-shared"],
            "exec": ["-static", "-e", "_start"],
            "static-pie": ["-pie", "--no-dynamic-linker", "-e", "_start"],
        }[kind]
        subprocess.run(["ld", *flags, *ldflags, "--eh-frame-hdr", "-z", "noexecstack", "-o", out, obj], check=True)
        return out

    return build


SYSTEM_LOADER = Path("/lib64/ld-linux-x86-64.so.2")
SYSTEM_LIBC = system_lib("libc.so.6")


class CfiRuntime:
    """The instrumented ld.so and a store of rewritten modules, for running whole processes
    under binCFI. `run([prog, args...])` runs `<loader> prog args...` with BINCFI_STORE set.
    `short_loader` is a path to the loader short enough for an in-place PT_INTERP edit (a
    test stand-in for /lib64/ld-bincfi64.so.2), for copies the kernel starts directly."""

    def __init__(self, loader: Path, store: Path, short_loader: Path):
        self.loader = loader
        self.store = store
        self.short_loader = short_loader

    def put(self, original: str | Path, **rewrite_options) -> Path:
        from bincfi import store

        found = store.lookup(self.store, original)
        return found if found is not None else store.put(self.store, original, **rewrite_options)

    def put_dependencies(self, program: str | Path | None, manifest=()) -> None:
        """Rewritten copies of every library `program` loads, and of the `manifest`'s modules
        and theirs (`deploy.default_manifest()`: NSS modules, libgcc_s): a copy runs only
        among rewritten modules (an uninstrumented one faults on its first native entry into
        rewritten code)."""
        from bincfi import deploy

        modules = deploy.dependencies(Path(program)) if program is not None else []
        for name, path in [*modules, *deploy.prewarm_modules([], manifest)]:
            assert path is not None, f"{program}: {name} not found"
            self.put(path)

    def env(self, **extra: str) -> dict[str, str]:
        import os

        env = {k: v for k, v in os.environ.items() if not k.startswith("BINCFI_")}
        env["BINCFI_STORE"] = str(self.store)
        # Every message on stderr, where the tests read them (by default the loader writes a
        # note to stderr only when it is a terminal: docs/cases.md LDR-29); "" for the default.
        env["BINCFI_LOG"] = "stderr"
        env.update(extra)
        return env

    def run(self, argv, env: dict[str, str] | None = None, timeout: float = 60, **kw):
        import subprocess

        return subprocess.run(
            [str(self.loader), *map(str, argv)], env=env or self.env(), capture_output=True, timeout=timeout, check=False, **kw
        )


class FakeSyslog:
    """A syslog socket (the loader's BINCFI_SYSLOG) that keeps what it receives: datagrams, or
    with stream=True, NUL-terminated messages on connections."""

    def __init__(self, stream: bool = False):
        import socket
        import tempfile

        self.dir = Path(tempfile.mkdtemp(prefix="bcl", dir="/tmp"))  # sun_path holds 107 bytes
        self.path = self.dir / "log"
        self.stream = stream
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM)
        self.sock.bind(str(self.path))
        if stream:
            self.sock.listen(16)
        self.sock.setblocking(False)

    def messages(self) -> list[bytes]:
        out = []
        while True:
            try:
                if not self.stream:
                    out.append(self.sock.recv(65536))
                    continue
                conn, _ = self.sock.accept()
            except BlockingIOError:
                return out
            with conn:
                conn.settimeout(5)
                data = b""
                while chunk := conn.recv(65536):
                    data += chunk
                out += [m for m in data.split(b"\0") if m]

    def close(self) -> None:
        import shutil

        self.sock.close()
        shutil.rmtree(self.dir)


@pytest.fixture
def fake_syslog():
    log = FakeSyslog()
    yield log
    log.close()


@pytest.fixture(scope="session")
def cfi_runtime(tmp_path_factory: pytest.TempPathFactory) -> CfiRuntime:
    """The system loader rewritten, and a store holding rewritten libc (~10 s, once per run)."""
    from bincfi.rewrite.rewriter import rewrite

    if not SYSTEM_LOADER.exists() or not SYSTEM_LIBC.exists():
        pytest.skip("needs the x86-64 glibc loader and libc")
    import shutil
    import tempfile

    d = tmp_path_factory.mktemp("cfi-runtime")
    loader = d / "ld.so.cfi"
    rewrite(SYSTEM_LOADER, loader)
    short = Path(tempfile.mkdtemp(prefix="bc", dir="/tmp"))
    (short / "ld").symlink_to(loader)
    rt = CfiRuntime(loader, d / "store", short / "ld")
    rt.put(SYSTEM_LIBC)
    for companion in GLIBC_COMPANIONS:
        rt.put(companion)
    yield rt
    shutil.rmtree(short)

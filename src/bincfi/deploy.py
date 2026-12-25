# SPDX-License-Identifier: BSD-2-Clause
"""Deployment: the system-wide instrumented loader, checking a program against the store,
and filling the store ahead of time (docs/design.md, "Deployment").
"""

from __future__ import annotations

import glob
import os
import re
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from bincfi import store
from bincfi.elf import ElfImage

LOADER = Path("/lib64/ld-bincfi64.so.2")  # the instrumented loader, installed by root
SYSTEM_LOADER = Path("/lib64/ld-linux-x86-64.so.2")


def interpreter_for(image: ElfImage, loader: str | os.PathLike = LOADER) -> str | None:
    """The interpreter a rewritten copy of `image` gets: the binCFI loader for a dynamically
    linked executable, so that the copy runs on its own (`./prog.cfi`: the kernel starts the
    binCFI loader, which finds the store as it does under `bincfi run`); None for a module
    that keeps its own (shared libraries, ld.so, static executables)."""
    if image.kind in ("exec", "pie") and image.interp is not None:
        return str(loader)
    return None


def launch(
    program: str | os.PathLike, args: list[str], loader: Path, root: Path, argv0: str | None = None
) -> tuple[Path, list[str]]:
    """How `bincfi run` starts `program`: (file to execute, argv): the binCFI loader, which
    swaps in store copies as it opens the program and its libraries. `program` is started as
    execvp would start it (`exec_plan`): a `#!` script through its interpreter, a file that is
    neither ELF nor a script through /bin/sh (docs/cases.md DEP-5). The ELF program gets
    `argv0` (default: `program`) as its argv[0], through the loader's `--argv0` when it is not
    the path the loader opens. A static program is re-executed by glibc's loader by its path;
    the binCFI loader's execve runs its store copy instead, or applies the mode (docs/cases.md
    LDR-4). `root` is kept for callers."""
    file, argv = exec_plan(os.fspath(program), args, argv0)
    head = [str(loader)] if argv[0] == file else [str(loader), "--argv0", argv[0]]
    return loader, [*head, file, *argv[1:]]


# -- starting a program as execve and execvp would (docs/cases.md DEP-5) -------------------

SCRIPT_HEAD = 256  # BINPRM_BUF_SIZE: the bytes the kernel reads of a file to find `#!`
SCRIPT_DEPTH = 4  # interpreters that are scripts themselves, before the kernel's ELOOP
SHELL = "/bin/sh"  # what execvp runs a file with that is neither ELF nor `#!` (_PATH_BSHELL)
ELF_MAGIC = b"\x7fELF"


def shebang(head: bytes) -> tuple[str, str | None] | None:
    """The interpreter and its optional argument named by `head`, a file's first bytes, parsed
    as Linux parses them (fs/binfmt_script.c): None if it does not start with `#!`. The line
    ends at the first newline within 256 bytes. Spaces and tabs around it are dropped; the
    interpreter is its first word (up to a space, tab or NUL), and the rest, from the next
    non-blank character, is ONE argument (nothing is split or unquoted; a NUL ends it). A
    carriage return is kept, as by the kernel, so a CRLF script names "/bin/sh\\r". Raises
    ValueError (the kernel's ENOEXEC) for a line with no interpreter, or one whose name runs
    past the 256 bytes."""
    if head[:2] != b"#!":
        return None
    buf = head[:SCRIPT_HEAD].ljust(SCRIPT_HEAD, b"\0")
    last = SCRIPT_HEAD - 1  # the kernel's buf_end: an inclusive bound, as in its loops below

    def non_blank(i: int, j: int) -> int | None:
        return next((k for k in range(i, j + 1) if buf[k] not in b" \t"), None)

    def terminator(i: int, j: int) -> int | None:
        return next((k for k in range(i, j + 1) if buf[k] in b" \t\0"), None)

    end = buf.find(b"\n", 0, SCRIPT_HEAD)
    if end < 0:
        start = non_blank(2, last)
        if start is None or terminator(start, last) is None:
            raise ValueError("no interpreter, or its name does not fit in the first 256 bytes")
        end = last
    while buf[end - 1] in b" \t":
        end -= 1
    name = non_blank(2, end)
    if name is None or name == end:
        raise ValueError("no interpreter")
    sep = terminator(name, end)
    arg = None
    if sep is not None and sep < end and buf[sep] != 0:
        start = non_blank(sep, end)
        arg = buf[start:end].split(b"\0", 1)[0]
    interp = buf[name : sep if sep is not None and sep < end else end].split(b"\0", 1)[0]
    return os.fsdecode(interp), (os.fsdecode(arg) if arg is not None else None)


def _openable_path(path: str) -> str:
    """`path` as the loader must be given it: with a slash, since ld.so looks a bare name up
    in the library path, and not starting with `-`, which it would take for an option."""
    return path if "/" in path and not path.startswith("-") else "./" + path


def exec_plan(program: str, args: list[str], argv0: str | None = None) -> tuple[str, list[str]]:
    """(the ELF file, its argv) that execvp(program, [argv0 or program, *args]) ends up
    running, `program` being a path (a name from PATH is resolved by the caller, as execvp
    does). A `#!` script runs its interpreter with argv [interpreter, (argument), script,
    args...], argv[0] dropped, as the kernel does; an interpreter that is a script itself is
    followed the same way, up to `SCRIPT_DEPTH` levels. A file the kernel cannot execute
    (ENOEXEC: neither ELF nor `#!`, or an interpreter that is neither) runs as [/bin/sh,
    program, args...], as execvp does. Scripts, interpreters and files for the shell must be
    executable, as the kernel requires (EACCES comes before ENOEXEC, so a data file is never
    run); an ELF program named directly need not be (the loader opens it).
    Raises OSError with the kernel's errno: ENOENT for a missing program or interpreter
    ("bad interpreter"), EACCES, ELOOP. The file returned contains a slash (`_openable_path`)."""
    import errno

    argv = [program if argv0 is None else argv0, *args]
    file = program
    for depth in range(SCRIPT_DEPTH + 1):
        try:
            with open(file, "rb") as f:
                head = f.read(SCRIPT_HEAD)
        except OSError as exc:
            if depth == 0:
                raise
            raise OSError(exc.errno, f"bad interpreter: {exc.strerror}", file) from None
        if depth and not os.access(file, os.X_OK):
            raise OSError(errno.EACCES, "bad interpreter: Permission denied", file)
        if head[:4] == ELF_MAGIC:
            return _openable_path(file), argv
        # execve checks permission before the format: a file without execute permission fails
        # with EACCES, so execvp never reaches its shell fallback (a data file is not run).
        if not os.access(file, os.X_OK):
            raise OSError(errno.EACCES, "Permission denied", file)
        try:
            line = shebang(head)
        except ValueError:
            line = None
        if line is None:  # ENOEXEC: execvp runs the program with the shell
            if file == SHELL:
                raise OSError(errno.ENOEXEC, "Exec format error", file)
            return exec_plan(SHELL, [program, *args])
        name, arg = line
        argv = [name, *([arg] if arg is not None else []), file, *argv[1:]]
        file = name
    raise OSError(errno.ELOOP, "too many levels of #! interpreters", program)


def _env_command(words: list[str]) -> str | None:
    """The program `env WORDS` runs (GNU coreutils' env): after its options and NAME=VALUE
    assignments; `-S` splits its string into words (`#!/usr/bin/env -S python3 -u`)."""
    words = " ".join(words).split()
    i = 0
    while i < len(words):
        w = words[i]
        if w == "--":
            return words[i + 1] if i + 1 < len(words) else None
        if w in ("-u", "--unset", "-C", "--chdir"):
            i += 2
            continue
        if w.startswith("-") or "=" in w:
            i += 1
            continue
        return w
    return None


def script_programs(program: str | os.PathLike) -> list[Path]:
    """The ELF programs that running `program` starts if it is a script: the interpreter it
    ends at (`exec_plan`) and, when that is `env`, the command env runs, looked up in PATH
    (and its own interpreters if it is a script too). [] for an ELF program, a file that is
    not there, or one that cannot be run."""
    import shutil

    path = os.fspath(program)
    try:
        with open(path, "rb") as f:
            if f.read(4) == ELF_MAGIC:
                return []
        file, argv = exec_plan(path, [])
    except OSError:
        return []
    out = [Path(file)]
    if Path(file).name == "env":
        name = _env_command(argv[1 : argv.index(path)] if path in argv else argv[1:])
        found = shutil.which(name) if name else None
        if found:
            out += script_programs(found) or [Path(found)]
    return out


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


def loader_is_current(dest: Path = LOADER, source: Path = SYSTEM_LOADER) -> bool:
    """Whether `dest` exists, was made from the build of ld.so now at `source` (the rewrite
    keeps the original's build-id note; the loader makes the same check at start-up), and has
    the binCFI header format of this version (rewritten modules of another format are not
    recognised by it)."""
    if not dest.exists():
        return False
    if ElfImage.from_path(dest).build_id != ElfImage.from_path(source).build_id:
        return False
    from bincfi.rewrite.emit import FORMAT
    from bincfi.rewrite.sites import RewrittenModule, SiteError

    try:
        return RewrittenModule.from_path(dest).format == FORMAT
    except SiteError:
        return False


APT_HOOK = Path("/etc/apt/apt.conf.d/80bincfi-loader")
_SAFE_PATH = re.compile(r"[A-Za-z0-9_./+-]+")


def apt_hook_text(bincfi: Path) -> str:
    """An apt configuration file that runs `bincfi install-loader --if-stale` after every
    dpkg run (DPkg::Post-Invoke): when an upgrade replaced the system ld.so, the loader is
    rewritten from the new one. Cheap otherwise (two build-ids compared)."""
    if not bincfi.is_absolute() or not _SAFE_PATH.fullmatch(str(bincfi)):
        raise ValueError(f"{bincfi}: the apt hook needs an absolute path of plain characters")
    return (
        f"// binCFI: rewrite {LOADER} again when an upgrade replaces the system ld.so\n"
        "// (written by `bincfi install-loader --apt-hook`; delete this file to stop it)\n"
        f'DPkg::Post-Invoke {{ "if [ -x {bincfi} ]; then {bincfi} install-loader --if-stale || true; fi"; }};\n'
    )


def untrusted_paths(*roots: Path, limit: int = 5) -> list[str]:
    """Paths under `roots` (recursively) or above them that are not owned by root or are
    writable by group or others. Code that apt runs as root must not be changeable by a user:
    a user-owned virtualenv or source tree in the hook would hand that user root."""
    bad: list[str] = []

    def check(p: Path) -> None:
        try:
            st = p.lstat()
        except OSError:
            return
        sticky_dir = (st.st_mode & 0o1000) and p.is_dir()
        if st.st_uid != 0 or (st.st_mode & 0o022 and not sticky_dir and not p.is_symlink()):
            bad.append(str(p))

    for root in roots:
        root = Path(os.path.abspath(root))
        for parent in [root, *root.parents]:
            check(parent)
        for dirpath, dirnames, filenames in os.walk(root):
            for name in dirnames + filenames:
                check(Path(dirpath) / name)
                if len(bad) >= limit:
                    return bad
    return bad[:limit]


def install_apt_hook(bincfi: Path, hook: Path = APT_HOOK) -> Path:
    """Write the apt hook (needs root) after checking that the installation it would run as
    root is root's: `bincfi` itself, its Python environment and the bincfi package."""
    import sys

    import bincfi as pkg

    bad = untrusted_paths(Path(sys.prefix), Path(pkg.__file__).parent, bincfi)
    if bad:
        raise PermissionError(
            "apt would run this bincfi as root, but these are not root's (or are writable by others): "
            + ", ".join(bad)
            + ". Install bincfi where only root can change it (for example a virtualenv under /opt made by root)"
        )
    hook.write_text(apt_hook_text(bincfi))
    os.chmod(hook, 0o644)
    return hook


def dependencies(program: Path, loader: Path = SYSTEM_LOADER) -> list[tuple[str, Path | None]]:
    """The modules the loader would load for `program`, as (name, resolved path or None if not
    found), from the loader's trace mode, as ldd does (it maps them without running any of
    their code; unlike `ld.so --list` it reports a missing library instead of failing). The
    loader is run directly, never the program's own interpreter. LD_LIBRARY_PATH and
    LD_PRELOAD count, as they will when the program runs. The vDSO and the loader itself are
    left out."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("BINCFI_")}
    env["LD_TRACE_LOADED_OBJECTS"] = "1"
    out = subprocess.run([str(loader), str(program)], capture_output=True, text=True, timeout=60, env=env)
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


# -- JIT engines (rewrite/jit.py) ---------------------------------------------------------------


def jit_engines_loaded(program: Path) -> list[str]:
    """The JIT engines among the program and the libraries it loads, by name only (the
    rewrite verifies the rest)."""
    from bincfi.elf import UnsupportedBinary
    from bincfi.rewrite import jit

    found: list[str] = []
    for _, path in [(program.name, program), *dependencies(program)]:
        if path is None:
            continue
        try:
            e = jit.listed(ElfImage.from_path(path))
        except (OSError, UnsupportedBinary, ValueError):
            continue
        if e is not None and e.name not in found:
            found.append(e.name)
    return found


def jit_notes(programs: Iterable[Path], root: Path) -> list[str]:
    """A note for each program known to need a JIT engine it is not opted in to."""
    from bincfi.rewrite import jit

    out = []
    for prog in programs:
        note = jit.note_for(prog)
        if note is not None and note[0] not in store.read_jit(root, prog):
            out.append(f"note: {prog} uses the {note[0]} JIT engine; unless `bincfi jit enable {prog}`, {note[1]}")
    return out


# -- prewarm -------------------------------------------------------------------------------

# Where this system keeps libraries that are loaded by name (Ubuntu x86-64, multiarch).
LIBRARY_DIRS = (Path("/lib/x86_64-linux-gnu"), Path("/usr/lib/x86_64-linux-gnu"), Path("/lib64"), Path("/usr/lib64"))
NSSWITCH = Path("/etc/nsswitch.conf")
# NSS services implemented inside libc since glibc 2.34: their modules are stubs there.
BUILTIN_NSS = frozenset({"files", "dns"})
# Estimated peak memory of one rewrite (python3.12, 776k instructions: 0.8 GB).
REWRITE_MEMORY = 1536 << 20
# Peak memory of a rewrite, by module (rewrite_memory): measured 2026-12-25, bytes of code ->
# peak RSS: gconv's UTF-16.so 8 KB -> 36 MB, libstdc++ 1.3 MB -> 0.41 GB, libc 1.5 MB ->
# 0.48 GB, python3.12 2.9 MB -> 0.91 GB, libcrypto 3.3 MB -> 0.96 GB, gdb 5.7 MB -> 1.7 GB,
# libLLVM 115 MB -> 14.3 GB; libicudata (no code, a 30 MB file) -> 0.18 GB.
REWRITE_BASE = 48 << 20
REWRITE_PER_CODE_BYTE = 320
# The share of the memory available at the start that rewrites may use together.
REWRITE_BUDGET = 0.85


def find_library(name: str, dirs: Iterable[Path] = LIBRARY_DIRS) -> Path | None:
    for d in dirs:
        if (d / name).is_file():
            return d / name
    return None


def default_manifest(nsswitch: Path = NSSWITCH, dirs: Iterable[Path] = LIBRARY_DIRS) -> list[Path]:
    """Modules glibc loads with dlopen on this system, which no dependency list shows: the
    NSS modules /etc/nsswitch.conf names (other than stubs of services built into libc), and
    libgcc_s, which libc loads for pthread_cancel, pthread_exit and backtrace."""
    names = {"libgcc_s.so.1"}
    try:
        text = nsswitch.read_text()
    except OSError:
        text = ""
    for line in text.splitlines():
        line = line.split("#", 1)[0]
        if ":" not in line:
            continue
        sources = re.sub(r"\[[^\]]*\]", " ", line.split(":", 1)[1])  # drop [NOTFOUND=return]
        names.update(f"libnss_{s}.so.2" for s in sources.split())
    dirs = list(dirs)
    return sorted({p for n in names if (p := find_library(n, dirs)) is not None and not _nss_stub(p)})


def _nss_stub(path: Path) -> bool:
    """A files or dns module from glibc 2.34 or later, which has them inside libc: a stub
    that defines no `_nss_SERVICE_` function, never loaded. Before 2.34 they are real
    modules that every user lookup loads (docs/cases.md DEP-3)."""
    service = path.name.removeprefix("libnss_").removesuffix(".so.2")
    if service not in BUILTIN_NSS:
        return False
    try:
        symbols = ElfImage.from_path(path).dynamic_symbols
    except Exception:  # unreadable: kept, so that rewriting it reports the problem
        return False
    return not any(s.defined and s.name.startswith(f"_nss_{service}_") for s in symbols)


def builtin_manifests() -> dict[str, str]:
    """Manifests shipped with binCFI (src/bincfi/manifests/NAME.txt): name -> text."""
    import importlib.resources

    d = importlib.resources.files("bincfi") / "manifests"
    return {f.name.removesuffix(".txt"): f.read_text() for f in d.iterdir() if f.name.endswith(".txt")}


def read_manifest(spec: str | Path) -> list[Path]:
    """A dlopen manifest, from a file or by the name of a built-in one (`perl`, `python3`,
    `binutils`, `gconv`): one module per line, a path or a glob pattern (`**` recurses); `#` starts a
    comment. In a file of your own, a line that matches nothing is an error; in a built-in
    manifest it only means the software is not installed."""
    path = Path(spec)
    if path.is_file():
        text, strict = path.read_text(), True
    elif (builtin := builtin_manifests().get(str(spec))) is not None:
        text, strict = builtin, False
    else:
        names = ", ".join(sorted(builtin_manifests()))
        raise ValueError(f"{spec}: no such manifest file or built-in manifest ({names})")
    out: list[Path] = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        matches = sorted(glob.glob(line, recursive=True)) if glob.has_magic(line) else [line]
        if not matches and strict:
            raise ValueError(f"{spec}:{n}: {line}: matches nothing")
        out += [Path(m) for m in matches if Path(m).is_file()]
    return out


def manifest_triggers() -> dict[str, list[str]]:
    """Built-in manifest name -> the module names (globs) that make it apply on its own under
    discovery: its `# applies to:` line (perl's manifest applies when libperl is loaded)."""
    out = {}
    for name, text in builtin_manifests().items():
        for line in text.splitlines():
            if line.startswith("# applies to:"):
                out[name] = line.split(":", 1)[1].split()
    return out


def auto_manifests(names: Iterable[str]) -> dict[str, str]:
    """The built-in manifests that apply to a set of modules (by file name): manifest name ->
    the module that made it apply."""
    import fnmatch

    names = sorted(set(names))
    out = {}
    for manifest, patterns in manifest_triggers().items():
        hit = next((n for n in names if any(fnmatch.fnmatchcase(n, pat) for pat in patterns)), None)
        if hit is not None:
            out[manifest] = hit
    return out


def default_jobs() -> int:
    """Rewrites to run at once: half the cores, as many as memory allows, at most 8 (each
    still waits for its own estimated memory: `_put_parallel`)."""
    cores = os.cpu_count() or 1
    return max(1, min(cores // 2, available_memory() // REWRITE_MEMORY, 8))


@dataclass
class PrewarmEntry:
    name: str
    path: Path | None
    status: str  # "rewritten", "cached", "failed", "no build-id", "not found"
    store_path: Path | None = None
    seconds: float = 0.0
    error: str = ""
    found: str = ""  # why discovery took it (DEP-7); empty for what the programs and manifests need

    @property
    def ok(self) -> bool:
        return self.status in ("rewritten", "cached", "to rewrite")


def prewarm_modules(
    programs: Iterable[Path],
    manifest: Iterable[Path] = (),
    discover: bool = False,
    found: dict[str, str] | None = None,
    extra: Iterable[tuple[Path, str]] = (),
    skip: Iterable[str] = (),
) -> list[tuple[str, Path | None]]:
    """The programs, the modules each needs (`ld.so --list`), the manifest's modules and
    theirs: (name, path or None if not found), without repeats. A `#!` script stands for the
    programs it runs (`script_programs`: its interpreter; for `env`, the command).

    With `discover`, also what the set may load with dlopen or start with exec, by the sources
    in bincfi/discover.py, applied again to what they bring in until nothing new turns up,
    and the built-in manifests whose software is in the set (`auto_manifests`); `extra`:
    (path, why) to add the same way (`bincfi prewarm --trace`). `found` is filled with
    realpath (or `?name`) -> why, for each module only discovery brought in (docs/cases.md
    DEP-7). `skip`: globs matched against a module's name, path and realpath: such a module
    is left out, and so is what only it would bring in.

    A needed name that the search path does not resolve is satisfied by a module of the set
    whose soname it is (DEP-4): the loader takes an already loaded object with that soname, so
    a plugin may need its sibling by soname alone (RHEL 8's python3 hawkey/test/_hawkey_test.so
    needs `_hawkey.so`, which `import hawkey` has loaded)."""
    import fnmatch

    out: dict[str, tuple[str, Path | None]] = {}
    why_of: dict[str, str] = {}
    skip = list(skip)

    def skipped(name: str, path: Path | None, key: str) -> bool:
        return any(fnmatch.fnmatchcase(t, pat) for pat in skip for t in (name, str(path), key))

    def add(top: Path, why: str | None = None) -> list[Path]:
        """`top` and what it needs; returns the paths new to the set."""
        new = []
        if skip and skipped(top.name, top, os.path.realpath(top)):
            return new
        for name, path in [(top.name, top if top.exists() else None), *(dependencies(top) if top.exists() else [])]:
            key = os.path.realpath(path) if path is not None else f"?{name}"
            if key in out or (skip and skipped(name, path, key)):
                continue
            out[key] = (name, path)
            if why is not None:
                why_of[key] = why if path is not None and key == os.path.realpath(top) else f"needed by {top.name} ({why})"
            if path is not None:
                new.append(path)
        return new

    programs = [run for p in programs for run in script_programs(p) or [Path(p)]]  # a script: its interpreters (DEP-5)
    named = {os.path.realpath(p) for p in programs if Path(p).exists()}
    for top in [*programs, *manifest]:
        add(Path(top))
    pending = [p for p in (Path(x) for x, _ in extra) if p.exists()]
    for path, why in extra:
        add(Path(path), why)
    if discover:
        from bincfi import discover as disc

        pending += [p for _, p in out.values() if p is not None]
        scanned: set[str] = set()
        applied: set[str] = set()
        while pending:
            while pending and len(out) < disc.MAX_MODULES:
                path = pending.pop()
                real = os.path.realpath(path)
                if real in scanned:
                    continue
                scanned.add(real)
                for cand, why in disc.module_candidates(path, named=real in named):
                    pending += add(cand, why)
            if len(out) >= disc.MAX_MODULES:
                why_of["?"] = f"discovery stopped at {disc.MAX_MODULES} modules"
                break
            names = [name for name, p in out.values() if p is not None]
            for m, hit in auto_manifests(names).items():
                if m not in applied:
                    applied.add(m)
                    for p in read_manifest(m):
                        pending += add(p, f"manifest {m} ({hit} is loaded)")
    if any(path is None for _, path in out.values()):
        sonames = set()
        for _, path in out.values():
            if path is not None:
                try:
                    sonames.add(ElfImage.from_path(path).soname)
                except Exception:  # not an ELF module of ours: reported later, per module
                    pass
        out = {k: v for k, v in out.items() if v[1] is not None or v[0] not in sonames}
    if found is not None:
        found.update((k, w) for k, w in why_of.items() if k in out or k == "?")
    return list(out.values())


def _put(root: Path, path: Path, options: dict) -> tuple[Path | None, float, str]:
    t0 = time.monotonic()
    try:
        return store.put(root, path, **options), time.monotonic() - t0, ""
    except Exception as exc:  # reported per module; one failure must not stop the rest
        return None, time.monotonic() - t0, str(exc) or type(exc).__name__


def rewrite_memory(path: Path) -> int:
    """Estimated peak memory of rewriting `path`: a base, the file, and a share per byte of
    code (the measurements at REWRITE_BASE; an overestimate for the largest modules, which
    are rewritten alone anyway)."""
    try:
        size = path.stat().st_size
        code = sum(seg.filesz for seg in ElfImage.from_path(path).load_segments if seg.executable)
    except Exception:
        return REWRITE_MEMORY
    return REWRITE_BASE + size + REWRITE_PER_CODE_BYTE * code


def available_memory() -> int:
    try:
        meminfo = Path("/proc/meminfo").read_text()
        return int(re.search(r"^MemAvailable:\s+(\d+) kB", meminfo, re.M).group(1)) << 10
    except (OSError, AttributeError):
        return REWRITE_MEMORY


def _put_child(conn, root: Path, path: Path, options: dict) -> None:
    """A rewrite in its own process: the first one the kernel's OOM killer takes (it can be
    redone; the user's other processes cannot), and its memory goes back when it exits."""
    try:
        Path("/proc/self/oom_score_adj").write_text("1000")
    except OSError:
        pass
    conn.send(_put(root, path, options))
    conn.close()


def _put_parallel(
    root: Path,
    work: list[list[PrewarmEntry]],
    options: dict,
    jobs: int,
    finish: Callable[[list[PrewarmEntry], tuple[Path | None, float, str]], None],
    budget: int | None = None,
) -> None:
    """Rewrite each group's module in a forked process of its own, at most `jobs` at once and
    within a memory budget (REWRITE_BUDGET of what is available now): a module starts when
    its estimated peak (rewrite_memory) fits beside those running, largest first; one that
    fits nowhere runs alone. A process killed (the OOM killer) fails its module only."""
    import multiprocessing
    from multiprocessing.connection import wait

    ctx = multiprocessing.get_context("fork")
    budget = int(available_memory() * REWRITE_BUDGET) if budget is None else budget
    queue = sorted(((rewrite_memory(g[0].path), g) for g in work), key=lambda t: -t[0])
    running: dict = {}  # sentinel -> (process, reader, estimate, group, start)
    used = 0
    while queue or running:
        i = 0
        while len(running) < jobs and i < len(queue):
            est, group = queue[i]
            if running and used + est > budget:
                i += 1
                continue
            del queue[i]
            reader, writer = ctx.Pipe(duplex=False)
            proc = ctx.Process(target=_put_child, args=(writer, root, group[0].path, options), daemon=True)
            proc.start()
            writer.close()
            running[proc.sentinel] = (proc, reader, est, group, time.monotonic())
            used += est
        for sentinel in wait(list(running)):
            proc, reader, est, group, t0 = running.pop(sentinel)
            used -= est
            try:
                result = reader.recv()
            except (EOFError, OSError):
                proc.join()
                code = proc.exitcode
                why = (f"killed by signal {-code}" + (" (out of memory?)" if code == -9 else "")
                       if code is not None and code < 0 else f"rewrite process exited with status {code}")
                result = (None, time.monotonic() - t0, why)
            reader.close()
            proc.join()
            finish(group, result)


def prewarm(
    programs: Iterable[Path],
    root: Path,
    manifest: Iterable[Path] = (),
    jobs: int | None = None,
    force: bool = False,
    progress: Callable[[PrewarmEntry], None] | None = None,
    exclude: Iterable[Path] = (),
    discover: bool = False,
    extra: Iterable[tuple[Path, str]] = (),
    skip: Iterable[str] = (),
    dry_run: bool = False,
    **rewrite_options,
) -> list[PrewarmEntry]:
    """Rewrite into the store every module the programs and the manifest need that it does
    not have yet (all of them with `force`), `jobs` at a time in separate processes, largest
    first, as memory allows (`_put_parallel`). Modules with the same build-id are rewritten once. `exclude`: files to leave out
    (a program `bincfi rewrite` has just written a copy of). `discover`, `extra` and `skip`: as in
    `prewarm_modules`; an entry discovery brought in says why in `found`. `dry_run`: decide,
    rewrite nothing (status "to rewrite"). `rewrite_options` go to `store.put` (`loader`)."""

    entries: list[PrewarmEntry] = []
    pending: dict[str, list[PrewarmEntry]] = {}
    excluded = {os.path.realpath(p) for p in exclude}
    found: dict[str, str] = {}
    for name, path in prewarm_modules(programs, manifest, discover=discover, found=found, extra=extra, skip=skip):
        real = os.path.realpath(path) if path is not None else f"?{name}"
        why = found.get(real, "")
        if path is not None and real in excluded:
            continue
        if path is None:
            entries.append(PrewarmEntry(name, None, "not found", found=why))
            continue
        try:
            bid = ElfImage.from_path(path).build_id
        except Exception as exc:
            entries.append(PrewarmEntry(name, path, "failed", error=str(exc), found=why))
            continue
        if not bid:
            entries.append(PrewarmEntry(name, path, "no build-id", found=why))
            continue
        hit = None if force else store.lookup(root, path)
        if hit is not None:
            entries.append(PrewarmEntry(name, path, "cached", hit, found=why))
            continue
        entry = PrewarmEntry(name, path, "to rewrite" if dry_run else "rewritten", found=why)
        entries.append(entry)
        pending.setdefault(bid, []).append(entry)
    if "?" in found:  # discovery's limit: reported once, as a module it could not take
        entries.append(PrewarmEntry("(discovery)", None, "not found", error=found["?"], found=found["?"]))
    for e in entries:
        if progress and (e.status != "rewritten" or dry_run):
            progress(e)
    if dry_run:
        return entries

    def finish(group: list[PrewarmEntry], result: tuple[Path | None, float, str]) -> None:
        dst, seconds, error = result
        for e in group:
            e.store_path, e.seconds, e.error = dst, seconds, error
            if dst is None:
                e.status = "failed"
            if progress:
                progress(e)

    work = sorted(pending.values(), key=lambda g: -g[0].path.stat().st_size)
    jobs = jobs or default_jobs()
    if jobs == 1 or len(work) <= 1:
        for group in work:
            finish(group, _put(root, group[0].path, rewrite_options))
    elif work:
        _put_parallel(root, work, rewrite_options, jobs, finish)
    return entries


#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Run libstdc++'s own test suite, every test both normally and as a binCFI-protected process.

    uv run scripts/libstdcxx_check.py [--jobs N] [--workdir DIR] [--filter REGEX]
                                      [--libs-only]

1. Downloads the GCC release matching the installed g++ (checked against a pinned SHA-256)
   into WORKDIR (default ~/.cache/bincfi/libstdcxx), outside the repository, and unpacks
   libstdc++-v3/testsuite. Builds libtestc++.a and testsuite_shared.so as the DejaGnu
   harness does, and the named locales the tests ask for (localedef into WORKDIR/locale,
   used through LOCPATH).
2. Compiles every run test (`dg-do run`, or no dg-do) with the installed g++ against the
   installed headers. The test's directives pick the options: dg-options,
   dg-additional-options, dg-add-options, dg-additional-sources, the -std its c++NN target
   selectors need (gnu++17 when it names none), -D_GLIBCXX_DEBUG for dg-require-debug-mode.
   Other dg-require-* lines are not evaluated: a test whose requirement is not met fails
   the same way in both runs, which the comparison counts as a failure of both.
3. Rewrites the system loader into the tree and prewarms a fresh store with every test
   program (unless --libs-only), every library they load (libstdc++, libm, libgcc_s,
   libatomic, libc, testsuite_shared.so), the NSS modules glibc dlopens and the gconv
   modules (iconv, codecvt). The tree is keyed by a hash of the tool's source, so a changed
   tool never reuses old rewrites.
4. Runs each test in fresh directories holding the data files it names (and its .in
   file on stdin for the interactive *_xin tests, which the DejaGnu harness skips): as the
   original program, and protected with BINCFI_UNINSTRUMENTED=deny, launched as `--launch`
   says: `loader` runs `ld.so.cfi T` as `bincfi run` does (for a static T, the loader runs
   its store copy when it opens T: docs/cases.md LDR-15), `direct` runs the test's store
   copy itself with argv[0] T (the kernel starts the loader from its PT_INTERP, a short
   /tmp symlink standing in for /lib64/ld-bincfi64.so.2), `both` does both. With
   --libs-only the program stays original, the mode is quiet and only `loader` applies. Compares exit status,
   stdout and stderr, with addresses masked (debug-mode diagnostics print them); a test whose
   results differ runs twice more on both sides, and only a difference that repeats is
   reported. Two kinds of repeated difference are not binCFI's doing and are counted
   apart: the original crashed at a bad transfer and the protected program stopped there
   too (a fault, or a CFI violation report: `crash-both`), and a loader launch that
   behaves as the original started the same way, `ld.so T` (`as ld.so T`: /proc/self/exe
   and the initial stack are the loader's). Most tests that fail in both runs are meant to:
   the debug-mode and *_neg tests abort on purpose.

Exit status 0 when every test behaves the same in both runs.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "13.3.0"  # Ubuntu 24.04's g++ (13.3.0-6ubuntu2); the tests match its headers
URL = f"https://ftp.gnu.org/gnu/gcc/gcc-{VERSION}/gcc-{VERSION}.tar.xz"
# Cross-checked with the release's sha512.sum on gcc.gnu.org.
SHA256 = "0845e9621c9543a13f484e94584a49ffc0129970e9914624235fc1d061a0c083"
SUITE = f"gcc-{VERSION}/libstdc++-v3/testsuite"
REPO = Path(__file__).resolve().parent.parent
TRIPLE = "x86_64-pc-linux-gnu"
DIRS = (
    "17_intro 18_support 19_diagnostics 20_util 21_strings 22_locale 23_containers 24_iterators "
    "25_algorithms 26_numerics 27_io 28_regex 29_atomics 30_threads std experimental ext tr1 tr2 "
    "decimal special_functions backward"
).split()
FALSE_TARGETS = {"ia32", "ilp32", "x32", "lp32", "be", "cxx11-abi-off", "freestanding"}
STD_CHOICES = (17, 20, 23, 14, 11, 98)
STD_ALIAS = {"03": 98, "0x": 11, "1y": 14, "1z": 17, "2a": 20, "2b": 23, "2c": 26}
TIMEOUT = 60

# Tests whose results are expected to differ, and why.
KNOWN = {
    # std::stacktrace's libbacktrace reads line tables from /proc/self/exe, which names the
    # loader under `ld.so.cfi PROG` (exec handling, M5). Started directly (--launch direct),
    # the rewritten program passes.
    "19_diagnostics/stacktrace/entry.cc": "/proc/self/exe is the loader under bincfi run",
    "19_diagnostics/stacktrace/stacktrace.cc": "/proc/self/exe is the loader under bincfi run",
    # The same for the backtrace a debug-mode failure prints (_GLIBCXX_DEBUG_BACKTRACE).
    "23_containers/vector/debug/assign4_backtrace_neg.cc": "/proc/self/exe is the loader under bincfi run",
}
# Differences in any launch that are not binCFI's doing.
KNOWN_ANY = {
    # GCC < 12's regex scanner leaves _M_token unset for a '\0' outside ECMAScript
    # (regex_scanner.tcc, __glibcxx_assert(false) without assertions): the result depends
    # on stack contents.
    "28_regex/basic_regex/84110.cc": "uninitialized read in GCC < 12's regex scanner",
    # Older libstdc++'s unordered_set self-move assignment (GCC 7 on Leap, GCC 10 on Fedora
    # 32) frees its buckets and uses them: whether malloc notices before the debug-mode check
    # aborts depends on the stack layout, which the environment's size and the executed
    # file's path (a store copy's) change.
    "23_containers/unordered_set/cons/self_move.cc": "use after free in an older self-move",
    # The same in GCC 7's std::list (Leap): malloc usually notices the freed nodes ("unaligned
    # tcache chunk detected", SIGABRT), not always (SIGSEGV): natively 1 run in 40, through
    # the loader 3 in 40.
    "23_containers/list/cons/self_move.cc": "use after free in an older self-move",
    # GCC < 12's mask_array has no size check (the test expects that assertion): `m += v1`
    # scans the mask of a destroyed temporary, past its end, for nonzero bytes and adds at
    # the same offsets into v0. Whether that corrupts the heap depends on the heap's address:
    # on Fedora 30 about 1 run in 10 crashes, the original and the copy alike, and none under
    # `ld.so T` or `bincfi run`, where the heap follows ld.so's image.
    "26_numerics/valarray/mask-7_neg.cc": "use after free in GCC < 12's mask_array",
    # Timing ratios: on Debian 11 (GCC 10) the original is at 88x of a 100x bound between a
    # wait through libstdc++ and clock_gettime, which binCFI slows, and an inline one.
    "30_threads/future/members/poll.cc": "timing ratio",
}
FAULTS = (-signal.SIGSEGV, -signal.SIGILL, -signal.SIGBUS)
ADDRESS = re.compile(rb"0x[0-9a-f]{6,}")


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


# -- the test suite ----------------------------------------------------------------------


def fetch(workdir: Path) -> Path:
    suite = workdir / SUITE
    if suite.is_dir():
        return suite
    tarball = workdir / f"gcc-{VERSION}.tar.xz"
    if not tarball.exists():
        log(f"downloading {URL}")
        tmp = tarball.with_suffix(".part")
        with urllib.request.urlopen(URL, timeout=600) as resp, open(tmp, "wb") as out:
            shutil.copyfileobj(resp, out)
        tmp.rename(tarball)
    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
    if digest != SHA256:
        raise SystemExit(f"{tarball}: SHA-256 {digest}, expected {SHA256}")
    log(f"unpacking {SUITE}")
    with tarfile.open(tarball) as tar:
        members = [m for m in tar.getmembers() if m.name.startswith(SUITE + "/")]
        tar.extractall(workdir, members=members, filter="data")
    return suite


@dataclass
class Test:
    name: str  # path relative to the suite, e.g. 27_io/basic_filebuf/close/char/1.cc
    source: Path
    flags: list[str] = field(default_factory=list)
    sources: list[Path] = field(default_factory=list)
    files: list[Path] = field(default_factory=list)  # copied into the run directory
    locales: list[str] = field(default_factory=list)
    timeout: float = TIMEOUT
    stdin: Path | None = None  # interactive tests (*_xin.cc) read their .in file
    skip: str = ""  # why the test does not apply to this target


def directives(text: str) -> list[tuple[str, str]]:
    """(name, arguments) of every `{ dg-NAME ARGS }` on one line, braces balanced."""
    out = []
    for m in re.finditer(r"\{\s*dg-([\w-]+)", text):
        depth, j = 0, m.start()
        while j < len(text) and text[j] != "\n":
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append((m.group(1), text[m.end() : j].strip()))
    return out


def _std(token: str) -> int:
    n = STD_ALIAS.get(token, None)
    if n is None:
        n = int(token)
    return n


def _cxx_ok(selector: str, std: int) -> bool:
    """Whether the c++NN terms of a target selector hold for -std=gnu++STD ('||' is any)."""
    terms = re.findall(r"(!\s*)?c\+\+(\w\w)(_only|_down)?\b", selector)
    if not terms:
        return True
    results = []
    for neg, ver, kind in terms:
        v = _std(ver)
        held = std == v if kind == "_only" else std <= v if kind == "_down" else _order(std) >= _order(v)
        results.append(held != bool(neg))
    return any(results) if "||" in selector else all(results)


def _order(std: int) -> int:
    return std + 1900 if std >= 90 else std + 2000


def _target_ok(selector: str) -> bool:
    """Whether the target-triple and effective-target terms of a selector hold here."""
    triples = re.findall(r"(!\s*)?([\w*?.]+-[\w*?.]+-[\w*?.]+)", selector)
    if triples and not any(fnmatch.fnmatch(TRIPLE, t) != bool(neg) for neg, t in triples):
        return False
    words = set(re.findall(r"(?<![\w+-])([a-z][\w-]*)", re.sub(r"[\w*?.]+-[\w*?.]+-[\w*?.]+", "", selector)))
    return not (words & FALSE_TARGETS)


def _selector(args: str) -> str:
    m = re.search(r"\{(.*)\}\s*$", args)
    return m.group(1) if m else ""


def _quoted(args: str) -> str | None:
    m = re.match(r'\s*"([^"]*)"', args)
    return m.group(1) if m else None


def parse(suite: Path, source: Path, data_names: list[str]) -> Test | None:
    text = source.read_text(errors="replace")
    ds = directives(text)
    do = [a for n, a in ds if n == "do"]
    if do and not do[0].split()[0] == "run":
        return None
    test = Test(str(source.relative_to(suite)), source)
    selector = _selector(do[0]) if do else ""
    if "target" in selector and not _target_ok(selector):
        test.skip = f"dg-do selector: {selector.strip()}"
        return test
    opts: list[str] = []
    for name, args in ds:
        sel = _selector(args)
        if name in ("options", "additional-options"):
            q = _quoted(args)
            if q is not None and (not sel or _target_ok(sel)):
                opts.append(q)
        elif name == "add-options":
            word = args.split()[0] if args.split() else ""
            if word == "libatomic":
                opts.append("-latomic")
            elif word == "using-deprecated":
                opts.append("-U_GLIBCXX_USE_DEPRECATED -D_GLIBCXX_USE_DEPRECATED=1")
            elif word == "no_pch":
                opts.append("-D__GLIBCXX__=99999999")
        elif name == "require-debug-mode":
            opts.append("-D_GLIBCXX_DEBUG")
        elif name == "require-effective-target":
            words = set(args.split())
            if words & FALSE_TARGETS:
                test.skip = f"needs {' '.join(sorted(words & FALSE_TARGETS))}"
                return test
            cxx = re.findall(r"c\+\+\w+", args)
            if cxx:
                selector += " " + " ".join(cxx)
        elif name == "require-namedlocale":
            q = _quoted(args)
            if q:
                test.locales.append(q)
        elif name == "additional-sources":
            q = _quoted(args) or args.split()[0]
            test.sources += [source.parent / s for s in q.split()]
        elif name == "additional-files":
            q = _quoted(args) or args.split()[0]
            test.files += [source.parent / s for s in q.split()]
        elif name == "timeout-factor":
            try:
                test.timeout = TIMEOUT * float(args.split()[0])
            except (ValueError, IndexError):
                pass
    flags = " ".join(opts).split()
    if not any(f.startswith("-std=") for f in flags):
        std = next((s for s in STD_CHOICES if _cxx_ok(selector, s)), None)
        if std is None:
            test.skip = f"no -std satisfies {selector.strip()}"
            return test
        flags.insert(0, f"-std=gnu++{std:02d}" if std < 90 else f"-std=gnu++{std}")
    test.flags = flags
    test.files += [suite / "data" / n for n in data_names if n in text]
    if source.stem.endswith("_xin") and source.with_suffix(".in").exists():
        test.stdin = source.with_suffix(".in")
    return test


def collect(suite: Path, pattern: str | None) -> list[Test]:
    data = sorted(p.name for p in (suite / "data").iterdir() if p.suffix in (".txt", ".tst"))
    tests = []
    for d in DIRS:
        for src in sorted((suite / d).rglob("*.cc")):
            rel = str(src.relative_to(suite))
            if pattern and not re.search(pattern, rel):
                continue
            t = parse(suite, src, data)
            if t is not None:
                tests.append(t)
    return tests


# -- building ----------------------------------------------------------------------------

BASE_FLAGS = ["-g", "-O2", "-fmessage-length=0", '-DLOCALEDIR="."']
PLAIN_OUTPUT: list[str] = ["-fdiagnostics-plain-output"]


def _plain_output() -> list[str]:
    """-fdiagnostics-plain-output (GCC 11 and later) when g++ knows it: older compilers (RHEL
    8's GCC 8) reject it and nothing would compile."""
    p = subprocess.run(["g++", "-fdiagnostics-plain-output", "-x", "c++", "-fsyntax-only", "-"],
                       input="", capture_output=True, text=True)
    return ["-fdiagnostics-plain-output"] if p.returncode == 0 else []


HEADER_COMPAT: list[str] = []


def _header_compat() -> list[str]:
    """GCC 16 moved std::__throw_runtime_error and the other stdexcept throws out of
    <bits/functexcept.h>, which is all GCC 13.3's testsuite_hooks.h includes, so nothing
    would compile: pre-include the header that declares them there (every GCC 16 header
    that throws them includes it)."""
    probe = '#include <bits/functexcept.h>\nvoid f() { std::__throw_runtime_error(""); }\n'

    def compiles(*flags: str) -> bool:
        return subprocess.run(["g++", *flags, "-x", "c++", "-fsyntax-only", "-"], input=probe,
                              capture_output=True, text=True).returncode == 0

    if compiles():
        return []
    fix = ["-include", "bits/stdexcept_throw.h"]
    return fix if compiles(*fix) else []


def build_support(suite: Path, build: Path) -> None:
    lib = build / "libtestc++.a"
    if lib.exists():
        return
    build.mkdir(parents=True, exist_ok=True)
    util = suite / "util"
    objs = []
    for f in ("testsuite_abi.cc", "testsuite_allocator.cc", "testsuite_character.cc", "testsuite_hooks.cc",
              "io/verified_cmd_line_input.cc", "io/prog_bar.cc", "performance/time/elapsed_timer.cc"):
        obj = build / (Path(f).stem + ".o")
        subprocess.run(["g++", "-g", "-O2", "-w", "-fno-lto", *HEADER_COMPAT, f"-I{suite}", f"-I{util}", "-c", str(util / f),
                        "-o", str(obj)], check=True)
        objs.append(str(obj))
    subprocess.run(["g++", "-g", "-O2", "-fno-inline", "-w", "-shared", "-fPIC", "-DPIC", "-std=gnu++98", *HEADER_COMPAT,
                    f"-I{util}", str(util / "testsuite_shared.cc"), "-o", str(build / "testsuite_shared.so")], check=True)
    subprocess.run(["ar", "rcs", str(lib.with_suffix(".tmp")), *objs], check=True)
    lib.with_suffix(".tmp").rename(lib)


def exe_path(build: Path, test: Test) -> Path:
    return build / "tests" / (test.name.removesuffix(".cc").replace("/", "__") + ".exe")


def compile_test(suite: Path, build: Path, test: Test) -> str:
    """'' on success, else the compiler's complaint (the test does not apply here)."""
    exe = exe_path(build, test)
    if exe.exists() and exe.stat().st_mtime >= test.source.stat().st_mtime:
        return ""
    exe.parent.mkdir(parents=True, exist_ok=True)
    tmp = exe.with_suffix(".tmp")
    cmd = ["g++", *BASE_FLAGS, *PLAIN_OUTPUT, *HEADER_COMPAT, f"-I{suite / 'util'}", str(test.source), *map(str, test.sources),
           *test.flags, str(build / "libtestc++.a"), "-o", str(tmp)]
    # A relative ./testsuite_shared.so in the options is resolved in the build directory.
    proc = subprocess.run(cmd, cwd=build, capture_output=True, text=True, errors="replace")
    if proc.returncode != 0:
        return (proc.stderr.strip().splitlines() or ["compile failed"])[-1][:200]
    tmp.rename(exe)
    return ""


LOCALE_CHARMAP = {"ISO8859-1": "ISO-8859-1", "ISO8859-5": "ISO-8859-5", "ISO8859-15": "ISO-8859-15",
                  "ISO-8859-15": "ISO-8859-15", "UTF-8": "UTF-8", "eucJP": "EUC-JP"}


def build_locales(workdir: Path, names: set[str]) -> Path:
    root = workdir / "locale"
    root.mkdir(exist_ok=True)
    for name in sorted(names):
        if (root / name).is_dir():
            continue
        lang, _, codeset = name.partition(".")
        charmap = LOCALE_CHARMAP.get(codeset, "ISO-8859-1") if codeset else "ISO-8859-1"
        proc = subprocess.run(["localedef", "-i", lang, "-f", charmap, str(root / name)], capture_output=True, text=True)
        if not (root / name).is_dir():
            log(f"  localedef {name}: {proc.stderr.strip()[:200]}")
    return root


def tool_hash() -> str:
    h = hashlib.sha256()
    for p in sorted((REPO / "src" / "bincfi").rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            h.update(str(p.relative_to(REPO)).encode())
            h.update(p.read_bytes())
    return h.hexdigest()[:16]


def short_loader(target: Path) -> Path:
    """/tmp/bx<uid>-<tool hash>/ld -> `target`: short enough for PT_INTERP (27 bytes), in a
    directory that must be the user's own and closed to others."""
    uid = os.getuid()
    for old in Path("/tmp").glob(f"bx{uid}-*"):
        if not old.name.endswith(tool_hash()[:6]) and old.lstat().st_uid == uid:
            shutil.rmtree(old, ignore_errors=True)
    d = Path(f"/tmp/bx{uid}-{tool_hash()[:6]}")
    d.mkdir(mode=0o700, exist_ok=True)
    st = d.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or st.st_mode & 0o077:
        sys.exit(f"{d} is not a private directory of this user")
    link = d / "ld"
    if not link.is_symlink() or link.readlink() != target:
        link.unlink(missing_ok=True)
        link.symlink_to(target)
    return link


def make_runtime(workdir: Path, programs: list[Path], extra: list[Path], libs_only: bool) -> tuple[Path, Path]:
    sys.path.insert(0, str(REPO / "src"))
    from bincfi import deploy
    from bincfi.rewrite.rewriter import rewrite

    tree = workdir / "runtime" / f"{tool_hash()}{'-libs' if libs_only else ''}"
    loader, store = tree / "ld.so.cfi", tree / "store"
    if not loader.exists():
        for old in (workdir / "runtime").glob("*"):
            shutil.rmtree(old, ignore_errors=True)
        tree.mkdir(parents=True)
        log("rewriting the loader")
        rewrite(deploy.SYSTEM_LOADER, tree / "ld.so.tmp")
        (tree / "ld.so.tmp").rename(loader)
    manifest = deploy.default_manifest() + deploy.read_manifest("gconv") + extra
    if libs_only:
        manifest += sorted({p for prog in programs for _, p in deploy.dependencies(prog) if p is not None})
        programs = []
    log(f"prewarming the store: {len(programs)} test programs, {len(manifest)} libraries and modules, and theirs")
    t0 = time.monotonic()
    counts: dict[str, int] = {}
    failed = []
    jobs = max(1, min(16, (os.cpu_count() or 2) - 2))
    for e in deploy.prewarm(programs, store, manifest=manifest, jobs=jobs,
                            loader=short_loader(loader)):
        counts[e.status] = counts.get(e.status, 0) + 1
        if not e.ok:
            failed.append(f"  {e.status} {e.path or e.name} {e.error}")
    log(f"  {counts} in {time.monotonic() - t0:.0f} s")
    for f in failed:
        log(f)
    return loader, store


# -- running -----------------------------------------------------------------------------


@dataclass
class Outcome:
    status: int | str
    stdout: bytes
    stderr: bytes

    def key(self) -> tuple:
        """What must match; addresses (debug-mode messages print `this`) may differ."""
        return (self.status, ADDRESS.sub(b"0x?", self.stdout), ADDRESS.sub(b"0x?", self.stderr))


def stopped_at_bad_transfer(o: Outcome, c: Outcome) -> bool:
    """The original crashed and the protected program stopped too, with a fault or a CFI
    violation report: a corrupted return address the shadow stack catches, a call through
    garbage, a direct call to address 0 that binCFI turns into ud2 (docs/cases.md DIS-4)."""
    violation = c.status == -signal.SIGABRT and b"binCFI: CFI violation" in c.stderr
    return o.status in FAULTS and (c.status in FAULTS or violation)


def run_once(test: Test, exe: Path, where: Path, argv: list[str], env: dict[str, str], build: Path,
             executable: Path | None = None) -> Outcome:
    shutil.rmtree(where, ignore_errors=True)
    where.mkdir(parents=True)
    for f in test.files:
        if f.is_file():
            shutil.copy(f, where / f.name)
    (where / "testsuite_shared.so").symlink_to(build / "testsuite_shared.so")
    try:
        with open(test.stdin or os.devnull, "rb") as stdin:
            p = subprocess.run(argv, executable=executable, cwd=where, env=env, capture_output=True,
                               timeout=test.timeout, stdin=stdin)
        status: int | str = p.returncode
        out, err = p.stdout, p.stderr
    except subprocess.TimeoutExpired as exc:
        status, out, err = "timeout", exc.stdout or b"", exc.stderr or b""
    return Outcome(status, out, err)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workdir", type=Path, default=Path.home() / ".cache" / "bincfi" / "libstdcxx")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    ap.add_argument("--filter", help="only tests whose path matches this regular expression")
    ap.add_argument("--libs-only", action="store_true", help="rewrite the libraries only; test programs stay original")
    ap.add_argument("--launch", choices=("loader", "direct", "both"), default="loader",
                    help="run the protected test through the loader (bincfi run), as its rewritten copy, or both")
    args = ap.parse_args()
    if args.libs_only and args.launch != "loader":
        ap.error("--libs-only keeps the test programs original: only --launch loader applies")
    workdir: Path = args.workdir.resolve()
    workdir.mkdir(parents=True, exist_ok=True)

    global PLAIN_OUTPUT, HEADER_COMPAT
    PLAIN_OUTPUT = _plain_output()
    HEADER_COMPAT = _header_compat()
    if HEADER_COMPAT:
        log(f"g++'s headers need {' '.join(HEADER_COMPAT)} for this test suite")
    version = subprocess.run(["g++", "-dumpfullversion"], capture_output=True, text=True).stdout.strip()
    if version != VERSION:
        log(f"warning: g++ is {version}; the test suite is from GCC {VERSION}")
    suite = fetch(workdir)
    build = workdir / "build"
    build_support(suite, build)
    tests = collect(suite, args.filter)
    skipped = [t for t in tests if t.skip]
    tests = [t for t in tests if not t.skip]
    log(f"{len(tests)} run tests ({len(skipped)} do not apply to {TRIPLE})")
    locpath = build_locales(workdir, {n for t in tests for n in t.locales})

    log(f"compiling with {args.jobs} jobs")
    t0 = time.monotonic()
    with ThreadPoolExecutor(args.jobs) as ex:
        errors = dict(zip((t.name for t in tests), ex.map(lambda t: compile_test(suite, build, t), tests)))
    unbuilt = {n: e for n, e in errors.items() if e}
    tests = [t for t in tests if not unbuilt.get(t.name)]
    log(f"  {len(tests)} built, {len(unbuilt)} did not compile, {time.monotonic() - t0:.0f} s")

    exes = [exe_path(build, t) for t in tests]
    os.chdir(build)  # dependencies are listed from here: tests name ./testsuite_shared.so
    loader, store = make_runtime(workdir, exes, [build / "testsuite_shared.so"], args.libs_only)
    base = {k: v for k, v in os.environ.items() if not k.startswith(("BINCFI_", "LC_", "LANG"))}
    base.update(LOCPATH=str(locpath), LANG="C")
    log_file = workdir / "bincfi.log"
    log_file.unlink(missing_ok=True)
    cfi_env = dict(base, BINCFI_STORE=str(store), BINCFI_UNINSTRUMENTED="quiet" if args.libs_only else "deny",
                   BINCFI_LOG=str(log_file))
    runs = workdir / "run"

    sys.path.insert(0, str(REPO / "src"))
    from bincfi import deploy as bdeploy
    from bincfi import store as bstore

    launches = ["loader", "direct"] if args.launch == "both" else [args.launch]

    def run_all(t: Test) -> tuple[Outcome, dict[str, Outcome]]:
        """The original's outcome and the protected program's under each launch."""
        exe = exe_path(build, t)
        tag = t.name.removesuffix(".cc").replace("/", "__")
        # The same environment on both sides (the original ignores BINCFI_*): undefined
        # behaviour in a test can depend on its size (GCC 7's unordered_set self-move)
        o = run_once(t, exe, runs / tag / "orig", [str(exe)], cfi_env, build)
        cs = {}
        for how in launches:
            if how == "loader":  # as `bincfi run`: static tests run as their store copy
                file, argv = bdeploy.launch(exe, [], loader, store)
                cs[how] = (run_once(t, exe, runs / tag / how, argv, cfi_env, build, executable=file) if file
                           else Outcome("not in the store", b"", b""))
            elif (copy := bstore.lookup(store, exe)) is None:
                cs[how] = Outcome("not in the store", b"", b"")
            else:
                cs[how] = run_once(t, exe, runs / tag / how, [str(exe)], cfi_env, build, executable=copy)
        return o, cs

    def differing(o: Outcome, cs: dict[str, Outcome]) -> list[str]:
        return [how for how, c in cs.items() if c.key() != o.key()]

    def judged(t: Test) -> tuple[str, Outcome, dict[str, Outcome], list[str]]:
        """Verdict, outcomes, and the launches whose result differs from the original's."""
        o, cs = run_all(t)
        same = "pass" if o.status == 0 else "fail-both"
        bad = differing(o, cs)
        if not bad:
            shutil.rmtree(runs / t.name.removesuffix(".cc").replace("/", "__"), ignore_errors=True)
            return same, o, cs, []
        seen = [(o, cs)]
        for _ in range(2):  # timing-dependent tests: a real difference repeats
            o2, cs2 = run_all(t)
            if not differing(o2, cs2):
                return "flaky", o2, cs2, []
            seen.append((o2, cs2))
        if len({x.key() for x, _ in seen}) > 1 and all(x.status == c.status for x, y in seen for c in y.values()):
            return same + " (output varies)", o, cs, []  # the original's own output changes run to run
        return explained(t, o, cs, bad) or "differ", o, cs, bad

    def explained(t: Test, o: Outcome, cs: dict[str, Outcome], bad: list[str]) -> str:
        """The verdict for differences binCFI is not the cause of, or ''."""
        whys = set()
        for how in bad:
            c = cs[how]
            if stopped_at_bad_transfer(o, c):
                whys.add("crash-both")
                continue
            if how == "loader":  # bincfi run reproduces `ld.so T`
                tag = t.name.removesuffix(".cc").replace("/", "__")
                exe = exe_path(build, t)
                r = run_once(t, exe, runs / tag / "ldso", [str(bdeploy.SYSTEM_LOADER), str(exe)], cfi_env, build)
                if r.key() == c.key() or stopped_at_bad_transfer(r, c):
                    whys.add("as ld.so T")
                    continue
            return ""
        return " and ".join(sorted(whys))

    def known(name: str, bad: list[str]) -> bool:
        """KNOWN differences are those of the loader launch (/proc/self/exe)."""
        return name in KNOWN_ANY or (name in KNOWN and bad == ["loader"])

    log(f"running {len(tests)} tests, original and {' and '.join(launches)}, with {args.jobs} jobs")
    t0 = time.monotonic()
    with ThreadPoolExecutor(args.jobs) as ex:
        results = dict(zip((t.name for t in tests), ex.map(judged, tests)))
    log(f"  {time.monotonic() - t0:.0f} s")

    counts: dict[str, int] = {}
    report = {"version": VERSION, "launch": launches, "skipped": {t.name: t.skip for t in skipped},
              "unbuilt": unbuilt, "results": {}}
    for name, (verdict, o, cs, bad) in sorted(results.items()):
        counts[verdict] = counts.get(verdict, 0) + 1
        report["results"][name] = verdict if not bad else f"{verdict} ({', '.join(bad)})"
        if verdict == "differ" and known(name, bad):
            log(f"known difference {name}: {KNOWN_ANY.get(name) or KNOWN[name]}")
        elif verdict == "differ":
            for how in bad:
                c = cs[how]
                log(f"DIFFER {name} ({how}): original {o.status}, binCFI {c.status}")
                for label, a, b in (("stdout", o.stdout, c.stdout), ("stderr", o.stderr, c.stderr)):
                    if a != b:
                        log(f"    {label} original: {a[-300:]!r}")
                        log(f"    {label} binCFI:   {b[-300:]!r}")
    (workdir / "results.json").write_text(json.dumps(report, indent=1))
    log(f"results: {counts}; did not compile {len(unbuilt)}; not for this target {len(skipped)}")
    log(f"details in {workdir / 'results.json'}")
    if log_file.exists() and log_file.stat().st_size:
        lines = log_file.read_text(errors="replace").splitlines()
        log(f"binCFI log ({len(lines)} lines), first lines:")
        for line in lines[:10]:
            log(f"    {line}")
    unexpected = [n for n, (v, _, _, bad) in results.items() if v == "differ" and not known(n, bad)]
    return 1 if unexpected else 0


if __name__ == "__main__":
    sys.exit(main())

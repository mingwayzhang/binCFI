# SPDX-License-Identifier: BSD-2-Clause
"""The system's JIT engines, whole process in deny mode (docs/design.md, "JIT engines").

test_jit.py checks binCFI's side with stand-ins. Here the real modules of the engine catalog
(jit/catalog.py ENGINES) run their JIT code:
  - PCRE2's 8-, 16- and 32-bit libraries, through jit_pcre2.c (every case matched by the JIT
    and by the interpreter) and through grep -P;
  - CPython's perf trampolines, in python3.1x and in libpython3.1x.so (an embedder), running
    jit_cpython.py: turned on by -X perf, by PYTHONPERFSUPPORT=1 and at run time;
  - PHP's opcache JIT (PHP 8.0 to 8.6; opcache.so, or built into the program from 8.5), running
    jit_php.php with the function JIT and the tracing JIT.
Opted in (`bincfi jit enable`), a program prints what it prints natively, with nothing on
stderr. Not opted in, its engine's requests are denied: PCRE2 falls back to its interpreter
(the same matches), CPython fails as documented (docs/usage.md), PHP stops (8.0 to 8.5: at its first
JIT code; 8.6: at start-up). Each test skips where the system lacks the module.

jit_pcre2.c's cases reach every member of the allowed set A of PCRE2 10.42's three libraries
(Ubuntu 24.04) but PCRE2's default allocator callbacks, which JIT code never calls: checked
by writing ud2 over each entry of the store copy in turn (every mode then dies of SIGILL).
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest
from tests.e2e.harness import hash_files
from tests.system import system_lib, system_prog

from bincfi import deploy, store
from bincfi.elf import ElfImage
from bincfi.jit import optin

HERE = Path(__file__).parent
DRIVER = HERE / "jit_pcre2.c"
WORKLOAD = HERE / "jit_cpython.py"
PHP_WORKLOAD = HERE / "jit_php.php"
NOT_OPTED_IN = b"a JIT engine asks for executable memory in a program not opted in to it"
DENY = {"BINCFI_UNINSTRUMENTED": "deny"}
DENIED = b"denied: executable memory outside any module"
SYSTEM_PATH = "/usr/local/bin:/usr/bin:/bin"


def opt_in(rt, program, engines: list[str]) -> None:
    """As `bincfi jit enable` (or `disable`, with no engines): the record and the store copy's header."""
    optin.write(rt.store, program, engines)
    optin.apply(rt.store, ElfImage.from_path(program).build_id)


@pytest.fixture(scope="module", autouse=True)
def originals():
    """Hashes of the system files these tests run, taken before the first one."""
    python = system_python()
    paths = [system_lib(f"libpcre2-{w}.so.0") for w in (8, 16, 32)] + [system_prog("grep")]
    if python is not None:
        paths += [python, system_lib(f"lib{python.name}.so.1.0")]
    php = system_php()
    if php is not None:
        paths += [p for p in php[:2] if p is not None]
    return hash_files([p for p in paths if p.exists()])


def needs_gcc():
    import shutil

    if shutil.which("gcc") is None:
        pytest.skip("needs gcc")


# -- PCRE2 ---------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def pcre2(cfi_runtime, tmp_path_factory):
    """pcre2(width): {"jit": the driver, opted in; "plain": the same with another build-id}."""
    needs_gcc()
    d = tmp_path_factory.mktemp("pcre2")
    built = {}

    def build(width: int) -> dict[str, Path]:
        if width not in built:
            lib = system_lib(f"libpcre2-{width}.so.0")
            if not lib.exists():
                pytest.skip(f"needs {lib.name}")
            progs = {}
            for name, extra in (("jit", []), ("plain", ["-DPLAIN"])):
                progs[name] = d / f"{name}-{width}"
                subprocess.run(["gcc", "-O2", "-pthread", f"-DW={width}", *extra, "-o", progs[name], DRIVER, lib], check=True)
                cfi_runtime.put_dependencies(progs[name])
                cfi_runtime.put(progs[name])
            opt_in(cfi_runtime, progs["jit"], ["pcre2"])
            built[width] = progs
        return built[width]

    yield build
    for progs in built.values():
        optin.write(cfi_runtime.store, progs["jit"], [])


def native_pcre2(prog: Path, mode: str) -> bytes:
    r = subprocess.run([prog, mode], capture_output=True, timeout=120)
    if r.stdout == b"no JIT support\n":
        pytest.skip("PCRE2 built without its JIT")
    last = r.stdout.splitlines()[-1]
    jit, total = map(int, re.search(rb"jit (\d+)/(\d+)$", last).groups())
    # natively: the JIT compiles every case this PCRE2 knows, and agrees with the interpreter
    assert r.returncode == 0 and r.stderr == b"" and jit == total > 0, r
    assert b"interpreter" not in r.stdout and b"pcre2_jit_match" not in r.stdout, r
    assert not re.search(rb"(?<! 0 )different", last) and b"interrupted: 0" not in last, r  # modes: "0 different", "same"
    return r.stdout


@pytest.mark.parametrize(
    "mode",
    [
        "match",  # every case: callouts, \p, \X, script runs, (*SKIP:NAME), the JIT stack growing, ...
        "threads",  # 8 threads compiling (zones made at once) and matching, own and shared code
        "signals",  # SIGALRM every 50 us, its handler running JIT code
        "fork",  # the child matches with the zones it inherited; the parent frees and compiles again
        "churn",  # code freed and compiled again: sljit unmaps empty chunks, zones go and come
    ],
)
@pytest.mark.parametrize("width", [8, 16, 32])
def test_pcre2_runs_its_jit_code(cfi_runtime, pcre2, width, mode):
    progs = pcre2(width)
    native = native_pcre2(progs["jit"], mode)
    r = cfi_runtime.run([progs["jit"], mode], env=cfi_runtime.env(**DENY), timeout=120)
    assert (r.returncode, r.stdout, r.stderr) == (0, native, b""), r


@pytest.mark.parametrize("width", [8, 16, 32])
def test_pcre2_not_opted_in_falls_back(cfi_runtime, pcre2, width):
    progs = pcre2(width)
    native = native_pcre2(progs["plain"], "match").splitlines()
    r = cfi_runtime.run([progs["plain"], "match"], env=cfi_runtime.env(**DENY), timeout=120)
    total = native[-1].split(b"/")[1]
    assert r.returncode == 0 and DENIED in r.stderr, r
    assert r.stdout.splitlines() == native[:-1] + [b"jit 0/" + total], r


def test_grep_p(cfi_runtime, tmp_path):
    """A program of the system using PCRE2's JIT: grep -P (GNU grep; ugrep where it is grep)."""
    grep = system_prog("grep")
    if not grep.exists() or not any(name == "libpcre2-8.so.0" for name, _ in deploy.dependencies(grep)):
        pytest.skip("needs a grep linked to libpcre2-8")
    cfi_runtime.put_dependencies(grep)
    cfi_runtime.put(grep)
    (tmp_path / "in").write_text("tel 555-1234 id=abc7\nhello hello\nnothing here\nid=x_y 999-0000\n" * 50)
    searches = [[r"\d{3}-\d{4}"], ["-o", r"(?<=id=)\w+"], ["-c", r"^(\w+) \1$"], ["-n", r"(?i)HELLO(?=\s)"]]
    env = cfi_runtime.env(LC_ALL="C", **DENY)
    try:
        for engines in (["pcre2"], []):
            opt_in(cfi_runtime, grep, engines)
            for args in searches:
                argv = [grep, "-P", *args, tmp_path / "in"]
                native = subprocess.run(argv, env=env, capture_output=True, timeout=60)
                assert native.returncode == 0 and native.stdout, native
                r = cfi_runtime.run(argv, env=env)
                assert (r.returncode, r.stdout) == (0, native.stdout), (engines, r)
                assert r.stderr == b"" if engines else DENIED in r.stderr, (engines, r)  # not opted in: the interpreter
    finally:
        opt_in(cfi_runtime, grep, [])


# -- CPython's perf trampolines --------------------------------------------------------------


def system_python() -> Path | None:
    """The system's python3.1x (3.12 and later have perf trampolines)."""
    for p in [Path(os.path.realpath("/usr/bin/python3")), *sorted(Path("/usr/bin").glob("python3.1[2-9]"))]:
        if p.is_file() and re.fullmatch(r"python3\.1[2-9]", p.name):
            return p
    return None


def python_env(rt, **extra: str) -> dict[str, str]:
    """No PYTHON* variables from the test's own environment; the system's PATH (an embedder
    finds its prefix through it); no user site-packages."""
    env = {k: v for k, v in rt.env(**DENY).items() if not k.startswith("PYTHON") and k != "VIRTUAL_ENV"}
    env.update(PATH=SYSTEM_PATH, PYTHONNOUSERSITE="1", **extra)
    return env


def run_python(argv, env) -> subprocess.CompletedProcess:
    """Runs argv; removes the perf map file its process may leave (/tmp/perf-PID.map: the
    workload removes its own, a process failing at start-up does not)."""
    p = subprocess.Popen([str(a) for a in argv], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, err = p.communicate(timeout=120)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    finally:
        Path(f"/tmp/perf-{p.pid}.map").unlink(missing_ok=True)
    return subprocess.CompletedProcess(argv, p.returncode, out, err)


@pytest.fixture(scope="module")
def python(cfi_runtime):
    p = system_python()
    if p is None:
        pytest.skip("needs python3.12 or later")
    env = python_env(cfi_runtime)
    probe = run_python([p, "-X", "perf", "-c", "import sys; print(sys.is_stack_trampoline_active())"], env)
    if probe.stdout != b"True\n":
        pytest.skip(f"{p} has no perf trampolines")
    cfi_runtime.put_dependencies(p)
    cfi_runtime.put(p)
    for module in run_python([p, WORKLOAD, "--modules"], env).stdout.split():  # extension modules it loads
        cfi_runtime.put(module.decode())
    yield p
    opt_in(cfi_runtime, p, [])


EMBEDDER = r"""
#include <stdio.h>
void Py_InitializeEx(int);
int PyRun_SimpleString(const char *);
int Py_FinalizeEx(void);
int main(int argc, char **argv) {
    char cmd[4096];
    snprintf(cmd, sizeof cmd, "import sys\nsys.argv = ['%s', '%s']\n"
             "exec(compile(open(sys.argv[0]).read(), sys.argv[0], 'exec'), {'__name__': '__main__'})\n",
             argv[1], argc > 2 ? argv[2] : "");
    Py_InitializeEx(0);
    int rc = PyRun_SimpleString(cmd);
    return Py_FinalizeEx() < 0 || rc ? 1 : 0;
}
"""


@pytest.fixture(scope="module")
def embedder(cfi_runtime, python, tmp_path_factory):
    """A program that embeds libpython3.1x.so, as gdb and vim do: the engine is the library."""
    needs_gcc()
    lib = system_lib(f"lib{python.name}.so.1.0")
    if not lib.exists() or not any(s.name == "_Py_trampoline_func_start" for s in ElfImage.from_path(lib).dynamic_symbols):
        pytest.skip(f"needs lib{python.name}.so.1.0 with perf trampolines")
    d = tmp_path_factory.mktemp("embed")
    (d / "embed.c").write_text(EMBEDDER)
    prog = d / "embed"
    subprocess.run(["gcc", "-O2", "-o", prog, d / "embed.c", lib], check=True)
    cfi_runtime.put_dependencies(prog)
    cfi_runtime.put(prog)
    yield prog
    optin.write(cfi_runtime.store, prog, [])


# how trampolines are turned on: (interpreter options, environment, workload options)
TURNED_ON = {
    "-X perf": (["-X", "perf"], {}, []),
    "PYTHONPERFSUPPORT": ([], {"PYTHONPERFSUPPORT": "1"}, []),
    "at run time": ([], {}, ["--activate"]),  # sys.activate_stack_trampoline
}


def check_trampolines(cfi_runtime, argv, env):
    native = run_python(argv, env)
    assert native.returncode == 0 and native.stdout.startswith(b"trampolines True\n"), native
    assert native.stdout.endswith(b"perf map True True\n"), native
    r = run_python([cfi_runtime.loader, *argv], env)
    assert (r.returncode, r.stderr) == (0, b""), r
    assert r.stdout.splitlines() == native.stdout.splitlines()


@pytest.mark.parametrize("how", list(TURNED_ON))
def test_cpython_runs_its_perf_trampolines(cfi_runtime, python, how):
    opts, extra, args = TURNED_ON[how]
    opt_in(cfi_runtime, python, ["cpython-perf"])
    check_trampolines(cfi_runtime, [python, *opts, WORKLOAD, *args], python_env(cfi_runtime, **extra))


def test_cpython_started_by_the_kernel(cfi_runtime, python, tmp_path):
    """python3.1x's store copy run directly: its opt-in is read from the image the kernel mapped
    (rt_init), which is the engine itself on Debian and Ubuntu (docs/cases.md JIT-2) and loads
    libpython3.1x.so on Fedora and RHEL (JIT-5). Its PT_INTERP is pointed at the loader under
    test, in place."""
    opt_in(cfi_runtime, python, ["cpython-perf"])
    data = bytearray(store.lookup(cfi_runtime.store, python).read_bytes())
    interp = str(deploy.LOADER).encode()
    i = data.index(interp + b"\0")
    data[i : i + len(interp)] = str(cfi_runtime.short_loader).encode().ljust(len(interp), b"\0")
    exe = tmp_path / python.name
    exe.write_bytes(bytes(data))
    exe.chmod(0o755)
    prefix = run_python([python, "-c", "import sys; print(sys.base_prefix)"], python_env(cfi_runtime)).stdout.decode().strip()
    env = python_env(cfi_runtime, PYTHONHOME=prefix)  # not found next to the copy
    native = run_python([python, "-X", "perf", WORKLOAD], env)
    assert native.returncode == 0 and native.stdout.endswith(b"perf map True True\n"), native
    r = run_python([exe, "-X", "perf", WORKLOAD], env)
    assert (r.returncode, r.stderr) == (0, b""), r
    assert r.stdout.splitlines() == native.stdout.splitlines()


@pytest.mark.parametrize("how", ["PYTHONPERFSUPPORT", "at run time"])
def test_embedded_cpython_runs_its_perf_trampolines(cfi_runtime, embedder, how):
    _, extra, args = TURNED_ON[how]
    opt_in(cfi_runtime, embedder, ["cpython-perf"])
    check_trampolines(cfi_runtime, [embedder, WORKLOAD, *args], python_env(cfi_runtime, **extra))


def test_cpython_not_opted_in(cfi_runtime, python):
    """-X perf fails at start-up (docs/usage.md); turned on at run time, the trampolines are
    refused and CPython calls its functions without them."""
    opt_in(cfi_runtime, python, [])
    env = python_env(cfi_runtime)
    r = run_python([cfi_runtime.loader, python, "-X", "perf", WORKLOAD], env)
    assert r.returncode == 1 and DENIED in r.stderr and b"perf trampoline" in r.stderr, r
    check_refused(run_python([cfi_runtime.loader, python, WORKLOAD, "--activate"], env))


def test_embedded_cpython_not_opted_in(cfi_runtime, embedder):
    opt_in(cfi_runtime, embedder, [])
    check_refused(run_python([cfi_runtime.loader, embedder, WORKLOAD, "--activate"], python_env(cfi_runtime)))


def check_refused(r):
    assert r.returncode == 0 and DENIED in r.stderr, r
    assert r.stdout.startswith(b"activate refused\n") and r.stdout.endswith(b"perf map False False\n"), r


# -- PHP's opcache JIT ---------------------------------------------------------------------


def system_php() -> tuple[Path, Path | None, list[str]] | None:
    """(the program, opcache.so or None when it is built in (PHP 8.5+), the options that load
    it with nothing else), or None without a PHP that has opcache's JIT (PHP 8; 7.4 has
    opcache but no JIT)."""
    import shutil

    found = shutil.which("php", path=SYSTEM_PATH)
    if found is None:
        return None
    php = Path(os.path.realpath(found))
    probe = "echo PHP_EXTENSION_DIR, ' ', (PHP_VERSION_ID >= 80000 && function_exists('opcache_get_status')) ? 1 : 0;"
    for load in ([], ["-d", "zend_extension=opcache"]):
        r = subprocess.run([php, "-n", *load, "-r", probe], capture_output=True, timeout=60)
        out = r.stdout.decode().split()
        if r.returncode == 0 and len(out) == 2 and out[1] == "1":
            module = Path(out[0]) / "opcache.so"
            return php, (module if load and module.exists() else None), ["-n", *load]
    return None


JIT_MODES = {
    "function": ["-d", "opcache.jit=1205"],  # every function compiled when its file is loaded
    "tracing": ["-d", "opcache.jit=1254", "-d", "opcache.jit_hot_loop=1", "-d", "opcache.jit_hot_func=1",
                "-d", "opcache.jit_hot_return=1", "-d", "opcache.jit_hot_side_exit=1"],
}


def php_argv(php, mode: str) -> list:
    program, _, load = php
    return [program, *load, "-d", "opcache.enable_cli=1", "-d", "opcache.jit_buffer_size=32M", *JIT_MODES[mode], PHP_WORKLOAD]


@pytest.fixture(scope="module")
def php(cfi_runtime):
    found = system_php()
    if found is None:
        pytest.skip("no PHP with opcache's JIT")
    program, module, _ = found
    # PHP loads libgcc_s to unwind (opcache's frame probe; the default manifest has it), and
    # Fedora's opcache.so links libcapstone (its JIT disassembler)
    cfi_runtime.put_dependencies(program, deploy.default_manifest())
    cfi_runtime.put(program)
    if module is not None:
        cfi_runtime.put_dependencies(module)
        cfi_runtime.put(module)
    opt_in(cfi_runtime, program, ["opcache"])
    yield found
    opt_in(cfi_runtime, program, [])


@pytest.mark.parametrize("mode", list(JIT_MODES))
def test_php_runs_its_jit_code(cfi_runtime, php, mode):
    native = subprocess.run(php_argv(php, mode), capture_output=True, timeout=120)
    assert native.returncode == 0 and native.stdout.endswith(b"jit on\n"), native
    r = cfi_runtime.run(php_argv(php, mode), env=cfi_runtime.env(**DENY), timeout=300)
    assert (r.returncode, r.stdout, r.stderr) == (0, native.stdout, b""), r


def test_php_not_opted_in(cfi_runtime, php):
    """Its JIT memory is refused, and the loader says once what to do; PHP 8.0 to 8.5 ignore the
    refusal and stop at their first JIT code, 8.6 stops at start-up."""
    opt_in(cfi_runtime, php[0], [])
    try:
        r = cfi_runtime.run(php_argv(php, "function"), env=cfi_runtime.env(**DENY), timeout=300)
    finally:
        opt_in(cfi_runtime, php[0], ["opcache"])
    assert r.returncode != 0 and r.stderr.count(NOT_OPTED_IN) == 1 and DENIED in r.stderr, r


def test_originals_unchanged(originals):
    """The system's engine modules and the programs run were only read."""
    assert originals and hash_files(list(originals)) == originals

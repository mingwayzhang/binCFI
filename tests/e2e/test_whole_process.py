# SPDX-License-Identifier: BSD-2-Clause
"""M4: features that cross module boundaries, run as a whole process under the binCFI
loader with every module rewritten (libc, libm, libstdc++, libgcc_s and the test's own
library) in deny mode, compared with the original."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

needs_compilers = pytest.mark.skipif(
    shutil.which("gcc") is None or shutil.which("g++") is None, reason="needs gcc and g++"
)
SYSTEM_LIBS = [
    Path("/lib/x86_64-linux-gnu/libm.so.6"),
    Path("/lib/x86_64-linux-gnu/libgcc_s.so.1"),
    Path("/lib/x86_64-linux-gnu/libstdc++.so.6"),
]

TLS_LIB = r"""
__thread int counter = 5;
__thread char name[16] = "tls";
int bump(int by) { counter += by; return counter; }
const char *who(void) { name[3] = '0' + counter % 10; return name; }
"""
TLS_MAIN = r"""
#include <pthread.h>
#include <stdio.h>
int bump(int);
const char *who(void);
static void *worker(void *arg) {
    long id = (long)arg, sum = 0;
    for (int i = 0; i < 1000; i++) sum += bump((int)id);
    return (void *)sum;
}
int main(void) {
    pthread_t t[4];
    for (long i = 0; i < 4; i++) pthread_create(&t[i], NULL, worker, (void *)(i + 1));
    for (int i = 0; i < 4; i++) { void *r; pthread_join(t[i], &r); printf("thread %d: %ld\n", i, (long)r); }
    printf("main: %d %s\n", bump(0), who());
    return 0;
}
"""

CXX_LIB = r"""
#include <functional>
#include <stdexcept>
#include <string>
struct Error : std::runtime_error { int code; Error(const std::string &m, int c) : std::runtime_error(m), code(c) {} };
void fail(int n) { if (n > 2) throw Error("too big: " + std::to_string(n), n); throw std::out_of_range("small"); }
int guarded(const std::function<int(int)> &f, int x) {
    try { return f(x); }
    catch (const std::logic_error &e) { throw std::runtime_error(std::string("rethrown: ") + e.what()); }
}
"""
CXX_MAIN = r"""
#include <cstdio>
#include <functional>
#include <stdexcept>
#include <vector>
void fail(int);
int guarded(const std::function<int(int)> &f, int x);
struct Guard { const char *n; ~Guard() { std::printf("  ~Guard(%s)\n", n); } };
int main() {
    for (int n : {1, 5}) {
        try { Guard g{"loop"}; fail(n); }
        catch (const std::runtime_error &e) { std::printf("runtime_error: %s\n", e.what()); }
        catch (const std::exception &e) { std::printf("exception: %s\n", e.what()); }
    }
    try {
        guarded([](int x) -> int { Guard g{"callback"}; if (x) throw std::invalid_argument("bad"); return 0; }, 1);
    } catch (const std::exception &e) { std::printf("caught: %s\n", e.what()); }
    try { std::vector<int>(3).at(7); } catch (const std::out_of_range &) { std::printf("at() threw\n"); }
    return 0;
}
"""

CANCEL_MAIN = r"""
#include <execinfo.h>
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
static void cleanup(void *arg) { printf("cleanup %s\n", (const char *)arg); fflush(stdout); }
static void *sleeper(void *arg) {
    pthread_cleanup_push(cleanup, "ran");
    for (;;) pause();
    pthread_cleanup_pop(0);
    return arg;
}
__attribute__((noinline)) static int depth3(void) { void *f[32]; return backtrace(f, 32); }
__attribute__((noinline)) static int depth2(void) { return depth3() + 0; }
__attribute__((noinline)) static int depth1(void) { return depth2() + 0; }
int main(void) {
    pthread_t t;
    pthread_create(&t, NULL, sleeper, NULL);
    usleep(20000);
    pthread_cancel(t);
    void *r;
    pthread_join(t, &r);
    printf("cancelled: %d\n", r == PTHREAD_CANCELED);
    printf("backtrace frames: %d\n", depth1());
    return 0;
}
"""


@pytest.fixture(scope="module")
def m4_runtime(cfi_runtime):
    for lib in SYSTEM_LIBS:
        if not lib.exists():
            pytest.skip(f"{lib} not installed")
        cfi_runtime.put(lib)
    return cfi_runtime


def _build(d: Path, lib_src: str, main_src: str, cxx: bool, lib_flags=()) -> tuple[Path, Path]:
    cc = "g++" if cxx else "gcc"
    ext = "cpp" if cxx else "c"
    (d / f"lib.{ext}").write_text(lib_src)
    (d / f"main.{ext}").write_text(main_src)
    subprocess.run([cc, "-O2", "-fPIC", "-shared", *lib_flags, "-o", d / "libt.so", d / f"lib.{ext}"], check=True)
    subprocess.run([cc, "-O2", "-o", d / "main", d / f"main.{ext}", f"-L{d}", "-lt", f"-Wl,-rpath,{d}", "-pthread"],
                   check=True)
    return d / "main", d / "libt.so"


def _compare(rt, main: Path, lib: Path):
    rt.put(lib)
    rt.put(main)
    expected = subprocess.run([main], capture_output=True, timeout=60)
    assert expected.returncode == 0, expected
    actual = rt.run([main], env=rt.env(BINCFI_UNINSTRUMENTED="deny"))
    assert (actual.returncode, actual.stdout, actual.stderr) == (0, expected.stdout, expected.stderr), actual
    return actual


@needs_compilers
def test_tls_descriptors(m4_runtime, tmp_path):
    main, lib = _build(tmp_path, TLS_LIB, TLS_MAIN, cxx=False, lib_flags=["-mtls-dialect=gnu2"])
    relocs = subprocess.run(["readelf", "-rW", lib], capture_output=True, text=True, check=True).stdout
    assert "R_X86_64_TLSDESC" in relocs  # resolved by ld.so's _dl_tlsdesc_* through a CALL lookup
    _compare(m4_runtime, main, lib)


@needs_compilers
def test_cxx_exceptions_across_modules(m4_runtime, tmp_path):
    main, lib = _build(tmp_path, CXX_LIB, CXX_MAIN, cxx=True)
    r = _compare(m4_runtime, main, lib)
    assert b"caught: rethrown: bad" in r.stdout


@needs_compilers
def test_cancellation_and_backtrace_load_libgcc_s(m4_runtime, tmp_path):
    # libc loads libgcc_s with dlopen to unwind a cancelled thread and for backtrace().
    (tmp_path / "main.c").write_text(CANCEL_MAIN)
    main = tmp_path / "main"
    subprocess.run(["gcc", "-O2", "-o", main, tmp_path / "main.c", "-pthread"], check=True)
    assert "libgcc_s" not in subprocess.run(["readelf", "-d", main], capture_output=True, text=True).stdout
    m4_runtime.put(main)
    expected = subprocess.run([main], capture_output=True, timeout=60)
    actual = m4_runtime.run([main], env=m4_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert expected.stdout.startswith(b"cleanup ran\ncancelled: 1\n")
    # deny mode: libgcc_s, loaded with dlopen, came from the store
    assert (actual.returncode, actual.stdout, actual.stderr) == (0, expected.stdout, expected.stderr), actual


FAR_LIB = r"""
long f(long x) { return x * 3 + 1; }
"""
FAR_MAIN = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
long f(long);
static long (*volatile fp)(long);
__attribute__((noinline)) long tail(long x) { return fp(x); }   /* jmp *%rax into libt */
int main(void) {
    fp = (long (*)(long))dlsym(RTLD_DEFAULT, "f");
    printf("%ld %ld\n", f(1), tail(2));
    return 0;
}
"""


@needs_compilers
def test_jump_into_another_module_goes_to_the_translation(m4_runtime, tmp_path, monkeypatch):
    # docs/cases.md RW-8: a checked jump into this module runs the original jump again into
    # the target's overlay jmp, but this module cannot vouch for another module's overlay.
    # libt's copy here has an int3 where f's overlay jmp would be; the program's tail call
    # into f must still reach f's translation.
    from bincfi.rewrite import rewriter

    main, lib = _build(tmp_path, FAR_LIB, FAR_MAIN, cxx=False)
    nm = subprocess.run(["nm", "-D", "--defined-only", lib], capture_output=True, text=True, check=True).stdout
    f = next(int(line.split()[0], 16) for line in nm.splitlines() if line.split()[-1] == "f")
    real = rewriter.build_overlay

    def trap_f(*args, **kwargs):
        o = real(*args, **kwargs)
        for k, (start, data) in enumerate(o.patches):
            if start <= f < start + len(data):
                o.patches[k] = (start, data[: f - start] + b"\xcc" + data[f - start + 1 :])
        o.trapped.append(f)
        return o

    with monkeypatch.context() as m:
        m.setattr(rewriter, "build_overlay", trap_f)
        copy = m4_runtime.put(lib)
    from bincfi.elf import ElfImage

    assert ElfImage.from_path(copy).read(f, 1) == b"\xcc"
    r = _compare(m4_runtime, main, lib)
    assert r.stdout == b"4 7\n"

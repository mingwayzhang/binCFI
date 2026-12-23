# SPDX-License-Identifier: BSD-2-Clause
"""M4: features that cross module boundaries, run as a whole process under the binCFI
loader with every module rewritten (libc, libm, libstdc++, libgcc_s and the test's own
library) in deny mode, compared with the original."""

from __future__ import annotations

import shutil
import signal
import subprocess
from pathlib import Path

import pytest
from tests.system import DL_LIBS, system_header, system_lib

needs_compilers = pytest.mark.skipif(
    shutil.which("gcc") is None or shutil.which("g++") is None, reason="needs gcc and g++"
)
SYSTEM_LIBS = [
    system_lib("libm.so.6"),
    system_lib("libgcc_s.so.1"),
    system_lib("libstdc++.so.6"),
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
    subprocess.run([cc, "-O2", "-o", d / "main", d / f"main.{ext}", f"-L{d}", "-lt", f"-Wl,-rpath,{d}", "-pthread", *DL_LIBS],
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
def test_library_without_code(cfi_runtime, tmp_path):
    """docs/cases.md RW-9: a library with data only (openSUSE's libicudata) is rewritten and
    loaded like any other."""
    main, lib = _build(tmp_path, "const int table[3] = {1, 2, 42};\n",
                       '#include <stdio.h>\nextern const int table[3];\n'
                       'int main(void) { printf("%d\\n", table[2]); return 0; }\n',
                       cxx=False, lib_flags=["-nostdlib"])
    phdrs = subprocess.run(["readelf", "-lW", lib], capture_output=True, text=True, check=True).stdout
    assert not [line for line in phdrs.splitlines() if line.strip().startswith("LOAD") and " E " in line]
    r = _compare(cfi_runtime, main, lib)
    assert r.stdout == b"42\n"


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
def test_jump_into_another_module_goes_to_the_translation(m4_runtime, tmp_path):
    # docs/cases.md RW-8: a checked jump into another module goes to the target's
    # translation (the lookup routine's `ret $128`). libt's original code is not executable,
    # so a jump that reached f's original address would fault.
    main, lib = _build(tmp_path, FAR_LIB, FAR_MAIN, cxx=False)
    m4_runtime.put(lib)
    r = _compare(m4_runtime, main, lib)
    assert r.stdout == b"4 7\n"


VDSO_MAIN = r"""
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <sys/auxv.h>
#include <sys/time.h>
#include <time.h>
int main(int argc, char **argv) {
    if (argc > 1) {   /* the vDSO's ELF header: in the vDSO, but not a function entry */
        void (*f)(void) = (void (*)(void))getauxval(AT_SYSINFO_EHDR);
        f();
        return 1;
    }
    long n = 0;
    for (int i = 0; i < 20000; i++) {
        struct timespec ts;
        struct timeval tv;
        n += clock_gettime(CLOCK_MONOTONIC, &ts) == 0;   /* libc: call *%rax into the vDSO */
        n += gettimeofday(&tv, 0) == 0;                  /* PLT -> IFUNC -> the vDSO */
        n += time(0) > 0;
        n += sched_getcpu() >= 0;
        n += clock_getres(CLOCK_REALTIME, &ts) == 0;
    }
    printf("%ld\n", n);
    return 0;
}
"""


@needs_compilers
def test_vdso_through_the_loader(cfi_runtime, tmp_path):
    # docs/cases.md LDR-5: rewritten code reaches the vDSO only through the loader's
    # trampolines, which return through the caller's translated return address. An address
    # in the vDSO that is not one of its functions is a violation.
    (tmp_path / "main.c").write_text(VDSO_MAIN)
    main = tmp_path / "main"
    subprocess.run(["gcc", "-O2", "-o", main, tmp_path / "main.c"], check=True)
    cfi_runtime.put(main)
    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny")
    r = cfi_runtime.run([main], env=env)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"100000\n", b""), r
    r = cfi_runtime.run([main, "bad"], env=env)
    assert r.returncode == -signal.SIGABRT and b"CFI violation: icall at 0x" in r.stderr, r


SIGNAL_MAIN = r"""
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>
static volatile int hits;
static volatile long offset;   /* 0, unless the test asks for a handler that is no target */
static char stack[1 << 16] __attribute__((aligned(16)));
static void h1(int sig) { (void)sig; hits++; }
static void h2(int sig, siginfo_t *si, void *uc) { (void)uc; hits += si->si_signo == sig ? 10 : 1000; }
__attribute__((noreturn)) static void resumed(void) {
    printf("resumed %d\n", hits);
    fflush(stdout);
    _exit(0);
}
static void h3(int sig, siginfo_t *si, void *ucv) {   /* resume somewhere else */
    (void)sig, (void)si;
    ucontext_t *uc = ucv;
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)resumed;
    uc->uc_mcontext.gregs[REG_RSP] = (greg_t)(stack + sizeof stack - 8);
}
int main(int argc, char **argv) {
    struct sigaction sa, old;
    memset(&sa, 0, sizeof sa);
    if (argc > 1) offset = 1;
    sa.sa_handler = (void (*)(int))((char *)h1 + offset);
    sigaction(SIGUSR1, &sa, 0);
    raise(SIGUSR1);
    sigaction(SIGUSR1, 0, &old);
    printf("same %d\n", old.sa_handler == h1);           /* the handler given, not its translation */
    sa.sa_sigaction = h2;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR2, &sa, &old);
    printf("default %d\n", old.sa_handler == SIG_DFL);
    raise(SIGUSR2);
    signal(SIGUSR1, SIG_IGN);
    raise(SIGUSR1);
    printf("ignored %d\n", signal(SIGUSR1, h1) == SIG_IGN);
    printf("h1 %d\n", signal(SIGUSR1, SIG_DFL) == h1);
    sa.sa_handler = SIG_ERR;                              /* accepted by the kernel (vim does it) */
    sigaction(SIGTSTP, &sa, 0);
    signal(SIGTSTP, SIG_DFL);
    sigaction(SIGTSTP, &sa, &old);
    printf("err %d\n", old.sa_handler == SIG_DFL && signal(SIGTSTP, SIG_DFL) == SIG_ERR);
    stack_t ss = {.ss_sp = malloc(1 << 16), .ss_size = 1 << 16};
    sigaltstack(&ss, 0);
    sa.sa_handler = h1;
    sa.sa_flags = SA_ONSTACK;
    sigaction(SIGUSR1, &sa, 0);
    raise(SIGUSR1);
    printf("hits %d\n", hits);
    sa.sa_sigaction = h3;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR2, &sa, 0);
    raise(SIGUSR2);
    return 1;
}
"""


@needs_compilers
def test_signal_handlers(cfi_runtime, tmp_path):
    # docs/cases.md LDR-6: the kernel enters a handler at its translation, sigaction hands
    # back the handler the program gave, and a RIP a handler sets to an original address
    # resumes at its translation. A handler that is no CALL-class target is a violation;
    # SIG_ERR, which is no user address, is passed through.
    (tmp_path / "main.c").write_text(SIGNAL_MAIN)
    main = tmp_path / "main"
    subprocess.run(["gcc", "-O2", "-o", main, tmp_path / "main.c"], check=True)
    cfi_runtime.put(main)
    expected = subprocess.run([main], capture_output=True, timeout=60)
    assert expected.stdout == b"same 1\ndefault 1\nignored 1\nh1 1\nerr 1\nhits 12\nresumed 12\n", expected
    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny")
    r = cfi_runtime.run([main], env=env)
    assert (r.returncode, r.stdout, r.stderr) == (0, expected.stdout, b""), r
    r = cfi_runtime.run([main, "bad"], env=env)
    assert r.returncode == -signal.SIGABRT and b"CFI violation: signal handler to 0x" in r.stderr, r


FFI_MAIN = r"""
#include <ffi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static int calls;
static void cmp_impl(ffi_cif *cif, void *ret, void **args, void *user) {
    (void)cif, (void)user;
    const int *a = *(const int **)args[0], *b = *(const int **)args[1];
    calls++;
    *(ffi_sarg *)ret = *a - *b;
}
static void twice_impl(ffi_cif *cif, void *ret, void **args, void *user) {
    (void)cif, (void)user;
    *(double *)ret = *(double *)args[0] * 2.5;   /* a closure with SSE arguments */
}
int main(int argc, char **argv) {
    ffi_cif cif, cif2;
    ffi_type *pp[2] = {&ffi_type_pointer, &ffi_type_pointer}, *d[1] = {&ffi_type_double};
    void *code, *code2;
    ffi_closure *c = ffi_closure_alloc(sizeof(ffi_closure), &code);
    ffi_closure *c2 = ffi_closure_alloc(sizeof(ffi_closure), &code2);
    if (!c || !c2) {
        puts("ffi_closure_alloc failed");
        return 2;
    }
    ffi_prep_cif(&cif, FFI_DEFAULT_ABI, 2, &ffi_type_sint, pp);
    ffi_prep_closure_loc(c, &cif, cmp_impl, 0, code);
    ffi_prep_cif(&cif2, FFI_DEFAULT_ABI, 1, &ffi_type_double, d);
    ffi_prep_closure_loc(c2, &cif2, twice_impl, 0, code2);
    int v[8] = {5, 3, 8, 1, 9, 2, 7, 4};
    qsort(v, 8, sizeof v[0], (int (*)(const void *, const void *))code);   /* called from libc */
    double x = ((double (*)(double))code2)(2.0);
    if (argc > 1) {   /* forged: the trampoline's entry is another function */
        unsigned char *t = code;   /* before libffi 3.3, `movabs $entry,%r11` first (LDR-14) */
        void *other = (void *)getpid;
        memcpy(t + (t[0] == 0xf3 ? 24 : t[0] == 0x49 ? 2 : 16), &other, sizeof other);
        ((int (*)(const void *, const void *))code)(v, v);
    }
    printf("%d %d %d %g\n", v[0], v[7], calls > 0, x);
    return 0;
}
"""


@needs_compilers
@pytest.mark.skipif(not system_header("ffi.h").exists(), reason="needs libffi-dev")
def test_libffi_closures(cfi_runtime, tmp_path):
    # docs/cases.md LDR-8: libffi's closure memory is mapped without PROT_EXEC (deny mode
    # used to refuse it), and a call to a trampoline is interpreted: the closure entry's
    # translation with %r10 = the trampoline. A trampoline pointing elsewhere is a violation.
    (tmp_path / "main.c").write_text(FFI_MAIN)
    main = tmp_path / "main"
    subprocess.run(["gcc", "-O2", "-o", main, tmp_path / "main.c", "-lffi"], check=True)
    cfi_runtime.put_dependencies(main)  # libffi.so.8, .so.7 (3.3) or .so.6 (3.1, LDR-14)
    cfi_runtime.put(main)
    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny")
    r = cfi_runtime.run([main], env=env)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"1 9 1 5\n", b""), r
    r = cfi_runtime.run([main, "forged"], env=env)
    assert r.returncode == -signal.SIGABRT and b"CFI violation: icall at 0x" in r.stderr, r

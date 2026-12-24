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


MEMMOVE_MAIN = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned long sum(const unsigned char *p, size_t n) {
    unsigned long h = 1469598103934665603UL;
    for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 1099511628211UL;
    return h;
}
int main(void) {
    static const size_t sizes[] = {80, 127, 200, 1000, 4096, 20000, 70000, 300000};
    size_t max = 300000 + 64;
    unsigned char *a = malloc(2 * max), *b = malloc(2 * max);
    for (size_t i = 0; i < 2 * max; i++) a[i] = (unsigned char)(i * 7 + i / 251);
    unsigned long h = 0;
    for (size_t k = 0; k < sizeof sizes / sizeof *sizes; k++)
        for (int s = 0; s < 16; s++)
            for (int d = 0; d < 16; d++) {
                size_t n = sizes[k];
                memcpy(b + d, a + s, n);                /* forward, no overlap */
                h = h * 31 + sum(b + d, n);
                memmove(b + d + 17, b + d, n);          /* overlapping, backward */
                h = h * 31 + sum(b + d + 17, n);
                memmove(b + d, b + d + 33, n - 16);     /* overlapping, forward */
                h = h * 31 + sum(b + d, n - 16);
            }
    printf("%lx\n", h);
    return 0;
}
"""
# glibc's feature names before and after 2.33; a name a version does not know is ignored.
NO_AVX = ("-AVX2_Usable,-AVX2,-AVX512F_Usable,-AVX512F,-AVX_Fast_Unaligned_Load,-Fast_Unaligned_Load,"
          "-Fast_Unaligned_Copy,-ERMS,-Prefer_ERMS,-Prefer_FSRM,-FSRM")


@pytest.mark.parametrize("backward", ["-Fast_Copy_Backward", "Fast_Copy_Backward"])
def test_memmove_without_avx(cfi_runtime, tmp_path, backward):
    """docs/cases.md JT-16: on a CPU without AVX (here: AVX turned off by tunables), glibc 2.28
    to 2.35 copy with __memmove_ssse3 (or _ssse3_back), whose shl_N blocks jump through %r9 to
    one of two loops, the second with a prefetch. Every alignment, sizes below and above the
    prefetch threshold, both overlap directions; output compared with the original."""
    src = tmp_path / "mm.c"
    src.write_text(MEMMOVE_MAIN)
    main = tmp_path / "mm"
    subprocess.run(["gcc", "-O2", "-fno-builtin", "-o", main, src], check=True)
    env = {"GLIBC_TUNABLES": f"glibc.cpu.hwcaps={NO_AVX},{backward}"}
    expected = subprocess.run([main], capture_output=True, timeout=60, env=env)
    assert expected.returncode == 0, expected
    cfi_runtime.put(main)
    actual = cfi_runtime.run([main], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny", **env), timeout=120)
    assert (actual.returncode, actual.stdout, actual.stderr) == (0, expected.stdout, expected.stderr), actual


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


SIGNAL_FRAME_MAIN = r"""
#include <csignal>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <execinfo.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdexcept>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

struct Fault : std::runtime_error { using std::runtime_error::runtime_error; };
static int *volatile bad = nullptr;
static int fds[2], fds2[2];
static char fifo[64];

static const char *name_of(void *ctx) {   /* the function the interrupted address is in */
    Dl_info di;
    void *pc = (void *)((ucontext_t *)ctx)->uc_mcontext.gregs[REG_RIP];
    return dladdr(pc, &di) && di.dli_sname ? di.dli_sname : "?";
}
static int reaches(const char *fn) {   /* backtrace() through the signal frame finds fn */
    void *f[64];
    int n = backtrace(f, 64), found = 0;
    char **names = backtrace_symbols(f, n);
    for (int i = 0; i < n; i++) found |= strstr(names[i], fn) != nullptr;
    return found;
}
static void on_segv(int, siginfo_t *, void *) {
    /* the interrupted address is a translated one (docs/syscalls.md §0, B1): no name */
    printf("fault, backtrace reaches main: %d\n", reaches("(main+"));
    throw Fault("segv");   /* through the signal frame (-fnon-call-exceptions) */
}
static void on_skip(int, siginfo_t *, void *ctx) {
    ((ucontext_t *)ctx)->uc_mcontext.gregs[REG_RIP] += 2;   /* past the 2-byte load */
}
static void on_usr1(int, siginfo_t *, void *ctx) {
    printf("interrupted in %s, backtrace reaches blocker: %d\n", name_of(ctx), reaches("(blocker+"));
}
extern "C" __attribute__((noinline)) int faulting(int *p) { return *p + 1; }
struct Guard {
    const char *name;
    ~Guard() { printf("%s destroyed\n", name); }
};
static void *reader(void *) {   /* cancelled while blocked in read(): its destructors run */
    Guard g{"reader guard"};
    char c;
    if (read(fds[0], &c, 1) < 0) return nullptr;
    return nullptr;
}
static void *opener(void *) {   /* cancelled while blocked in open() (followed for /proc/self/exe) */
    Guard g{"opener guard"};
    int fd = open(fifo, O_RDONLY);
    if (fd >= 0) close(fd);
    return nullptr;
}
extern "C" __attribute__((noinline)) void *blocker(void *) {   /* syscall(): no constant number */
    char c;
    long n = syscall(SYS_read, fds2[0], &c, 1);
    printf("read %ld\n", n);
    return nullptr;
}
int main() {
    setvbuf(stdout, nullptr, _IOLBF, 0);
    struct sigaction sa = {}, old;
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGSEGV, &sa, nullptr);
    sigaction(SIGSEGV, nullptr, &old);
    printf("handler kept: %d\n", old.sa_sigaction == on_segv);
    for (int i = 0; i < 3; i++) {
        try {
            Guard g{"loop guard"};
            faulting(bad);
        } catch (const Fault &e) {
            printf("caught %s\n", e.what());
        }
    }
    sa.sa_sigaction = on_skip;
    sigaction(SIGSEGV, &sa, nullptr);
    long x = 0;
    __asm__ volatile(".byte 0x8b, 0x00\n\tmov $42, %%eax" : "+a"(x) : : "memory");   /* mov (%rax),%eax */
    printf("skipped: %ld\n", x);
    if (pipe(fds) || pipe(fds2)) return 2;
    pthread_t t;
    pthread_create(&t, nullptr, reader, nullptr);
    usleep(50000);
    pthread_cancel(t);
    void *r;
    pthread_join(t, &r);
    printf("cancelled: %d\n", r == PTHREAD_CANCELED);
    snprintf(fifo, sizeof fifo, "/tmp/bincfi-fifo-%d", (int)getpid());
    if (mkfifo(fifo, 0600)) return 4;
    pthread_create(&t, nullptr, opener, nullptr);
    usleep(50000);
    pthread_cancel(t);
    pthread_join(t, &r);
    unlink(fifo);
    printf("cancelled: %d\n", r == PTHREAD_CANCELED);
    sa.sa_sigaction = on_usr1;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigaction(SIGUSR1, &sa, nullptr);
    pthread_create(&t, nullptr, blocker, nullptr);
    usleep(50000);
    pthread_kill(t, SIGUSR1);
    usleep(50000);
    if (write(fds2[1], "x", 1) != 1) return 3;
    pthread_join(t, nullptr);
    return 0;
}
"""
SIGNAL_FRAME_OUT = b"""handler kept: 1
fault, backtrace reaches main: 1
loop guard destroyed
caught segv
fault, backtrace reaches main: 1
loop guard destroyed
caught segv
fault, backtrace reaches main: 1
loop guard destroyed
caught segv
skipped: 42
reader guard destroyed
cancelled: 1
opener guard destroyed
cancelled: 1
interrupted in syscall, backtrace reaches blocker: 1
read 1
"""


@needs_compilers
def test_unwinding_through_signal_frames(m4_runtime, tmp_path):
    # docs/cases.md LDR-17 and LDR-18: the interrupted address stays translated, and the
    # copy's translated FDEs and LSDAs describe it, so libgcc unwinds through the signal
    # frame; a system call the generic hook makes is shown as made at its site (glibc 2.41
    # and later: every cancellable one). A throw from a SIGSEGV handler is caught,
    # backtrace() reaches main, a thread cancelled while blocked in read() or in open()
    # (followed) runs its destructors (on glibc 2.41 and later the cancellation itself
    # hung), a handler that skips an instruction (on the translated address) resumes after
    # it, and a restarted system call is made again.
    (tmp_path / "main.cc").write_text(SIGNAL_FRAME_MAIN)
    main = tmp_path / "main"
    subprocess.run(["g++", "-O2", "-fnon-call-exceptions", "-rdynamic", "-pthread", "-o", main, tmp_path / "main.cc",
                    *DL_LIBS], check=True)
    m4_runtime.put(main)
    expected = subprocess.run([main], capture_output=True, timeout=60)
    assert (expected.returncode, expected.stdout) == (0, SIGNAL_FRAME_OUT), expected
    r = m4_runtime.run([main], env=m4_runtime.env(BINCFI_UNINSTRUMENTED="deny"), timeout=60)
    assert (r.returncode, r.stdout, r.stderr) == (0, expected.stdout, expected.stderr), r


FFI_MAIN = r"""
#include <ffi.h>
#include <signal.h>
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
static int hits, last_sig;
static void on_signal_impl(ffi_cif *cif, void *ret, void **args, void *user) {
    (void)cif, (void)ret, (void)user;
    last_sig = *(int *)args[0];
    hits++;
}
static int closure_as_handler(void) {   /* a ctypes callback given to signal() (LDR-21) */
    ffi_cif cif;
    ffi_type *arg[1] = {&ffi_type_sint};
    void *code;
    ffi_closure *c = ffi_closure_alloc(sizeof(ffi_closure), &code);
    ffi_prep_cif(&cif, FFI_DEFAULT_ABI, 1, &ffi_type_void, arg);
    ffi_prep_closure_loc(c, &cif, on_signal_impl, 0, code);
    signal(SIGUSR1, (void (*)(int))code);
    for (int i = 0; i < 3; i++) raise(SIGUSR1);
    void (*prev)(int) = signal(SIGUSR1, SIG_DFL);
    printf("handler: %d calls, signal %d, given back: %d\n", hits, last_sig, prev == (void (*)(int))code);
    return 0;
}
int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "handler")) return closure_as_handler();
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
    if (argc > 1 && !strcmp(argv[1], "forged")) {   /* the trampoline's entry is another function */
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
    # docs/cases.md LDR-21: a closure as a signal handler gets its %r10 from the trampoline
    native = subprocess.run([main, "handler"], capture_output=True, timeout=30)
    assert (native.returncode, native.stdout) == (0, b"handler: 3 calls, signal 10, given back: 1\n"), native
    r = cfi_runtime.run([main, "handler"], env=env)
    assert (r.returncode, r.stdout, r.stderr) == (0, native.stdout, b""), r

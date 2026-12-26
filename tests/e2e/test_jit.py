# SPDX-License-Identifier: BSD-2-Clause
"""JIT engines, whole process in deny mode (jit/; docs/design.md, "JIT engines").

Two stand-ins pass the real engines' fact checks: a fake libpcre2-8.so.0 (RWX memory from
an mmap and an mprotect, as PCRE2 10.34 to 10.39; its JIT code calls the library's
address-taken helpers) and a fake
libpython3.12.so.1.0 (W^X: mmap RW, then one mprotect R|X; its trampoline calls the
evaluator it is passed). The program using them is opted in with the store's record, as
`bincfi jit enable` does; a twin built from the same source with another build-id is not.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess

import pytest
from tests.system import DL_LIBS

from bincfi import jit
from bincfi.elf import ElfImage
from bincfi.jit import optin

FAKE_PCRE2 = r"""
#define _GNU_SOURCE
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

static long calls;
static jmp_buf *escape;
long pcre2_jit_match_8(void *code, long x);

static __attribute__((noinline)) long helper_add(long a, long b) { calls++; return a + b; }
static __attribute__((noinline)) long helper_mul(long a, long b) { calls++; return a * b; }
static __attribute__((noinline)) long helper_nest(long x, long code) { calls++; return pcre2_jit_match_8((void *)code, x) + 1; }
static __attribute__((noinline)) long helper_escape(long x) { calls++; longjmp(*escape, (int)x); }

static unsigned char *movabs(unsigned char *c, int reg, uint64_t v) {
    *c++ = 0x48;
    *c++ = (unsigned char)(0xb8 + reg);
    memcpy(c, &v, 8);
    return c + 8;
}
static unsigned char *call_rax(unsigned char *c) { *c++ = 0xff; *c++ = 0xd0; return c; }

/* The JIT compiler: code for f(x) of one kind, in memory it maps RWX itself, then makes RWX
   again, as sljit in PCRE2 10.34 to 10.39 does (docs/cases.md JIT-3): two allocation sites. */
void *pcre2_jit_compile_8(int kind, long k, long aux) {
    unsigned char *p = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 0;
    if (mprotect(p, 4096, PROT_READ | PROT_WRITE | PROT_EXEC)) {
        munmap(p, 4096);
        return 0;
    }
    unsigned char *c = p;
    *c++ = 0x53;                                       /* push %rbx */
    switch (kind) {
    case 0:                                            /* helper_add(helper_mul(x, k), 1) */
        c = movabs(c, 6, (uint64_t)k);
        c = call_rax(movabs(c, 0, (uint64_t)helper_mul));
        *c++ = 0x48; *c++ = 0x89; *c++ = 0xc7;         /* mov %rax, %rdi */
        c = movabs(c, 6, 1);
        c = call_rax(movabs(c, 0, (uint64_t)helper_add));
        break;
    case 1:                                            /* helper_nest(x, aux): JIT -> static -> JIT */
        c = movabs(c, 6, (uint64_t)aux);
        c = call_rax(movabs(c, 0, (uint64_t)helper_nest));
        break;
    case 2:                                            /* a call to aux, whatever it is */
        c = call_rax(movabs(c, 0, (uint64_t)aux));
        break;
    case 3:                                            /* helper_add with aux as its return address */
        c = movabs(c, 0, (uint64_t)aux);
        *c++ = 0x50;                                   /* push %rax */
        c = movabs(c, 0, (uint64_t)helper_add);
        *c++ = 0xff; *c++ = 0xe0;                      /* jmp *%rax */
        break;
    case 4:                                            /* helper_escape(x) longjmps out */
        c = call_rax(movabs(c, 0, (uint64_t)helper_escape));
        break;
    }
    *c++ = 0x5b;                                       /* pop %rbx */
    *c++ = 0xc3;                                       /* ret */
    return p;
}

long pcre2_jit_match_8(void *code, long x) {
    long r = ((long (*)(long))code)(x);                /* the call into JIT code */
    calls++;
    return r;
}
long pcre2_jit_match_tail_8(void *code, long x) { return ((long (*)(long))code)(x); }
void pcre2_jit_free_8(void *code) { munmap(code, 4096); }
void pcre2_set_escape_8(jmp_buf *e) { escape = e; }
/* executable memory from another call: never a zone */
void *pcre2_other_alloc_8(int prot) { return mmap(0, 4096, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); }
"""

FAKE_PYTHON = r"""
#include <string.h>
#include <sys/mman.h>

/* f(a, b, c, evaluator) calls evaluator(a, b, c), in assembly as CPython's asm_trampoline.S;
   new_code_arena copies it from here. */
extern const char _Py_trampoline_func_start[], _Py_trampoline_func_end[];
__asm__(".text\n.globl _Py_trampoline_func_start\n_Py_trampoline_func_start:\n"
        "sub $8, %rsp\ncall *%rcx\nadd $8, %rsp\nret\n.globl _Py_trampoline_func_end\n_Py_trampoline_func_end:\n");
static long calls;

static long eval_frame(long ts, long frame, long thr) {
    calls++;
    return ts * 2 + 1 + frame + thr;
}
/* Exported under CPython's name; its address is taken by the local name, as GCC's
   -fno-semantic-interposition makes (ld 2.38 and older refuse a PC32 relocation against a
   protected symbol in a shared object). */
extern __typeof(eval_frame) _PyEval_EvalFrameDefault __attribute__((alias("eval_frame")));

/* A trampoline in memory made writable, then executable (perf_trampoline.c new_code_arena). */
void *py_trampoline_new(void) {
    unsigned char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 0;
    memcpy(p, _Py_trampoline_func_start, (size_t)(_Py_trampoline_func_end - _Py_trampoline_func_start));
    if (mprotect(p, 4096, PROT_READ | PROT_EXEC)) return 0;
    return p;
}

long py_trampoline_call(void *t, long x) {
    long r = ((long (*)(long, long, long, void *))t)(x, 0, 0, eval_frame);
    calls++;
    return r;
}
"""

MAIN = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

void *pcre2_jit_compile_8(int kind, long k, long aux);
long pcre2_jit_match_8(void *code, long x);
long pcre2_jit_match_tail_8(void *code, long x);
void pcre2_jit_free_8(void *code);
void pcre2_set_escape_8(jmp_buf *e);
void *pcre2_other_alloc_8(int prot);
void *py_trampoline_new(void);
long py_trampoline_call(void *t, long x);

#ifdef PLAIN
__attribute__((used)) static const char variant[] = "plain"; /* another build-id */
#endif
static void *zone;
static volatile long ticks;
static void alrm(int sig) { (void)sig; ticks++; }
static void usr1(int sig, siginfo_t *si, void *uc) {
    (void)sig, (void)si;
    ((ucontext_t *)uc)->uc_mcontext.gregs[REG_RIP] = (greg_t)zone;
}
static void landed(void) {
    if (write(1, "landed\n", 7)) _exit(0);
    _exit(0);
}
static void *thread(void *arg) {
    long k = (long)arg, s = 0;
    for (int round = 0; round < 20; round++) {
        void *c = pcre2_jit_compile_8(0, k, 0);
        for (long i = 0; i < 1000; i++) s += pcre2_jit_match_8(c, i);
        pcre2_jit_free_8(c);
    }
    return (void *)s;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    const char *mode = argc > 1 ? argv[1] : "basic";
    if (!strcmp(mode, "python")) {
        void *t = py_trampoline_new();
        if (!t) return puts("no JIT memory"), 0;
        printf("%ld\n", py_trampoline_call(t, 20));
        return 0;
    }
    if (!strcmp(mode, "other-site")) {
        void *p = pcre2_other_alloc_8(PROT_READ | PROT_WRITE | PROT_EXEC);
        puts(p == MAP_FAILED ? "refused" : "made");
        return 0;
    }
    if (!strcmp(mode, "other-module")) { /* the program, a module of no engine (PHP's opcache.so, eval C05) */
        void *p = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        void *q = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        printf("%s %s\n", p == MAP_FAILED ? "refused" : "made", mprotect(q, 4096, PROT_READ | PROT_EXEC) ? "refused" : "made");
        return 0;
    }
    void *code = pcre2_jit_compile_8(0, 3, 0);
    if (!code) return puts("no JIT memory"), 0;
    zone = code;
    if (!strcmp(mode, "basic")) {
        printf("%ld %ld\n", pcre2_jit_match_8(code, 5), pcre2_jit_match_tail_8(code, 7));
    } else if (!strcmp(mode, "nested")) {
        void *outer = pcre2_jit_compile_8(1, 0, (long)code);
        void *outer2 = pcre2_jit_compile_8(1, 0, (long)outer);
        printf("%ld %ld\n", pcre2_jit_match_8(outer, 5), pcre2_jit_match_8(outer2, 5));
    } else if (!strcmp(mode, "longjmp")) {
        jmp_buf jb;
        pcre2_set_escape_8(&jb);
        void *e = pcre2_jit_compile_8(4, 0, 0);
        volatile int v = setjmp(jb);
        if (!v) pcre2_jit_match_8(e, 42), puts("no longjmp");
        else printf("longjmp %d, then %ld\n", v, pcre2_jit_match_8(code, 5));
    } else if (!strcmp(mode, "signals")) {
        signal(SIGALRM, alrm);
        struct itimerval it = {{0, 10}, {0, 10}};
        setitimer(ITIMER_REAL, &it, 0);
        long s = 0;
        for (long i = 0; i < 300000; i++) s += pcre2_jit_match_8(code, i & 7);
        memset(&it, 0, sizeof it);
        setitimer(ITIMER_REAL, &it, 0);
        printf("%ld, signals: %d\n", s, ticks > 100);
    } else if (!strcmp(mode, "threads")) {
        pthread_t t[8];
        long total = 0;
        for (long i = 0; i < 8; i++) pthread_create(&t[i], 0, thread, (void *)(i + 1));
        for (int i = 0; i < 8; i++) {
            void *r;
            pthread_join(t[i], &r);
            total += (long)r;
        }
        printf("%ld\n", total);
    } else if (!strcmp(mode, "fork")) {
        pid_t p = fork();
        if (!p) _exit((int)pcre2_jit_match_8(code, 5));
        int st;
        waitpid(p, &st, 0);
        printf("child %d, parent %ld\n", WEXITSTATUS(st), pcre2_jit_match_8(code, 6));
    } else if (!strcmp(mode, "free")) {
        void *c[64];
        for (int i = 0; i < 64; i++) c[i] = pcre2_jit_compile_8(0, i, 0);
        for (int i = 0; i < 64; i += 2) pcre2_jit_free_8(c[i]);
        long s = 0;
        for (int i = 1; i < 64; i += 2) s += pcre2_jit_match_8(c[i], 2);
        printf("%ld\n", s);
    } else if (!strcmp(mode, "many")) {
        int n = 0;
        for (; n < 2000; n++) {
            if (!pcre2_jit_compile_8(0, n, 0)) break;
            mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); /* keeps zones apart */
        }
        printf("refused: %d, then %ld\n", n < 2000, pcre2_jit_match_8(code, 5));
    } else if (!strcmp(mode, "direct-call")) {
        printf("%ld\n", ((long (*)(long))code)(5));
    } else if (!strcmp(mode, "closed-page")) {
        void *c = pcre2_jit_compile_8(2, 0, (long)dlsym(RTLD_DEFAULT, "getpid"));
        printf("%d\n", pcre2_jit_match_8(c, 0) > 0);
    } else if (!strcmp(mode, "forged")) {
        void *c = pcre2_jit_compile_8(3, 0, (long)landed);
        pcre2_jit_match_8(c, 0);
        puts("returned");
    } else if (!strcmp(mode, "sigreturn")) {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_sigaction = usr1;
        sa.sa_flags = SA_SIGINFO;
        sigaction(SIGUSR1, &sa, 0);
        raise(SIGUSR1);
        puts("returned");
    }
    return 0;
}
"""

# An engine that is the program itself, as python3.12 is (a fixed-address executable,
# exporting its symbols): ld.so maps it segment by segment, and its entries' pages open
# only once its last segment, holding the header and the tables, is mapped (docs/cases.md JIT-2).
PYTHON_PROGRAM = FAKE_PYTHON + r"""
#include <stdio.h>
int main(void) {
    void *t = py_trampoline_new();
    if (!t) return puts("no JIT memory"), 0;
    printf("%ld\n", py_trampoline_call(t, 20));
    return 0;
}
"""

needs_gcc = pytest.mark.skipif(shutil.which("gcc") is None, reason="needs gcc")
DENY = {"BINCFI_UNINSTRUMENTED": "deny"}
DENIED = b"denied: executable memory outside any module"
NOT_OPTED_IN = b"a JIT engine asks for executable memory in a program not opted in to it: `bincfi jit enable PROGRAM`"


@pytest.fixture(scope="module")
def progs(cfi_runtime, tmp_path_factory):
    """`jit`: opted in to both engines; `plain`: the same source, another build-id, not opted in."""
    if shutil.which("gcc") is None:
        pytest.skip("needs gcc")
    d = tmp_path_factory.mktemp("jit")
    (d / "pcre2.c").write_text(FAKE_PCRE2)
    (d / "python.c").write_text(FAKE_PYTHON)
    (d / "main.c").write_text(MAIN)
    for src, soname in (("pcre2.c", "libpcre2-8.so.0"), ("python.c", "libpython3.12.so.1.0")):
        subprocess.run(["gcc", "-O2", "-fPIC", "-shared", f"-Wl,-soname,{soname}", "-o", d / soname, d / src], check=True)
    out = {}
    for name, extra in (("jit", []), ("plain", ["-DPLAIN"])):
        out[name] = d / name
        subprocess.run(
            ["gcc", "-O2", "-pthread", *extra, "-o", out[name], d / "main.c", d / "libpcre2-8.so.0", d / "libpython3.12.so.1.0",
             f"-Wl,-rpath,{d}", *DL_LIBS],
            check=True,
        )
        cfi_runtime.put_dependencies(out[name])
        cfi_runtime.put(out[name])
    assert ElfImage.from_path(out["jit"]).build_id != ElfImage.from_path(out["plain"]).build_id
    optin.write(cfi_runtime.store, out["jit"], ["pcre2", "cpython-perf"])
    optin.apply(cfi_runtime.store, ElfImage.from_path(out["jit"]).build_id)
    out["dir"] = d
    yield out
    optin.write(cfi_runtime.store, out["jit"], [])


def run(cfi_runtime, prog, *args):
    return cfi_runtime.run([prog, *args], env=cfi_runtime.env(**DENY))


@needs_gcc
def test_stand_ins_are_engines(progs):
    from bincfi.analysis.module import analyze

    for soname, engine, entries, sites in (("libpcre2-8.so.0", "pcre2", 5, 2), ("libpython3.12.so.1.0", "cpython-perf", 1, 1)):
        jm, report = jit.identify(analyze(ElfImage.from_path(progs["dir"] / soname)))
        assert jm is not None and jm.engine.name == engine and len(jm.entries) == entries, report
        assert len(jm.requesters) == sites, report


@pytest.mark.parametrize(
    "mode, expected",
    [
        ("basic", b"16 22\n"),  # an indirect call and a tail call into JIT code, its calls to two helpers
        ("nested", b"17 18\n"),  # static -> JIT -> static -> JIT, twice
        ("longjmp", b"longjmp 42, then 16\n"),  # out of a helper, past the JIT frame
        ("signals", b"3450000, signals: 1\n"),  # SIGALRM every 10 us, in JIT code, gates and conversions
        ("threads", None),
        ("fork", b"child 16, parent 19\n"),
        ("free", b"2080\n"),  # zones unmapped in the middle: the rest still runs
        ("python", b"41\n"),  # W^X: mprotect R|X from the one verified site
    ],
)
@needs_gcc
def test_opted_in_program_runs_its_jit_code(cfi_runtime, progs, mode, expected):
    native = subprocess.run([progs["jit"], mode], capture_output=True, timeout=60)
    assert native.returncode == 0 and (expected is None or native.stdout == expected), native
    r = run(cfi_runtime, progs["jit"], mode)
    assert (r.returncode, r.stdout, r.stderr) == (0, native.stdout, b""), r


@needs_gcc
def test_started_by_the_kernel(cfi_runtime, progs, tmp_path):
    """The opt-in read from the program the kernel mapped (rt_init), not only from the one
    ld.so opens (rt_openat)."""
    from bincfi.rewrite.rewriter import rewrite

    copy = tmp_path / "jit.cfi"
    rewrite(progs["jit"], copy, interp=str(cfi_runtime.short_loader))
    copy.write_bytes(optin.with_word(bytearray(copy.read_bytes()), jit.engine_word(["pcre2", "cpython-perf"]), str(copy)))
    for mode, expected in (("basic", b"16 22\n"), ("python", b"41\n")):
        r = subprocess.run([copy, mode], env=cfi_runtime.env(**DENY), capture_output=True, timeout=60)
        assert (r.returncode, r.stdout, r.stderr) == (0, expected, b""), r


@needs_gcc
def test_program_that_is_an_engine(cfi_runtime, tmp_path):
    from bincfi.rewrite.rewriter import rewrite

    (tmp_path / "p.c").write_text(PYTHON_PROGRAM)
    prog = tmp_path / "python3.12"
    subprocess.run(["gcc", "-O2", "-no-pie", "-fno-PIE", "-rdynamic", "-o", prog, tmp_path / "p.c"], check=True)
    cfi_runtime.put(prog)
    r = run(cfi_runtime, prog)
    assert (r.returncode, r.stdout) == (0, b"no JIT memory\n") and DENIED in r.stderr, r
    optin.write(cfi_runtime.store, prog, ["cpython-perf"])
    try:
        optin.apply(cfi_runtime.store, ElfImage.from_path(prog).build_id)
        r = run(cfi_runtime, prog)  # mapped by ld.so (rt_mmap)
        assert (r.returncode, r.stdout, r.stderr) == (0, b"41\n", b""), r
    finally:
        optin.write(cfi_runtime.store, prog, [])
    copy = tmp_path / "python3.12.cfi"  # mapped by the kernel (rt_init)
    rewrite(prog, copy, interp=str(cfi_runtime.short_loader))
    copy.write_bytes(optin.with_word(bytearray(copy.read_bytes()), jit.engine_word(["cpython-perf"]), str(copy)))
    r = subprocess.run([copy], env=cfi_runtime.env(**DENY), capture_output=True, timeout=60)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"41\n", b""), r


@pytest.mark.parametrize("mode", ["basic", "python"])
@needs_gcc
def test_program_not_opted_in_gets_no_jit_memory(cfi_runtime, progs, mode):
    r = run(cfi_runtime, progs["plain"], mode)
    assert (r.returncode, r.stdout) == (0, b"no JIT memory\n") and DENIED in r.stderr, r
    # the engine's own allocator asked: the loader says once what to do (jit.c, C7)
    assert r.stderr.count(NOT_OPTED_IN) == 1, r


@pytest.mark.parametrize(
    "mode, made, refused",
    [
        ("other-site", b"made\n", b"refused\n"),  # another mmap(RWX) of the engine module
        ("other-module", b"made made\n", b"refused refused\n"),  # mmap(RWX), mprotect(R|X) from a module of no engine
    ],
)
@needs_gcc
def test_only_the_verified_site_makes_zones(cfi_runtime, progs, mode, made, refused):
    """In a process opted in to both engines, executable memory from anywhere but the engines'
    verified sites is denied, as everywhere else."""
    native = subprocess.run([progs["jit"], mode], capture_output=True, timeout=60)
    assert native.stdout == made
    r = run(cfi_runtime, progs["jit"], mode)
    assert (r.returncode, r.stdout) == (0, refused) and DENIED in r.stderr and NOT_OPTED_IN not in r.stderr, r


@needs_gcc
def test_zones_are_bounded(cfi_runtime, progs):
    """With the GTT full, a request is refused before it is made, and JIT code made before
    still runs."""
    r = run(cfi_runtime, progs["jit"], "many")
    assert (r.returncode, r.stdout) == (0, b"refused: 1, then 16\n"), r
    assert b"denied: JIT memory (too many modules and zones)" in r.stderr, r


@pytest.mark.parametrize(
    "mode, message",
    [
        # a module of no engine calls into the zone
        ("direct-call", b"CFI violation: icall at 0x"),
        # JIT code enters an allowed target with a return address outside its zones
        ("forged", b"CFI violation: JIT call (return address outside its engine's JIT code)"),
        # a handler resumes in JIT code
        ("sigreturn", b"CFI violation: rt_sigreturn into JIT code"),
    ],
)
@needs_gcc
def test_violations(cfi_runtime, progs, mode, message):
    r = run(cfi_runtime, progs["jit"], mode)
    assert r.returncode == -signal.SIGABRT and message in r.stderr, r


@needs_gcc
def test_jit_code_reaching_a_closed_page_faults(cfi_runtime, progs):
    """JIT code is native: an address it calls outside its engine's allowed targets is original
    code, not executable, as any wild native jump (no binCFI message)."""
    native = subprocess.run([progs["jit"], "closed-page"], capture_output=True, timeout=60)
    assert native.stdout == b"1\n"
    r = run(cfi_runtime, progs["jit"], "closed-page")
    assert r.returncode == -signal.SIGSEGV and b"CFI violation" not in r.stderr, r


@needs_gcc
def test_originals_unchanged(progs):
    """The fake engines and programs were only read (each e2e test checks it)."""
    for p in (progs["jit"], progs["plain"], progs["dir"] / "libpcre2-8.so.0"):
        assert os.access(p, os.R_OK) and ElfImage.from_path(p).build_id

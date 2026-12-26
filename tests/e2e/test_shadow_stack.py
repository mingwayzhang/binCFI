# SPDX-License-Identifier: BSD-2-Clause
"""M5d: the shadow stack, whole process in deny mode (docs/design.md, M5d). shadow_stack.cc
runs control flow that leaves frames without returning through them (longjmp, signals,
exceptions, contexts and coroutines, threads, vfork, cancellation, deep recursion). It must
behave as the original, every switch followed (a loader rewritten with `--debug-options`
reports any it does not follow under BINCFI_DEBUG_SS), and a return address overwritten
with another valid return site must be a violation after every section: there is no table
fallback."""

from __future__ import annotations

import shutil
import resource
import signal
import subprocess
import time
from pathlib import Path

import pytest
from tests.system import system_lib, system_prog

from tests.conftest import SYSTEM_LOADER

SOURCE = Path(__file__).with_name("shadow_stack.cc")
LIBS = [
    system_lib("libm.so.6"),
    system_lib("libgcc_s.so.1"),
    system_lib("libstdc++.so.6"),
    system_prog("true"),  # posix_spawn's child (/bin/true), followed
]
VIOLATION = b"CFI violation: ret (return address changed; shadow stack)"
OTHER_SITE = b"reached the other return site\n"
SECTIONS = [
    "longjmp", "siglongjmp", "throw", "time", "setcontext", "swapcontext", "signals", "threads",
    "processes", "deep", "xlongjmp", "migrate", "throw2", "cancel", "fibers", "fibermaps",
]  # fmt: skip
DEBUG_BANNER = b"binCFI: debug options: shadow stack events reported\n"

pytestmark = pytest.mark.skipif(shutil.which("g++") is None, reason="needs g++")


class Runner:
    def __init__(self, rt, debug_loader: Path, program: Path):
        self.rt, self.debug_loader, self.program = rt, debug_loader, program

    def original(self, *args: str):
        return subprocess.run([self.program, *args], capture_output=True, timeout=120)

    def run(self, *args: str, debug: bool = False, **env: str):
        e = self.rt.env(**{"BINCFI_UNINSTRUMENTED": "deny", **env})
        loader = self.debug_loader if debug else self.rt.loader
        if debug:
            e.setdefault("BINCFI_DEBUG_SS", "1")
        return subprocess.run([loader, self.program, *args], env=e, capture_output=True, timeout=120)


@pytest.fixture(scope="module")
def ss(cfi_runtime, tmp_path_factory) -> Runner:
    from bincfi.rewrite.rewriter import rewrite

    for lib in LIBS:
        if not lib.exists():
            pytest.skip(f"{lib} not installed")
        cfi_runtime.put(lib)
    d = tmp_path_factory.mktemp("shadow-stack")
    debug_loader = d / "ld.so.debug"
    rewrite(SYSTEM_LOADER, debug_loader, debug_options=True)
    program = d / "shadow_stack"
    subprocess.run(["g++", "-O1", "-fno-omit-frame-pointer", "-pthread", "-o", program, SOURCE], check=True)
    cfi_runtime.put(program)
    return Runner(cfi_runtime, debug_loader, program)


def threads_report(pid: int) -> str:
    """Each thread of a process that did not finish: its state, signal masks, and the system call
    and user address it is at (/proc/PID/task/TID/syscall), with the mapping that address is in."""
    proc = Path(f"/proc/{pid}")
    try:
        maps = [line.split() for line in (proc / "maps").read_text().splitlines()]
    except OSError as e:
        return f"no /proc/{pid}: {e}"

    def where(addr: int) -> str:
        for m in maps:
            lo, hi = (int(x, 16) for x in m[0].split("-"))
            if lo <= addr < hi:
                return f"{m[5] if len(m) > 5 else '[anon]'}+{addr - lo + int(m[2], 16):#x}"
        return "unmapped"

    out = []
    for sample in range(3):
        for t in sorted((proc / "task").iterdir(), key=lambda p: int(p.name)):
            def read(name: str) -> str:
                try:
                    return (t / name).read_text()
                except OSError as e:
                    return f"({e.strerror})"

            status = dict(line.split(":\t", 1) for line in read("status").splitlines() if ":\t" in line)
            sc, wchan = read("syscall").split(), read("wchan")
            pc = f" at {where(int(sc[-1], 16))}" if len(sc) > 2 and sc[-1].startswith("0x") else ""
            out.append(f"[{sample}] tid {t.name} {status.get('State', '?')} blocked {status.get('SigBlk', '?')} "
                       f"pending {status.get('SigPnd', '?')}/{status.get('ShdPnd', '?')} syscall {' '.join(sc[:1])}{pc} wchan {wchan}")
        time.sleep(0.2)
    return "\n".join(out)


def run_protected(ss, prog: Path, timeout: int = 60, **kw) -> subprocess.CompletedProcess:
    """`prog` whole process in deny mode; on a timeout, the test fails with threads_report."""
    p = subprocess.Popen([ss.rt.loader, prog], env=ss.rt.env(BINCFI_UNINSTRUMENTED="deny"),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        report = threads_report(p.pid)
        p.kill()
        out, err = p.communicate()
        pytest.fail(f"{prog.name} did not finish in {timeout} s; stdout {out!r}, stderr {err!r}\n{report}")
    return subprocess.CompletedProcess(p.args, p.returncode, out, err)


@pytest.mark.parametrize("debug", [False, True], ids=["production", "debug"])
def test_behaves_as_the_original(ss, debug):
    expected = ss.original("all")
    assert expected.returncode == 0 and b"threads: " not in expected.stdout, expected
    r = ss.run("all", debug=debug)
    assert (r.returncode, r.stdout) == (0, expected.stdout), r
    # Every switch is followed: the debug loader reports none (its banner once per process:
    # posix_spawn's children are followed through it too).
    assert set(r.stderr.splitlines(keepends=True)) <= ({DEBUG_BANNER} if debug else set()), r


@pytest.mark.parametrize("section", SECTIONS)
def test_overwritten_return_address(ss, section):
    # The return address is replaced by a valid return site: natively it is reached; under
    # binCFI the shadow stack's entry for outer() says otherwise, whatever ran in the frame.
    assert ss.original(section, "attack").stdout.endswith(OTHER_SITE)
    r = ss.run(section, "attack")
    assert r.returncode == -signal.SIGABRT and VIOLATION in r.stderr, r


@pytest.mark.parametrize("what", ["pivot", "pivotbad", "forged", "inuse"])
def test_stack_pivot(ss, what):
    # The return after a pivot finds pivot()'s own entry on top of the shadow stack: a
    # violation, even to a valid return site (M5d D7; M5c checked it by table). `forged`: a
    # coroutine switch (t_jump, followed: docs/cases.md SS-14) to a context no switch left
    # starts an empty shadow stack, and the return made there is a violation; natively it
    # reaches the other return site. `inuse`: the same, forged at the first stack pointer of
    # a coroutine running on another thread, whose region the switch does not get (the debug
    # loader says so).
    if what in ("forged", "inuse"):
        assert ss.original(what).stdout.endswith(OTHER_SITE)
    r = ss.run(what)
    assert r.returncode == -signal.SIGABRT and VIOLATION in r.stderr, r
    if what == "inuse":
        r = ss.run(what, debug=True)
        assert r.returncode == -signal.SIGABRT and VIOLATION in r.stderr, r
        assert b"shadow stack: stack switch to a stack in use: a new region for " in r.stderr, r


def test_fibers_under_unlimited_stack(ss):
    # `ulimit -s unlimited` under an address-space limit (as SS-13's test below): a coroutine's
    # region is at most 8 MiB (docs/cases.md SS-14), where the main thread's is 2 GiB (4 with
    # its twin), so 64 coroutines fit in 7 GiB; at a thread's size, not one would.
    if resource.getrlimit(resource.RLIMIT_STACK)[1] != resource.RLIM_INFINITY:
        pytest.skip("the hard RLIMIT_STACK is not unlimited")

    def limits():
        resource.setrlimit(resource.RLIMIT_STACK, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
        resource.setrlimit(resource.RLIMIT_AS, (7 << 30, 7 << 30))

    native = subprocess.run([ss.program, "fibermaps"], capture_output=True, timeout=60, preexec_fn=limits)
    assert native.returncode == 0 and native.stdout.startswith(b"fibermaps 3\n"), native
    r = subprocess.run(
        [ss.rt.loader, ss.program, "fibermaps"], env=ss.rt.env(BINCFI_UNINSTRUMENTED="deny"),
        capture_output=True, timeout=60, preexec_fn=limits)
    assert (r.returncode, r.stdout, r.stderr) == (0, native.stdout, b""), r


def test_production_loader_ignores_the_debug_options(ss):
    r = ss.run("longjmp", BINCFI_DEBUG_SS="1")
    assert r.returncode == 0 and r.stderr == b"", r


def test_program_sets_gs(ss):
    # ARCH_SET_GS is refused (EPERM) with a warning; the program goes on (threads,
    # exceptions, longjmp after it), and the shadow stack still sees the attack.
    expected = ss.original("setgs")
    assert expected.returncode == 0 and expected.stdout.startswith(b"arch_prctl(ARCH_SET_GS): ok\n"), expected
    r = ss.run("setgs")
    want = expected.stdout.replace(b": ok\n", b": Operation not permitted\n", 1)
    assert (r.returncode, r.stdout) == (0, want), r
    assert r.stderr == b"binCFI: WARNING: arch_prctl(ARCH_SET_GS) refused (EPERM): %gs holds the shadow stack\n", r
    r = ss.run("setgs", BINCFI_UNINSTRUMENTED="quiet")
    assert (r.returncode, r.stdout, r.stderr) == (0, want, b""), r
    r = ss.run("setgs", "attack")
    assert r.returncode == -signal.SIGABRT and VIOLATION in r.stderr, r


GS_WRITER = r"""
#include <stdio.h>
void set_gs(unsigned long v);
__asm__(".text\n.globl set_gs\nset_gs: wrgsbase %rdi\n ret\n");
int main(int argc, char **argv) {
    if (argc > 5) set_gs(0);
    puts("ok");
    return 0;
}
"""


def test_module_that_writes_gs_is_refused(tmp_path):
    # %gs holds every thread's shadow stack header (M5d D7): a module with wrgsbase (or a %gs
    # load) is refused at rewrite time.
    from bincfi.rewrite.emit import RewriteError
    from bincfi.rewrite.rewriter import rewrite

    (tmp_path / "gs.c").write_text(GS_WRITER)
    prog = tmp_path / "gs"
    subprocess.run(["gcc", "-O1", "-o", prog, tmp_path / "gs.c"], check=True)
    with pytest.raises(RewriteError, match="writes %gs"):
        rewrite(prog, tmp_path / "gs.cfi")


CANCEL_C = r"""
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
static volatile long cleaned;
static void cleanup(void *arg) { cleaned += (long)arg; }
static void *body(void *arg) {
    pthread_cleanup_push(cleanup, (void *)1);
    pthread_cleanup_push(cleanup, (void *)10);
    pthread_cleanup_push_defer_np(cleanup, (void *)100);  /* canceltype over +0x58's low half */
    for (;;) pause();
    pthread_cleanup_pop_restore_np(0);
    pthread_cleanup_pop(0);
    pthread_cleanup_pop(0);
    return arg;
}
static long depth(int n) { return n ? depth(n - 1) + 1 : 0; }
int main(void) {
    long c = 0;
    for (int i = 0; i < 50; i++) {
        pthread_t t;
        pthread_create(&t, 0, body, 0);
        usleep(200);
        pthread_cancel(t);
        void *r;
        pthread_join(t, &r);
        c += r == PTHREAD_CANCELED;
    }
    printf("%ld %ld %ld\n", c, cleaned, depth(100));
    return 0;
}
"""


def test_cancellation_with_c_cleanup_buffers(ss, tmp_path):
    # M5d P12, docs/cases.md SS-5: C's pthread_cleanup_push (no -fexceptions) puts a jmp_buf
    # in the cleanup buffer; cancellation longjmps to it (glibc 2.34 and later through
    # __longjmp_cancel, before through longjmp's address). The defer_np variant stores
    # canceltype over the low half of the saved SSP: no shadow stack address, no switch.
    # The cleanups run and the thread exits.
    (tmp_path / "cancel.c").write_text(CANCEL_C)
    prog = tmp_path / "cancel"
    subprocess.run(["gcc", "-O1", "-fno-exceptions", "-pthread", "-o", prog, tmp_path / "cancel.c"], check=True)
    expected = subprocess.run([prog], capture_output=True, timeout=60)
    assert expected.stdout == b"50 5550 100\n", expected
    ss.rt.put(prog)
    r = subprocess.run([ss.debug_loader, prog], env=ss.rt.env(BINCFI_UNINSTRUMENTED="deny", BINCFI_DEBUG_SS="1"),
                       capture_output=True, timeout=60)  # fmt: skip
    assert (r.returncode, r.stdout) == (0, expected.stdout), r
    assert set(r.stderr.splitlines(keepends=True)) <= {DEBUG_BANNER}, r


NEW_THREAD_SIGNAL_C = r"""
#define _GNU_SOURCE
#include <linux/futex.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>
static volatile int entered, go;
static void on_usr1(int s) { (void)s; entered = 1; while (!go) sched_yield(); }
static int body(void *arg) { while (!entered) sched_yield(); return (int)(long)arg; }  /* exit after the handler */
__attribute__((noinline)) static void wait_entered(void) { while (!entered) sched_yield(); }
int main(void) {
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(sched_getcpu(), &one);
    sched_setaffinity(0, sizeof one, &one);  /* the thread starts after the signal is sent */
    signal(SIGUSR1, on_usr1);
    for (int i = 0; i < 20; i++) {
        entered = go = 0;
        char *stack = malloc(1 << 16);
        pid_t tid = 0;
        volatile pid_t alive = 1;  /* cleared at the thread's exit (CLONE_CHILD_CLEARTID) */
        int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM |
                    CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
        if (clone(body, stack + (1 << 16), flags, 0, &tid, 0, &alive) < 0) return 1;
        syscall(SYS_tgkill, getpid(), tid, SIGUSR1);
        wait_entered();  /* returns while the thread's handler runs */
        go = 1;
        for (pid_t v; (v = alive);) syscall(SYS_futex, &alive, FUTEX_WAIT, v, 0, 0, 0);
        free(stack);
    }
    puts("ok");
    return 0;
}
"""


def test_signal_to_a_new_thread(ss, tmp_path):
    # docs/cases.md SS-11: a thread starts with its parent's %gs base, and gets its own header
    # only in its first code (rt.c rt_clone_child). A signal it took before would build its
    # frame on the parent's shadow stack, and the parent's next return would find the frame's
    # entry on top. glibc's clone() blocks no signal (pthread_create does from glibc 2.32 on):
    # the thread is signalled as soon as clone returns, before it runs, and the parent returns
    # from a function while the thread's handler runs. The thread exits only after its handler
    # ran: one scheduled before the parent's tgkill would otherwise be gone by then (seen on
    # CI's AMD runners), and the parent would wait for the handler forever.
    (tmp_path / "newthread.c").write_text(NEW_THREAD_SIGNAL_C)
    prog = tmp_path / "newthread"
    subprocess.run(["gcc", "-O1", "-o", prog, tmp_path / "newthread.c"], check=True)
    assert subprocess.run([prog], capture_output=True, timeout=60).stdout == b"ok\n"
    ss.rt.put(prog)
    r = run_protected(ss, prog)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"ok\n", b""), r


VFORK_IN_HANDLER_C = r"""
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
static void on_usr1(int s) {
    (void)s;
    pid_t p = vfork();
    if (p == 0) _exit(0);
    waitpid(p, 0, 0);
}
int main(void) {
    signal(SIGUSR1, on_usr1);
    for (int i = 0; i < 20; i++) {
        pid_t p = vfork();
        if (p == 0) {
            kill(getppid(), SIGUSR1);  /* delivered as the parent's vfork returns */
            _exit(0);
        }
        waitpid(p, 0, 0);
    }
    puts("ok");
    return 0;
}
"""


def test_vfork_in_a_handler_at_vfork_return(ss, tmp_path):
    # docs/cases.md SS-12: the parent of a vfork gets its SSP back from the header's SAVED
    # after the system call (the child moved it). A signal pending when vfork returns runs
    # its handler first; a vfork (or fork) in the handler saves over SAVED, unless the signal
    # frame keeps it.
    (tmp_path / "vforksig.c").write_text(VFORK_IN_HANDLER_C)
    prog = tmp_path / "vforksig"
    subprocess.run(["gcc", "-O1", "-o", prog, tmp_path / "vforksig.c"], check=True)
    assert subprocess.run([prog], capture_output=True, timeout=60).stdout == b"ok\n"
    ss.rt.put(prog)
    r = run_protected(ss, prog)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"ok\n", b""), r


ALTSTACK_TIMER_C = r"""
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
static volatile sig_atomic_t hits;
__attribute__((noinline)) static void inner(void) { hits++; __asm__ volatile("" ::: "memory"); }
__attribute__((noinline)) static void outer(void) { inner(); __asm__ volatile("" ::: "memory"); }
static void on_alrm(int s) { (void)s; outer(); }
__attribute__((noinline)) static long f3(long x) { __asm__ volatile("" ::: "memory"); return x + 1; }
__attribute__((noinline)) static long f2(long x) { return f3(x) * 3; }
__attribute__((noinline)) static long f1(long x) { return f2(x) - 1; }
int main(void) {
    stack_t ss = {0};
    ss.ss_size = 1 << 16;
    ss.ss_sp = malloc(ss.ss_size);
    sigaltstack(&ss, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alrm;
    sa.sa_flags = SA_ONSTACK | SA_RESTART;
    sigaction(SIGALRM, &sa, 0);
    struct itimerval it = {{0, 10}, {0, 10}};
    setitimer(ITIMER_REAL, &it, 0);
    long acc = 0;
    time_t end = time(0) + 10;
    while (hits < 20000 && time(0) < end)
        for (int i = 0; i < 10000; i++) acc += f1(i);
    struct itimerval off = {{0, 0}, {0, 0}};
    setitimer(ITIMER_REAL, &off, 0);
    puts(hits >= 20000 && acc ? "ok" : "too few signals");
    return 0;
}
"""


def test_timer_signals_on_an_alternate_stack(ss, tmp_path):
    # Asynchronous signals land at any instruction, the call stub's push and the return check
    # included, and their handlers run on an alternate stack (SA_ONSTACK: CPython's
    # faulthandler, sampling profilers, crash reporters). The shadow stack pairs entries by
    # order, whatever stack the frames are on: the trampoline's sigframe token and restorer
    # entry go on top, and rt_sigreturn takes them off. 20,000 signals, during short calls.
    (tmp_path / "altstack.c").write_text(ALTSTACK_TIMER_C)
    prog = tmp_path / "altstack"
    subprocess.run(["gcc", "-O2", "-o", prog, tmp_path / "altstack.c"], check=True)
    assert subprocess.run([prog], capture_output=True, timeout=60).stdout == b"ok\n"
    ss.rt.put(prog)
    r = run_protected(ss, prog)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"ok\n", b""), r


THREADS_C = r"""
#include <pthread.h>
#include <stdio.h>
static void *work(void *a) {
    volatile long s = (long)a;
    for (long i = 0; i < 100000; i++) s += i;
    return 0;
}
int main(void) {
    puts("main");
    fflush(stdout);
    pthread_t t[16];
    for (long i = 0; i < 16; i++)
        if (pthread_create(&t[i], 0, work, (void *)i)) { puts("pthread_create failed"); return 1; }
    for (int i = 0; i < 16; i++) pthread_join(t[i], 0);
    puts("threads");
    return 0;
}
"""


def test_threads_under_an_address_space_limit(ss, tmp_path):
    # docs/cases.md SS-13: `ulimit -s unlimited` with an address-space limit. A shadow stack is
    # at most 2 GiB (4 GiB with its twin, as much address space as a CET shadow stack), and a
    # thread glibc makes with clone3 (2.34 and later) gets one as large as its stack, as the
    # kernel sizes a CET thread's. Before, the main thread alone reserved 8 GiB, and every
    # thread 8 GiB more. glibc before 2.34 makes threads with clone, which passes no size: the
    # kernel sizes such a CET thread's shadow stack from RLIMIT_STACK, and so does binCFI, so
    # there the first thread exceeds the limit.
    import os
    import resource

    if resource.getrlimit(resource.RLIMIT_STACK)[1] != resource.RLIM_INFINITY:
        pytest.skip("the hard RLIMIT_STACK is not unlimited")
    (tmp_path / "threads.c").write_text(THREADS_C)
    prog = tmp_path / "threads"
    subprocess.run(["gcc", "-O1", "-pthread", "-o", prog, tmp_path / "threads.c"], check=True)

    def limits():
        resource.setrlimit(resource.RLIMIT_STACK, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
        resource.setrlimit(resource.RLIMIT_AS, (7 << 30, 7 << 30))

    native = subprocess.run([prog], capture_output=True, timeout=60, preexec_fn=limits)
    assert (native.returncode, native.stdout) == (0, b"main\nthreads\n"), native
    ss.rt.put(prog)
    ss.rt.put_dependencies(prog)
    r = run_protected(ss, prog, preexec_fn=limits)
    glibc = tuple(int(x) for x in os.confstr("CS_GNU_LIBC_VERSION").split()[1].split(".")[:2])
    if glibc >= (2, 34):
        assert (r.returncode, r.stdout, r.stderr) == (0, b"main\nthreads\n", b""), r
    else:
        # each thread maps its own shadow stack; the first that cannot ends the process, and a
        # thread main started meanwhile may report the same before it ends
        lines = set(r.stderr.splitlines())
        assert (r.returncode, r.stdout, lines) == (127, b"main\n", {b"binCFI: cannot map a shadow stack for a thread"}), r

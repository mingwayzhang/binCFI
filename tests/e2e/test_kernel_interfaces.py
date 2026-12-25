# SPDX-License-Identifier: BSD-2-Clause
"""Code addresses between a process and the kernel (docs/syscalls.md §0, cases A1-A12 and
B1-B6), whole process in deny mode, against the original where the outcome is the same.

The kernel jumps only into binCFI code; an original code address given to the kernel is
checked as a code pointer; an address the kernel hands back is never trusted as a target;
what binCFI cannot follow fails closed. Each case names its row of the table in §0.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
from pathlib import Path

import pytest
from tests.system import DL_LIBS, system_lib

needs_compilers = pytest.mark.skipif(shutil.which("g++") is None, reason="needs g++")

KERNEL_MAIN = r"""
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <execinfo.h>
#include <pthread.h>
#include <sched.h>
#include <elf.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/auxv.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/shm.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

extern "C" char _start[];
static volatile int *volatile null_ptr = nullptr;

/* B1: backtrace() from a SIGPROF handler, every 100 us, while the program calls through
   PLTs, function pointers (call stubs, lookup routines) and the vDSO: each backtrace goes
   through the interrupted frame, wherever it is, up to _start. */
enum { MAXS = 4000, DEPTH = 64 };
static void *frames[MAXS][DEPTH];
static int depth[MAXS];
static volatile int nsamp;
static void on_prof(int) {
    int i = nsamp;
    if (i < MAXS) {
        depth[i] = backtrace(frames[i], DEPTH);
        nsamp = i + 1;
    }
}
static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
extern "C" __attribute__((noinline)) long work(int round) {
    int v[64];
    for (int i = 0; i < 64; i++) v[i] = (i * 7919 + round) % 101;
    qsort(v, 64, sizeof v[0], cmp);
    char buf[64];
    snprintf(buf, sizeof buf, "%d %ld", v[3], (long)time(nullptr));
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    void *p = malloc(100 + round % 200);
    free(p);
    return (long)strlen(buf) + ts.tv_nsec % 2;
}
/* libgcc 12 and later find FDEs only through _dl_find_object (glibc 2.35 and later): it must
   find the loader's code, which under binCFI is its copy's binCFI segment, above the end of
   rtld's link map (docs/cases.md LDR-19). The loader is the file holding _r_debug. */
static int loader_code_found() {
#ifdef DLFO_STRUCT_HAS_EH_DBASE
    unsigned long rd = (unsigned long)dlsym(RTLD_DEFAULT, "_r_debug"), lo, hi, code = 0;   /* a pc inside */
    char line[512], path[256] = "", p[256], perm[8];
    FILE *m = fopen("/proc/self/maps", "r");
    for (int pass = 0; pass < 2; pass++, rewind(m))
        while (fgets(line, sizeof line, m))
            if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %255s", &lo, &hi, perm, p) == 4) {
                if (pass == 0 && rd >= lo && rd < hi) strcpy(path, p);
                if (pass == 1 && perm[2] == 'x' && !strcmp(p, path)) code = lo + (hi - lo) / 2;
            }
    fclose(m);
    struct dl_find_object fo;
    return code && _dl_find_object((void *)code, &fo) == 0 && fo.dlfo_eh_frame != nullptr;
#else
    return 1;   /* libgcc searches with dl_iterate_phdr, which reads the program headers */
#endif
}

static int profile() {
    void *warm[4];
    backtrace(warm, 4);   /* loads libgcc_s outside the handler */
    signal(SIGPROF, on_prof);
    struct itimerval it = {{0, 100}, {0, 100}};
    setitimer(ITIMER_PROF, &it, nullptr);
    long sum = 0;
    time_t t0 = time(nullptr);
    for (int r = 0; nsamp < 1000 && time(nullptr) - t0 < 20; r++) sum += work(r);
    struct itimerval off = {};
    setitimer(ITIMER_PROF, &off, nullptr);
    int bad = 0;
    for (int i = 0; i < nsamp; i++) {
        void *last = frames[i][depth[i] - 1];
        if (depth[i] == DEPTH || last < (void *)_start || last >= (void *)(_start + 64)) {
            if (bad++ < 5) fprintf(stderr, "sample %d: %d frames, last %p (_start %p)\n", i, depth[i], last, (void *)_start);
        }
    }
    printf("profile: %d samples, every backtrace reaches _start: %d\n", nsamp >= 1000 ? 1000 : nsamp, bad == 0);
    printf("loader code found: %d\n", loader_code_found());
    return sum == 42;   /* never: keeps the work */
}

/* B2: si_addr of SIGFPE is the faulting instruction, the frame's RIP (both translated under
   binCFI); a handler resumes past the 2-byte `idiv %ecx`: a translated address the kernel did
   not save, which binCFI refuses (M5d D3, SROP). */
static int fpe_ok;
static void on_fpe(int, siginfo_t *si, void *ctx) {
    greg_t *rip = &((ucontext_t *)ctx)->uc_mcontext.gregs[REG_RIP];
    fpe_ok = si->si_addr == (void *)*rip;
    *rip += 2;
}
static int fpe() {
    struct sigaction sa = {};
    sa.sa_sigaction = on_fpe;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGFPE, &sa, nullptr);
    int x = 7;
    __asm__ volatile("cltd\n\t.byte 0xf7, 0xf9" : "+a"(x) : "c"(0) : "rdx", "cc");   /* idiv %ecx */
    printf("fpe: si_addr is the frame's rip: %d, resumed: %d\n", fpe_ok, x == 7);
    return 0;
}

/* A3: a handler that sets the frame's RIP to a function (an original code address, a CALL
   target) resumes there. */
extern "C" __attribute__((noinline, noreturn)) void landed() {
    write(1, "landed\n", 7);
    _exit(0);
}
static long resume_to;
static void on_segv_resume(int, siginfo_t *, void *ctx) {
    greg_t *g = ((ucontext_t *)ctx)->uc_mcontext.gregs;
    g[REG_RIP] = resume_to;
    g[REG_RSP] = (g[REG_RSP] & ~15L) - 8;   /* as at a function's entry */
}
static int resume(long offset) {
    struct sigaction sa = {};
    sa.sa_sigaction = on_segv_resume;
    sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
    sigaction(SIGSEGV, &sa, nullptr);
    resume_to = (long)landed + offset;
    return *null_ptr;
}

/* A2: a restorer that is no return target: the handler's return is a violation. */
extern "C" __attribute__((noinline)) void restorer_victim() { write(1, "never\n", 6); }
static void on_usr1(int) {}
static int forged_restorer() {
    struct { void (*handler)(int); unsigned long flags; void *restorer; unsigned long mask; } k = {};
    k.handler = on_usr1;
    k.flags = 0x04000000;   /* SA_RESTORER */
    k.restorer = (char *)restorer_victim + 1;
    if (syscall(SYS_rt_sigaction, SIGUSR1, &k, nullptr, 8)) return 2;
    raise(SIGUSR1);
    puts("returned");
    return 0;
}

/* A8: clone() with a child stack in the same address space. */
static volatile int clone_ran;
static int child_fn(void *) { clone_ran = 1; return 0; }
static int do_clone() {
    static char stack[1 << 16] __attribute__((aligned(16)));
    pid_t pid = clone(child_fn, stack + sizeof stack, CLONE_VM | SIGCHLD, nullptr);
    int st = 0;
    waitpid(pid, &st, 0);
    printf("clone child ran: %d, exit %d\n", clone_ran, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    return 0;
}

/* A12: the vsyscall page is no module: a call there is a violation (natively it depends on
   the kernel's vsyscall mode). */
static int vsyscall() {
    time_t (*vtime)(time_t *) = (time_t (*)(time_t *))0xffffffffff600400UL;
    printf("vsyscall: %ld\n", (long)(vtime(nullptr) > 0));
    return 0;
}

/* B5: a sleep stopped and continued (SIGSTOP, SIGCONT: no handler) restarts through
   restart_syscall (219), at the site's `syscall`: glibc's clock_nanosleep, and syscall(). */
static int restart() {
    pid_t me = getpid();
    pid_t kid = fork();
    if (kid == 0) {
        usleep(100000);
        kill(me, SIGSTOP);
        usleep(100000);
        kill(me, SIGCONT);
        usleep(150000);
        kill(me, SIGSTOP);
        usleep(100000);
        kill(me, SIGCONT);
        _exit(0);
    }
    struct timespec a, b, d = {0, 200000000};
    clock_gettime(CLOCK_MONOTONIC, &a);
    int r1 = clock_nanosleep(CLOCK_MONOTONIC, 0, &d, nullptr);
    long r2 = syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, &d, nullptr);
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    waitpid(kid, nullptr, 0);
    printf("restart: %d %ld, slept the full time: %d\n", r1, r2, ms >= 400);
    return 0;
}

/* A3a: threads cancelled while blocked in accept(), pthread_cond_wait() and nanosleep() run
   their destructors (cancellation unwinds through the signal frame). */
struct Guard {
    const char *name;
    ~Guard() { printf("%s destroyed\n", name); }
};
static int listen_fd;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static void *acceptor(void *) {
    Guard g{"acceptor guard"};
    accept(listen_fd, nullptr, nullptr);
    return nullptr;
}
struct Unlock {   /* a cancelled pthread_cond_wait() unwinds with the mutex held again */
    ~Unlock() { pthread_mutex_unlock(&mu); }
};
static void *waiter(void *) {
    Guard g{"waiter guard"};
    pthread_mutex_lock(&mu);
    Unlock u;
    for (;;) pthread_cond_wait(&cv, &mu);
    return nullptr;
}
static void *sleeper(void *) {
    Guard g{"sleeper guard"};
    struct timespec t = {60, 0};
    nanosleep(&t, nullptr);
    return nullptr;
}
static void unlock(void *) { pthread_mutex_unlock(&mu); }
static void *waiter_c(void *) {   /* C cleanup: the mutex is released on cancellation */
    pthread_mutex_lock(&mu);
    pthread_cleanup_push(unlock, nullptr);
    for (;;) pthread_cond_wait(&cv, &mu);
    pthread_cleanup_pop(1);
    return nullptr;
}
static int cancel() {
    listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un sa = {};
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path + 1, sizeof sa.sun_path - 1, "bincfi-%d", (int)getpid());   /* abstract */
    if (bind(listen_fd, (struct sockaddr *)&sa, sizeof sa) || listen(listen_fd, 1)) return 2;
    void *(*fns[])(void *) = {acceptor, waiter, sleeper, waiter_c};
    for (auto fn : fns) {
        pthread_t t;
        pthread_create(&t, nullptr, fn, nullptr);
        usleep(50000);
        pthread_cancel(t);
        void *r;
        pthread_join(t, &r);
        printf("cancelled: %d\n", r == PTHREAD_CANCELED);
    }
    printf("mutex free: %d\n", pthread_mutex_trylock(&mu) == 0);
    return 0;
}

/* A1: handler corners. SA_RESETHAND leaves SIG_DFL; nested signals (SA_NODEFER) run on the
   loader's trampoline one inside the other; a handler on an alternate stack of the minimum
   size plus 4 KiB; glibc's SIGSETXID (setgid in a multithreaded process). */
static int nest;
static void on_nested(int sig) {
    if (++nest < 50) raise(sig);
}
static volatile int on_alt;
static char *alt_lo, *alt_hi;
static void on_alt_stack(int) {
    char here;
    on_alt = &here >= alt_lo && &here < alt_hi;
}
static void *idle(void *) {
    pause();
    return nullptr;
}
static int handlers() {
    struct sigaction sa = {}, old;
    sa.sa_handler = on_usr1;
    sa.sa_flags = SA_RESETHAND;
    sigaction(SIGUSR2, &sa, nullptr);
    raise(SIGUSR2);
    sigaction(SIGUSR2, nullptr, &old);
    printf("reset to SIG_DFL: %d\n", old.sa_handler == SIG_DFL);
    sa.sa_handler = on_nested;
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGUSR1, &sa, nullptr);
    raise(SIGUSR1);
    printf("nested handlers: %d\n", nest);
    /* the kernel's minimum (AT_MINSIGSTKSZ: the CPU's signal frame), else MINSIGSTKSZ;
       glibc before 2.34 has no _SC_MINSIGSTKSZ */
    long size = (long)getauxval(51);
    if (size < MINSIGSTKSZ) size = MINSIGSTKSZ;
    size += 4096;
    stack_t ss = {};
    ss.ss_sp = alt_lo = (char *)malloc(size);
    alt_hi = alt_lo + size;
    ss.ss_size = size;
    sigaltstack(&ss, nullptr);
    sa.sa_handler = on_alt_stack;
    sa.sa_flags = SA_ONSTACK;
    sigaction(SIGUSR1, &sa, nullptr);
    raise(SIGUSR1);
    printf("on the alternate stack: %d\n", on_alt);
    pthread_t t[3];
    for (auto &x : t) pthread_create(&x, nullptr, idle, nullptr);
    printf("setgid: %d\n", setgid(getgid()));
    return 0;
}

/* A5: syscall user dispatch, through prctl() and through syscall() (the generic hook). */
#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#define PR_SYS_DISPATCH_OFF 0
#define PR_SYS_DISPATCH_ON 1
#endif
static int dispatch() {
    static volatile char selector = 0;   /* SYSCALL_DISPATCH_FILTER_ALLOW: nothing is sent */
    errno = 0;
    long a = prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, 0, 0, &selector);
    int ea = a ? errno : 0;
    if (a == 0) prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
    errno = 0;
    long b = syscall(SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, 0, 0, &selector);
    int eb = b ? errno : 0;
    if (b == 0) prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
    printf("dispatch: %ld %d, through syscall(): %ld %d\n", a, ea, b, eb);
    return 0;
}

/* A11: whether personality(READ_IMPLIES_EXEC) makes readable memory executable. */
static int read_implies_exec() {
    personality(personality(0xffffffff) | READ_IMPLIES_EXEC);
    void *a = mmap(nullptr, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char line[512], perm[8] = "";
    unsigned long lo, hi;
    FILE *m = fopen("/proc/self/maps", "r");
    while (fgets(line, sizeof line, m))
        if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perm) == 3 && (unsigned long)a >= lo && (unsigned long)a < hi) break;
    fclose(m);
    printf("readable memory executable: %d\n", perm[2] == 'x');
    return 0;
}

/* A6: a seccomp filter that allows getpid only from one instruction: the program's own
   `syscall`, whose address it takes with lea (an original address under binCFI, where the
   instruction runs at its translation). ERRNO: EPERM. TRAP: SIGSYS, whose si_call_addr is
   the address after the `syscall` the kernel saw (B3). */
__attribute__((noinline)) static long getpid_at(unsigned long *after) {   /* one `syscall` */
    long r;
    __asm__ volatile("lea 1f(%%rip), %1\n\tmov $39, %%eax\n\tsyscall\n1:" : "=a"(r), "=r"(*after) : : "rcx", "r11", "memory");
    return r;
}
static volatile unsigned long sys_call_addr, sys_rip;
static void on_sys(int, siginfo_t *si, void *uc) {
    sys_call_addr = (unsigned long)si->si_call_addr;
    sys_rip = ((ucontext_t *)uc)->uc_mcontext.gregs[REG_RIP];
    ((ucontext_t *)uc)->uc_mcontext.gregs[REG_RAX] = -EPERM;
}
static int filter_by_address(bool trap) {
    unsigned long after;
    long me = getpid_at(&after);   /* before the filter: -EPERM is -1, glibc's getpid() failing */
    unsigned int deny = trap ? SECCOMP_RET_TRAP : SECCOMP_RET_ERRNO | EPERM;
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 39, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned int)after, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned int)(after >> 32), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, deny),
    };
    struct sock_fprog prog = {(unsigned short)(sizeof f / sizeof f[0]), f};
    if (trap) {
        struct sigaction sa = {};
        sa.sa_sigaction = on_sys;
        sa.sa_flags = SA_SIGINFO;
        sigaction(SIGSYS, &sa, nullptr);
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog)) {
        printf("no seccomp: %d\n", errno);
        return 0;
    }
    long r = getpid_at(&after);
    printf("getpid: %s", r == me ? "allowed" : r == -EPERM ? "EPERM" : "other");
    if (trap) printf(", trapped: %d, si_call_addr is the frame's rip: %d", sys_call_addr != 0, sys_call_addr && sys_call_addr == sys_rip);
    printf("\n");
    return 0;
}

/* A11: executable memory the loader never registers: shmat(SHM_EXEC), and in warn mode a
   registered mapping moved by mremap. A call there runs natively (the code exits with 7: it
   could not return into rewritten code in warn mode) and is a violation under binCFI (fails
   closed). */
static const unsigned char exit7[] = {0xb8, 0xe7, 0, 0, 0, 0xbf, 7, 0, 0, 0, 0x0f, 0x05};   /* exit_group(7) */
static int call_shm() {
    int id = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0700);   /* SHM_EXEC needs x permission */
    unsigned char *p = (unsigned char *)shmat(id, nullptr, SHM_EXEC);
    shmctl(id, IPC_RMID, nullptr);
    if (p == (void *)-1) { printf("no shmat: %d\n", errno); return 0; }
    memcpy(p, exit7, sizeof exit7);
    ((void (*)())p)();
    return 0;
}
static int call_moved() {
    unsigned char *p = (unsigned char *)mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { printf("no executable memory: %d\n", errno); return 0; }
    memcpy(p, exit7, sizeof exit7);
    void *to = mmap(nullptr, 8192, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned char *q = (unsigned char *)mremap(p, 4096, 4096, MREMAP_MAYMOVE | MREMAP_FIXED, (char *)to + 4096);
    if (q == MAP_FAILED) { printf("no mremap: %d\n", errno); return 0; }
    ((void (*)())q)();
    return 0;
}

/* A12: the vDSO's sgx_enter_enclave takes a callback, so binCFI gives it no trampoline. With
   an invalid function code (0) it returns -EINVAL natively. */
static void *vdso_symbol(const char *name) {
    auto *eh = (const Elf64_Ehdr *)getauxval(AT_SYSINFO_EHDR);
    if (!eh) return nullptr;
    auto *ph = (const Elf64_Phdr *)((const char *)eh + eh->e_phoff);
    auto *sh = (const Elf64_Shdr *)((const char *)eh + eh->e_shoff);
    unsigned long bias = 0;
    for (int i = 0; i < eh->e_phnum; i++)
        if (ph[i].p_type == PT_LOAD) { bias = (unsigned long)eh - ph[i].p_vaddr; break; }
    for (int i = 0; i < eh->e_shnum; i++)
        if (sh[i].sh_type == SHT_DYNSYM) {
            auto *sym = (const Elf64_Sym *)((const char *)eh + sh[i].sh_offset);
            const char *str = (const char *)eh + sh[sh[i].sh_link].sh_offset;
            for (unsigned long j = 0; j < sh[i].sh_size / sizeof *sym; j++)
                if (!strcmp(str + sym[j].st_name, name)) return (void *)(bias + sym[j].st_value);
        }
    return nullptr;
}
static int sgx() {
    auto f = (int (*)(unsigned long, unsigned long, unsigned long, unsigned int, unsigned long, unsigned long, void *))vdso_symbol("__vdso_sgx_enter_enclave");
    if (!f) { puts("no sgx_enter_enclave"); return 0; }
    printf("sgx_enter_enclave: %d\n", f(0, 0, 0, 0, 0, 0, nullptr));
    return 0;
}

/* A3 (docs/cases.md LDR-28): a handler resumes at the original address of a generic-hook
   `syscall` site (its number is in a register), which is no CALL or RET target. M5d left the
   RIP as it was, to fault there; a SIGSEGV handler returning with the RIP it was shown then
   had LDR-18's site mapping resume the site's translation with the frame's registers. The
   site's address is computed at run time: a constant would make it a code-pointer target. */
__asm__(".text\n"
        ".type sys_gadget, @function\n"
        "sys_gadget:\n"
        ".cfi_startproc\n"
        "\tmov %rdi, %rax\n"
        "\tsyscall\n"
        "\tret\n"
        ".cfi_endproc\n"
        ".size sys_gadget, .-sys_gadget\n");
extern "C" long sys_gadget(long);
static volatile long gadget_site;
static int gadget_faults;
static const char gadget_msg[] = "gadget ran\n";
static void on_segv_gadget(int, siginfo_t *, void *ctx) {
    greg_t *g = ((ucontext_t *)ctx)->uc_mcontext.gregs;
    if (gadget_faults++ == 0) {
        g[REG_RIP] = gadget_site;
        g[REG_RAX] = SYS_write;
        g[REG_RDI] = 1;
        g[REG_RSI] = (greg_t)gadget_msg;
        g[REG_RDX] = sizeof gadget_msg - 1;
    } else if (g[REG_RIP] != gadget_site) {
        _exit(3);
    }   /* the fault at the site itself: return with the RIP unchanged */
}
static int resume_at_syscall_site() {
    sys_gadget(SYS_getpid);
    volatile unsigned char *p = (volatile unsigned char *)sys_gadget;
    int i = 0;
    while (!(p[i] == 0x0f && p[i + 1] == 0x05)) i++;
    gadget_site = (long)(p + i);
    struct sigaction sa = {};
    sa.sa_sigaction = on_segv_gadget;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, nullptr);
    return *null_ptr;
}

/* A3, A12 (docs/cases.md LDR-28): a handler resumes in the vDSO at its `syscall; ret` (the
   clock_getres fallback) with mprotect(PROT_EXEC) in the registers: a system call no binCFI
   hook sees. The gadget's ret pops 0 from a stack of the program's, and the fault there
   reports whether the page became executable. */
static unsigned char *exec_page;
static unsigned long fake_stack[8192];
static long vdso_gadget;
static int vdso_faults;
static int page_executable(const void *pg) {
    FILE *m = fopen("/proc/self/maps", "r");
    char line[512], perm[8];
    unsigned long lo, hi;
    int x = -1;
    while (fgets(line, sizeof line, m))
        if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perm) == 3 && (unsigned long)pg >= lo && (unsigned long)pg < hi) x = perm[2] == 'x';
    fclose(m);
    return x;
}
static void on_segv_vdso(int, siginfo_t *, void *ctx) {
    greg_t *g = ((ucontext_t *)ctx)->uc_mcontext.gregs;
    if (vdso_faults++) {
        printf("vdso syscall: page executable: %d\n", page_executable(exec_page));
        _exit(0);
    }
    g[REG_RIP] = vdso_gadget;
    g[REG_RAX] = SYS_mprotect;
    g[REG_RDI] = (greg_t)exec_page;
    g[REG_RSI] = 4096;
    g[REG_RDX] = PROT_READ | PROT_EXEC;
    g[REG_RSP] = (greg_t)&fake_stack[8192 - 64];   /* holds 0 */
}
static int vdso_syscall() {
    auto *f = (const unsigned char *)vdso_symbol("__vdso_clock_getres");
    int i = 0;
    while (f && i < 256 && !(f[i] == 0x0f && f[i + 1] == 0x05 && f[i + 2] == 0xc3)) i++;
    if (!f || i == 256) { puts("no syscall; ret in the vDSO's clock_getres"); return 0; }
    vdso_gadget = (long)(f + i);
    exec_page = (unsigned char *)mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int direct = mprotect(exec_page, 4096, PROT_READ | PROT_EXEC);
    if (direct == 0) mprotect(exec_page, 4096, PROT_READ | PROT_WRITE);
    printf("direct mprotect: %d\n", direct);
    struct sigaction sa = {};
    sa.sa_sigaction = on_segv_vdso;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, nullptr);
    return *null_ptr;
}

/* A3, A12: a signal that interrupts the vDSO resumes there: the RIP the handler was shown,
   unchanged. */
static unsigned long vdso_lo, vdso_hi;
static volatile int in_vdso;
static void on_prof_vdso(int, siginfo_t *, void *ctx) {
    unsigned long rip = ((ucontext_t *)ctx)->uc_mcontext.gregs[REG_RIP];
    if (rip >= vdso_lo && rip < vdso_hi) in_vdso = in_vdso + 1;
}
static int vdso_interrupted() {
    FILE *m = fopen("/proc/self/maps", "r");
    char line[512];
    while (fgets(line, sizeof line, m))
        if (strstr(line, "[vdso]")) sscanf(line, "%lx-%lx", &vdso_lo, &vdso_hi);
    fclose(m);
    struct sigaction sa = {};
    sa.sa_sigaction = on_prof_vdso;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigaction(SIGPROF, &sa, nullptr);
    struct itimerval it = {{0, 100}, {0, 100}};
    setitimer(ITIMER_PROF, &it, nullptr);
    long n = 0;
    time_t t0 = time(nullptr);
    struct timespec ts;
    while (in_vdso < 20 && time(nullptr) - t0 < 20) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
        n += ts.tv_nsec & 1;
    }
    struct itimerval off = {};
    setitimer(ITIMER_PROF, &off, nullptr);
    printf("signals inside the vDSO resumed: %d\n", in_vdso >= 20);
    return n == -1;   /* never: keeps the loop */
}

int main(int argc, char **argv) {
    setvbuf(stdout, nullptr, _IOLBF, 0);
    const char *what = argc > 1 ? argv[1] : "";
    if (!strcmp(what, "profile")) return profile();
    if (!strcmp(what, "fpe")) return fpe();
    if (!strcmp(what, "resume-function")) return resume(0);
    if (!strcmp(what, "resume-inside")) return resume(4);
    if (!strcmp(what, "syscall-site")) return resume_at_syscall_site();
    if (!strcmp(what, "vdso-syscall")) return vdso_syscall();
    if (!strcmp(what, "vdso-interrupted")) return vdso_interrupted();
    if (!strcmp(what, "restorer")) return forged_restorer();
    if (!strcmp(what, "clone")) return do_clone();
    if (!strcmp(what, "vsyscall")) return vsyscall();
    if (!strcmp(what, "restart")) return restart();
    if (!strcmp(what, "cancel")) return cancel();
    if (!strcmp(what, "handlers")) return handlers();
    if (!strcmp(what, "dispatch")) return dispatch();
    if (!strcmp(what, "seccomp-errno")) return filter_by_address(false);
    if (!strcmp(what, "seccomp-trap")) return filter_by_address(true);
    if (!strcmp(what, "shmat")) return call_shm();
    if (!strcmp(what, "sgx")) return sgx();
    if (!strcmp(what, "mremap")) return call_moved();
    if (!strcmp(what, "read-implies-exec")) return read_implies_exec();
    return 3;
}
"""


@pytest.fixture(scope="module")
def kernel_prog(cfi_runtime, tmp_path_factory):
    if shutil.which("g++") is None:
        pytest.skip("needs g++")
    d = tmp_path_factory.mktemp("kernel")
    (d / "kernel.cc").write_text(KERNEL_MAIN)
    prog = d / "kernel"
    subprocess.run(["g++", "-O2", "-rdynamic", "-pthread", "-o", prog, d / "kernel.cc", *DL_LIBS], check=True)
    for lib in ("libm.so.6", "libgcc_s.so.1", "libstdc++.so.6"):
        cfi_runtime.put(system_lib(lib))
    cfi_runtime.put(prog)
    return prog


def _both(cfi_runtime, prog, *args, timeout=60):
    native = subprocess.run([prog, *args], capture_output=True, timeout=timeout)
    r = cfi_runtime.run([prog, *args], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"), timeout=timeout)
    return native, r


@pytest.mark.parametrize(
    "case, out",
    [
        ("profile", b"profile: 1000 samples, every backtrace reaches _start: 1\nloader code found: 1\n"),  # B1, LDR-19
        ("resume-function", b"landed\n"),  # A3
        ("vdso-interrupted", b"signals inside the vDSO resumed: 1\n"),  # A3, A12
        ("clone", b"clone child ran: 1, exit 0\n"),  # A8
        ("restart", b"restart: 0 0, slept the full time: 1\n"),  # B5
        (
            "cancel",  # A3a
            b"acceptor guard destroyed\ncancelled: 1\nwaiter guard destroyed\ncancelled: 1\n"
            b"sleeper guard destroyed\ncancelled: 1\ncancelled: 1\nmutex free: 1\n",
        ),
        ("handlers", b"reset to SIG_DFL: 1\nnested handlers: 50\non the alternate stack: 1\nsetgid: 0\n"),  # A1
    ],
)
def test_same_as_native(cfi_runtime, kernel_prog, case, out):
    native, r = _both(cfi_runtime, kernel_prog, case)
    assert (native.returncode, native.stdout) == (0, out), native
    assert (r.returncode, r.stdout, r.stderr) == (0, out, b""), r


def test_skip_on_the_translated_rip_is_a_violation(cfi_runtime, kernel_prog):
    # B2, A3: si_addr is the frame's RIP; a handler that moves the RIP past the faulting
    # instruction sends rt_sigreturn to a translated address the kernel did not save, which
    # M5d refuses (SROP into translated code; docs/usage.md limitations).
    native, r = _both(cfi_runtime, kernel_prog, "fpe")
    assert (native.returncode, native.stdout) == (0, b"fpe: si_addr is the frame's rip: 1, resumed: 1\n"), native
    assert r.returncode == -signal.SIGABRT and r.stdout == b"", r
    assert b"CFI violation: rt_sigreturn to a translated address the kernel did not save to 0x" in r.stderr, r


def test_resume_at_a_non_target_is_a_violation(cfi_runtime, kernel_prog):
    # A3 (docs/cases.md LDR-28): rt_sigreturn resumes at an original address only through the
    # MTTs; any other original address is a violation.
    r = cfi_runtime.run([kernel_prog, "resume-inside"], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert r.returncode == -signal.SIGABRT and r.stdout == b"", r
    assert b"CFI violation: rt_sigreturn to an original address that is no CALL or RET target to 0x" in r.stderr, r


def test_resume_at_a_syscall_site_is_a_violation(cfi_runtime, kernel_prog):
    # A3, A3a (docs/cases.md LDR-28): the original address of a generic-hook site, whose
    # translation LDR-18 resumes when a handler leaves the RIP it was shown. Before, the
    # redirect faulted there, and a SIGSEGV handler that returned ran the hook with the
    # registers the first handler chose ("gadget ran").
    r = cfi_runtime.run([kernel_prog, "syscall-site"], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert r.returncode == -signal.SIGABRT and r.stdout == b"", r
    assert b"CFI violation: rt_sigreturn to an original address that is no CALL or RET target to 0x" in r.stderr, r


def test_resume_in_the_vdso_is_a_violation(cfi_runtime, kernel_prog):
    # A3, A12 (docs/cases.md LDR-28): a changed RIP outside every module's code. Before, it
    # passed unchecked: at the vDSO's `syscall; ret`, mprotect(PROT_EXEC) bypassed the hook
    # that refuses it in deny mode.
    native, r = _both(cfi_runtime, kernel_prog, "vdso-syscall")
    if native.stdout.startswith(b"no "):
        pytest.skip(native.stdout.decode().strip())
    assert (native.returncode, native.stdout) == (0, b"direct mprotect: 0\nvdso syscall: page executable: 1\n"), native
    assert r.returncode == -signal.SIGABRT and r.stdout == b"direct mprotect: -1\n", r
    assert b"CFI violation: rt_sigreturn to an address outside every module's code to 0x" in r.stderr, r


def test_forged_restorer_is_a_violation(cfi_runtime, kernel_prog):
    # A2: sa_restorer is the handler's return address: binCFI pushes it on the shadow stack
    # at delivery with its translation from the RET table (M5d D3), and one that is no return
    # target is a violation there.
    r = cfi_runtime.run([kernel_prog, "restorer"], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert r.returncode == -signal.SIGABRT and b"CFI violation: signal restorer to 0x" in r.stderr and r.stdout == b"", r


def test_vsyscall_page_is_a_violation(cfi_runtime, kernel_prog):
    # A12: the vsyscall page belongs to no module and is no vDSO entry.
    r = cfi_runtime.run([kernel_prog, "vsyscall"], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert r.returncode == -signal.SIGABRT and b"CFI violation: icall at 0x" in r.stderr, r
    assert b"to 0xffffffffff600400" in r.stderr, r


def test_vdso_sgx_enter_enclave_is_a_violation(cfi_runtime, kernel_prog):
    # A12 (docs/cases.md LDR-5): only the vDSO functions binCFI gives trampolines can be
    # called; sgx_enter_enclave, which calls back into the enclave's handler, is left out.
    native = subprocess.run([kernel_prog, "sgx"], capture_output=True, timeout=60)
    if native.stdout.startswith(b"no "):
        pytest.skip("the vDSO has no sgx_enter_enclave")
    assert (native.returncode, native.stdout) == (0, b"sgx_enter_enclave: -22\n"), native
    r = cfi_runtime.run([kernel_prog, "sgx"], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert r.returncode == -signal.SIGABRT and b"CFI violation: icall at 0x" in r.stderr, r


def test_syscall_user_dispatch_is_refused(cfi_runtime, kernel_prog):
    # A5 (docs/cases.md LDR-22): binCFI makes system calls from its own code, so a dispatch
    # range would send the program's SIGSYS handler binCFI's calls. Refused in every mode.
    native = subprocess.run([kernel_prog, "dispatch"], capture_output=True, timeout=60)
    if native.stdout.startswith(b"dispatch: -1 22"):
        pytest.skip("the kernel has no syscall user dispatch")
    assert (native.returncode, native.stdout) == (0, b"dispatch: 0 0, through syscall(): 0 0\n"), native
    r = cfi_runtime.run([kernel_prog, "dispatch"], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert (r.returncode, r.stdout) == (0, b"dispatch: -1 22, through syscall(): -1 22\n"), r
    assert b"syscall user dispatch refused" in r.stderr, r


def test_read_implies_exec_is_stripped(cfi_runtime, kernel_prog):
    # A11 (docs/cases.md LDR-23): READ_IMPLIES_EXEC makes every later readable mapping
    # executable, the original code of the libraries ld.so maps included. personality() has
    # it stripped. (A 64-bit exec clears it, so `setarch -X` does not reach a program.)
    native = subprocess.run([kernel_prog, "read-implies-exec"], capture_output=True, timeout=60)
    assert (native.returncode, native.stdout) == (0, b"readable memory executable: 1\n"), native
    r = cfi_runtime.run([kernel_prog, "read-implies-exec"], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert (r.returncode, r.stdout) == (0, b"readable memory executable: 0\n"), r
    assert b"READ_IMPLIES_EXEC ignored" in r.stderr, r


THREAD_MAIN = r"""
#include <pthread.h>
#include <stdio.h>
#include <string.h>
static void *f(void *a) { return a; }
int main(int argc, char **argv) {
    if (argc > 1) {   /* A11: code on the stack: exit_group(7) */
        static const unsigned char exit7[] = {0xb8, 0xe7, 0, 0, 0, 0xbf, 7, 0, 0, 0, 0x0f, 0x05};
        volatile unsigned char code[16];
        for (unsigned i = 0; i < sizeof exit7; i++) code[i] = exit7[i];
        ((void (*)())(void *)code)();
    }
    pthread_t t;
    void *r = 0;
    int e = pthread_create(&t, 0, f, (void *)7);
    if (!e) pthread_join(t, &r);
    char line[512], perm[8] = "";
    FILE *m = fopen("/proc/self/maps", "r");
    while (fgets(line, sizeof line, m))
        if (strstr(line, "[stack]")) sscanf(line, "%*s %7s", perm);
    fclose(m);
    printf("thread: %d %ld, stack executable: %d\n", e, (long)r, perm[2] == 'x');
    return 0;
}
"""


def test_executable_stack_marker(cfi_runtime, tmp_path):
    # docs/cases.md LDR-24: a program marked `-z execstack` gets executable thread stacks from
    # glibc, which deny mode refused (pthread_create failed with EACCES). Its copy asks for a
    # non-executable stack: code on the stack is never allowed under binCFI.
    if shutil.which("gcc") is None:
        pytest.skip("needs gcc")
    (tmp_path / "t.c").write_text(THREAD_MAIN)
    prog = tmp_path / "execstack"
    subprocess.run(["gcc", "-O2", "-pthread", "-z", "execstack", "-o", prog, tmp_path / "t.c"], check=True, capture_output=True)
    cfi_runtime.put(prog)
    native, r = _both(cfi_runtime, prog)
    assert (native.returncode, native.stdout) == (0, b"thread: 0 7, stack executable: 1\n"), native
    assert (r.returncode, r.stdout, r.stderr) == (0, b"thread: 0 7, stack executable: 0\n", b""), r
    # started by the kernel, which reads the copy's marker itself
    from bincfi.rewrite.rewriter import rewrite

    copy = tmp_path / "execstack.cfi"
    rewrite(prog, copy, interp=str(cfi_runtime.short_loader))
    d = subprocess.run([copy], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"), capture_output=True, timeout=60)
    assert (d.returncode, d.stdout, d.stderr) == (0, b"thread: 0 7, stack executable: 0\n", b""), d
    # A11: code on the stack runs natively, and is a violation under binCFI
    assert subprocess.run([prog, "stack"], capture_output=True, timeout=60).returncode == 7
    r = cfi_runtime.run([prog, "stack"], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert r.returncode == -signal.SIGABRT and b"CFI violation: icall at 0x" in r.stderr, r


# A4 (docs/cases.md LDR-25): rseq critical sections, as librseq writes them: the descriptor in
# __rseq_cs (and __rseq_cs_ptr_array), the abort handler after a ud1 carrying the signature.
# Per-CPU counters incremented with a load, add and commit store; SIGPROF every 200 us and
# more threads than CPUs make the kernel abort sections. A section the kernel does not abort
# loses increments. glibc's registration (2.35 and later), else the program's own.
RSEQ_MAIN = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>
#ifndef SYS_rseq
#define SYS_rseq 334
#endif
#define RSEQ_SIG 0x53053053
struct area { uint32_t cpu_id_start, cpu_id; uint64_t rseq_cs; uint32_t flags, pad[3]; } __attribute__((aligned(32)));
extern const long __rseq_offset __attribute__((weak));
extern const unsigned int __rseq_size __attribute__((weak));
static __thread struct area own;
static int use_own;
static long rseq_off;
static struct { long v; char pad[56]; } *counters;
static long aborts, done;

static char *tp(void) { char *p; __asm__("mov %%fs:0, %0" : "=r"(p)); return p; } /* GCC < 11: no __builtin_thread_pointer */
static long tp_offset(void *p) { return (char *)p - tp(); }

static int add_one(void) {
    for (;;) {
        int cpu = ((volatile struct area *)(tp() + rseq_off))->cpu_id;
        if (cpu < 0) return -1;
        __asm__ __volatile__ goto(
            ".pushsection __rseq_cs, \"aw\"\n\t.balign 32\n"
            "3:\n\t.long 0x0, 0x0\n\t.quad 1f, (2f - 1f), 4f\n\t.popsection\n\t"
            ".pushsection __rseq_cs_ptr_array, \"aw\"\n\t.quad 3b\n\t.popsection\n\t"
            "leaq 3b(%%rip), %%rax\n\t"
            "movq %%rax, %%fs:8(%[off])\n"
            "1:\n\t"
            "cmpl %[cpu], %%fs:4(%[off])\n\t"
            "jnz %l[abort]\n\t"
            "movq (%[c]), %%rax\n\t"
            "addq $1, %%rax\n\t"
            "pause\n\tpause\n\tpause\n\tpause\n\t"
            "movq %%rax, (%[c])\n"
            "2:\n\t"
            ".pushsection __rseq_failure, \"ax\"\n\t"
            ".byte 0x0f, 0xb9, 0x3d\n\t.long 0x53053053\n"
            "4:\n\tjmp %l[abort]\n\t.popsection\n"
            : : [cpu] "r"(cpu), [off] "r"(rseq_off), [c] "r"(&counters[cpu].v) : "memory", "cc", "rax" : abort);
        return 0;
    abort:
        __atomic_fetch_add(&aborts, 1, __ATOMIC_RELAXED);
    }
}

static int enter(void) {
    if (use_own && syscall(SYS_rseq, &own, 32, 0, RSEQ_SIG)) return -1;
    return 0;
}

static void *worker(void *arg) {
    long n = (long)arg;
    if (enter()) return (void *)1;
    for (long i = 0; i < n; i++)
        if (add_one()) return (void *)1;
    __atomic_fetch_add(&done, n, __ATOMIC_RELAXED);
    return 0;
}

static void on_prof(int s) { (void)s; }

int main(int argc, char **argv) {
    if (&__rseq_size && __rseq_size) {
        rseq_off = __rseq_offset;
    } else {
        use_own = 1;
        rseq_off = tp_offset(&own);
    }
    if (argc > 1 && !strcmp(argv[1], "signature")) {
        static struct area other;
        long r = syscall(SYS_rseq, &other, 32, 0, 0x12345678);
        printf("other signature: %ld %d\n", r, r ? errno : 0);
        return 0;
    }
    if (enter()) { printf("no rseq: %d\n", errno); return 0; }
    long ncpu = sysconf(_SC_NPROCESSORS_CONF);
    counters = calloc(ncpu, sizeof *counters);
    signal(SIGPROF, on_prof);
    struct itimerval t = {{0, 200}, {0, 200}};
    setitimer(ITIMER_PROF, &t, 0);
    int n = 2 * ncpu > 4 ? 2 * ncpu : 4;
    if (n > 64) n = 64;
    long per = 100000;
    pthread_t th[64];
    for (int i = 0; i < n; i++) pthread_create(&th[i], 0, worker, (void *)per);
    for (int i = 0; i < n; i++) pthread_join(th[i], 0);
    long sum = 0;
    for (long i = 0; i < ncpu; i++) sum += counters[i].v;
    printf("counts right: %d, aborted: %d\n", sum == done && done == per * n, aborts > 0);
    return 0;
}
"""


@pytest.fixture(scope="module")
def rseq_progs(cfi_runtime, tmp_path_factory):
    if shutil.which("gcc") is None:
        pytest.skip("needs gcc")
    d = tmp_path_factory.mktemp("rseq")
    (d / "rseq.c").write_text(RSEQ_MAIN)
    progs = {}
    for name, flags in (("pie", ["-pie", "-fPIE"]), ("no-pie", ["-no-pie", "-fno-PIE"]), ("static-pie", ["-static-pie", "-fPIE"])):
        out = d / f"rseq-{name}"
        r = subprocess.run(["gcc", "-O2", "-pthread", *flags, "-o", out, d / "rseq.c"], capture_output=True)
        if r.returncode == 0:
            progs[name] = out
        elif name != "static-pie":  # every supported gcc builds these: a failure is the test's
            raise AssertionError(r.stderr.decode())
    return progs


@pytest.mark.parametrize("build", ["pie", "no-pie", "static-pie"])
def test_rseq_critical_sections(cfi_runtime, rseq_progs, build, tmp_path):
    prog = rseq_progs.get(build)
    if prog is None:
        pytest.skip(f"gcc cannot build {build} programs here")
    native = subprocess.run([prog], capture_output=True, timeout=120)
    if native.stdout.startswith(b"no rseq"):
        pytest.skip("the kernel has no rseq")
    assert (native.returncode, native.stdout) == (0, b"counts right: 1, aborted: 1\n"), native
    from bincfi.rewrite.rewriter import rewrite

    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny")
    if build == "static-pie":  # the copy carries the runtime and runs as it is
        copy = tmp_path / "rseq.cfi"
        result = rewrite(prog, copy)
        r = subprocess.run([copy], env=env, capture_output=True, timeout=120)
    else:
        result = rewrite(prog, tmp_path / "rseq.cfi")
        cfi_runtime.put(prog)
        r = cfi_runtime.run([prog], env=env, timeout=120)
    assert result.rseq_sections == 1 and result.stray_signatures == [], result.summary()
    assert (r.returncode, r.stdout, r.stderr) == (0, b"counts right: 1, aborted: 1\n", b""), r


def test_rseq_other_signature_is_refused(cfi_runtime, rseq_progs):
    # docs/cases.md LDR-25: the copies carry RSEQ_SIG only before translated abort handlers,
    # so no other signature may be registered: ENOSYS, as from a kernel without rseq.
    prog = rseq_progs["pie"]
    native = subprocess.run([prog, "signature"], capture_output=True, timeout=60)
    assert native.returncode == 0 and native.stdout != b"other signature: -1 38\n", native
    cfi_runtime.put(prog)
    r = cfi_runtime.run([prog, "signature"], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert (r.returncode, r.stdout) == (0, b"other signature: -1 38\n"), r
    assert b"rseq registration refused" in r.stderr, r


@pytest.mark.parametrize(
    "case, native_out, cfi_out",
    [
        ("seccomp-errno", b"getpid: allowed\n", b"getpid: EPERM\n"),
        (
            "seccomp-trap",
            b"getpid: allowed, trapped: 0, si_call_addr is the frame's rip: 0\n",
            b"getpid: EPERM, trapped: 1, si_call_addr is the frame's rip: 1\n",
        ),
    ],
)
def test_seccomp_by_address_fails_closed(cfi_runtime, kernel_prog, case, native_out, cfi_out):
    # A6, B3 (docs/syscalls.md §0): a filter that allows a call from one instruction only
    # refuses it under binCFI, where the instruction runs at its translation: never a bypass.
    # With SECCOMP_RET_TRAP the program's handler gets the SIGSYS, with si_call_addr equal to
    # the frame's (translated) RIP.
    native, r = _both(cfi_runtime, kernel_prog, case)
    if native.stdout.startswith(b"no seccomp"):
        pytest.skip("no seccomp filters here")
    assert (native.returncode, native.stdout) == (0, native_out), native
    assert (r.returncode, r.stdout, r.stderr) == (0, cfi_out, b""), r


@pytest.mark.parametrize("case, mode", [("shmat", "deny"), ("mremap", "warn")])
def test_unregistered_executable_memory_is_a_violation(cfi_runtime, kernel_prog, case, mode):
    # A11: shmat(SHM_EXEC) and mremap make executable memory the loader never registers; a
    # call there is a violation (fails closed). mremap needs warn mode: deny refuses the
    # executable mapping it would move.
    native = subprocess.run([kernel_prog, case], capture_output=True, timeout=60)
    if native.stdout.startswith(b"no "):
        pytest.skip(native.stdout.decode().strip())
    assert (native.returncode, native.stdout) == (7, b""), native
    r = cfi_runtime.run([kernel_prog, case], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED=mode))
    assert r.returncode == -signal.SIGABRT and b"CFI violation: icall at 0x" in r.stderr, r



ENTRY_MAIN = r"""
#include <stdio.h>
#include <sys/auxv.h>
extern char _start[];
int main(void) {
    printf("AT_ENTRY is _start: %d\n", getauxval(AT_ENTRY) == (unsigned long)_start);
    return 0;
}
"""


def test_entry_of_a_static_copy(cfi_runtime, tmp_path):
    # A7 (docs/syscalls.md §0): a static copy's e_entry is binCFI's entry stub, which gives the
    # program the original entry in AT_ENTRY (docs/cases.md LDR-1), as natively. `_start` is a
    # code pointer (CK), so a call through AT_ENTRY is checked and allowed, as any call to it.
    if shutil.which("gcc") is None:
        pytest.skip("needs gcc")
    (tmp_path / "e.c").write_text(ENTRY_MAIN)
    prog = tmp_path / "entry"
    if subprocess.run(["gcc", "-O2", "-static-pie", "-fPIE", "-o", prog, tmp_path / "e.c"], capture_output=True).returncode:
        pytest.skip("gcc cannot build static-pie programs here")
    assert subprocess.run([prog], capture_output=True, timeout=60).stdout == b"AT_ENTRY is _start: 1\n"
    from bincfi.rewrite.rewriter import rewrite

    copy = tmp_path / "entry.cfi"
    rewrite(prog, copy)
    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny")
    r = subprocess.run([copy], env=env, capture_output=True, timeout=60)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"AT_ENTRY is _start: 1\n", b""), r


# A9: a tracer (native) stops a rewritten tracee at its raise(SIGSTOP), then writes an int3 at
# a function's original address, or sets the RIP to one.
TRACER = r"""
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
    unsigned long addr = strtoul(argv[2], 0, 16);
    pid_t p = fork();
    if (!p) { ptrace(PTRACE_TRACEME, 0, 0, 0); execv(argv[3], argv + 3); _exit(127); }
    int st;
    for (;;) {
        waitpid(p, &st, 0);
        if (!WIFSTOPPED(st)) { printf("no stop\n"); return 1; }
        if (WSTOPSIG(st) == SIGSTOP) break;
        ptrace(PTRACE_CONT, p, 0, 0);
    }
    if (!strcmp(argv[1], "break")) {
        long w = ptrace(PTRACE_PEEKTEXT, p, addr, 0);
        ptrace(PTRACE_POKETEXT, p, addr, (w & ~0xffL) | 0xcc);
    } else {
        struct user_regs_struct r;
        ptrace(PTRACE_GETREGS, p, 0, &r);
        r.rip = addr;
        ptrace(PTRACE_SETREGS, p, 0, &r);
    }
    ptrace(PTRACE_CONT, p, 0, 0);
    waitpid(p, &st, 0);
    if (WIFSTOPPED(st)) {
        printf("stopped by signal %d\n", WSTOPSIG(st));
        kill(p, SIGKILL);
        waitpid(p, &st, 0);
    } else {
        printf("exit %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st));
    }
    return 0;
}
"""
TRACEE = r"""
#include <signal.h>
#include <stdio.h>
__attribute__((noinline)) void probe(int i) { printf("probe %d\n", i); }
__attribute__((noinline)) void target(void) { __asm__ volatile("mov $231, %eax\n\tmov $42, %edi\n\tsyscall"); }
int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    if (argc < 2) raise(SIGSTOP);   /* for the tracer */
    for (int i = 0; i < 3; i++) probe(i);
    if (argc > 5) target();
    return 0;
}
"""


@pytest.mark.parametrize(
    "mode, symbol, native_out, cfi_out",
    [
        # a breakpoint in original code is never hit: the original code never runs
        ("break", "probe", b"stopped by signal 5\n", b"probe 0\nprobe 1\nprobe 2\nexit 0\n"),
        # a RIP set to an original address faults: original code is not executable
        ("setrip", "target", b"exit 42\n", b"stopped by signal 11\n"),
    ],
)
def test_tracer_and_original_addresses(cfi_runtime, tmp_path, mode, symbol, native_out, cfi_out):
    # A9 (docs/syscalls.md §0): documented behaviour, pinned. Debugging support is M7.
    if shutil.which("gcc") is None:
        pytest.skip("needs gcc")
    (tmp_path / "tracer.c").write_text(TRACER)
    (tmp_path / "tracee.c").write_text(TRACEE)
    tracer, tracee = tmp_path / "tracer", tmp_path / "tracee"
    subprocess.run(["gcc", "-O2", "-o", tracer, tmp_path / "tracer.c"], check=True)
    subprocess.run(["gcc", "-O2", "-no-pie", "-fno-PIE", "-o", tracee, tmp_path / "tracee.c"], check=True)
    nm = subprocess.run(["nm", str(tracee)], capture_output=True, text=True, check=True).stdout
    addr = next(line.split()[0] for line in nm.splitlines() if line.split()[-1] == symbol)
    native = subprocess.run([tracer, mode, addr, tracee], capture_output=True, timeout=60)
    assert (native.returncode, native.stdout) == (0, native_out), native
    cfi_runtime.put(tracee)
    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny")
    r = subprocess.run([tracer, mode, addr, str(cfi_runtime.loader), tracee], env=env, capture_output=True, timeout=60)
    assert (r.returncode, r.stdout) == (0, cfi_out), r


TRACING = Path("/sys/kernel/tracing")


def _can_define_uprobes() -> bool:
    """Real root with tracefs: uid 0 in a user namespace (the distribution roots) is refused
    there, and so is anyone else."""
    try:
        os.close(os.open(TRACING / "uprobe_events", os.O_WRONLY | os.O_APPEND))
    except OSError:
        return False
    return True


@pytest.mark.skipif(not _can_define_uprobes(), reason="needs root and uprobes")
def test_uprobes_never_fire(cfi_runtime, tmp_path):
    # A10 (docs/syscalls.md §0): a uprobe sits at a file offset, as an int3 in the mapped page.
    # The process maps the copy, whose original code never runs: a probe on it never fires,
    # while the same probe on the original fires at every call. Documented; tooling is M7.
    (tmp_path / "tracee.c").write_text(TRACEE)
    tracee = tmp_path / "tracee"
    subprocess.run(["gcc", "-O2", "-no-pie", "-fno-PIE", "-o", tracee, tmp_path / "tracee.c"], check=True)
    nm = subprocess.run(["nm", str(tracee)], capture_output=True, text=True, check=True).stdout
    probe = int(next(line.split()[0] for line in nm.splitlines() if line.split()[-1] == "probe"), 16)
    from bincfi.elf import ElfImage

    offset = ElfImage.from_path(tracee).vaddr_to_offset(probe)
    copy = cfi_runtime.put(tracee)
    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny")

    def define(line: str) -> None:  # tracefs refuses the seek of Python's append mode
        fd = os.open(TRACING / "uprobe_events", os.O_WRONLY | os.O_APPEND)
        try:
            os.write(fd, line.encode())
        finally:
            os.close(fd)

    def hits(path, cmd, **kw) -> int:
        event = f"bincfi_{os.getpid()}/probe"
        define(f"p:{event} {path}:{offset:#x}\n")
        try:
            (TRACING / "trace").write_text("")
            (TRACING / "events" / event / "enable").write_text("1")
            r = subprocess.run(cmd, capture_output=True, timeout=60, **kw)
            assert r.returncode == 0 and r.stdout.count(b"probe") == 3, r
            (TRACING / "events" / event / "enable").write_text("0")
            return (TRACING / "trace").read_text().count("probe: (")
        finally:
            define(f"-:{event}\n")

    assert hits(tracee, [tracee, "go"]) == 3
    assert hits(copy, [str(cfi_runtime.loader), tracee, "go"], env=env) == 0

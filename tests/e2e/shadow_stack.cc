// SPDX-License-Identifier: BSD-2-Clause
// M5d: control flow that leaves frames without returning, run under binCFI's shadow stack
// (tests/e2e/test_shadow_stack.py). `shadow_stack SECTION` runs one section in outer() and
// prints its result; `shadow_stack SECTION attack` then overwrites outer()'s own return
// address with another valid return site: always a violation, whatever ran in the frame
// before ("reached the other return site", exit 3, natively). `shadow_stack all` runs every
// section. `shadow_stack pivot` moves the stack pointer to a buffer holding that return site
// and returns (`pivotbad`: one byte after it).
#include <atomic>
#include <csetjmp>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cerrno>
#include <cstring>
#include <execinfo.h>
#include <fcntl.h>
#include <pthread.h>
#include <spawn.h>
#include <stdexcept>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

extern char **environ;
static volatile long sink;
#define NOINLINE __attribute__((noinline))

NOINLINE static long rec(int n) {
    if (n <= 0) return 1;
    long r = rec(n - 1);
    sink = r;
    return r + n;
}

// longjmp out of nested frames
static jmp_buf jb;
NOINLINE static void jump_down(int n) {
    if (n == 0) longjmp(jb, 1);
    jump_down(n - 1);
    sink++;
}
static long s_longjmp() {
    long c = 0;
    for (int i = 0; i < 20000; i++) {
        if (setjmp(jb) == 0) jump_down(i % 16);
        else c++;
    }
    return c;
}

// siglongjmp out of a signal handler
static sigjmp_buf sjb;
static void on_usr1(int) { siglongjmp(sjb, 1); }
NOINLINE static void raise_down(int n) {
    if (n == 0) raise(SIGUSR1);
    else raise_down(n - 1);
    sink++;
}
static long s_siglongjmp() {
    signal(SIGUSR1, on_usr1);
    long c = 0;
    for (int i = 0; i < 5000; i++) {
        if (sigsetjmp(sjb, 1) == 0) raise_down(i % 8);
        else c++;
    }
    signal(SIGUSR1, SIG_DFL);
    return c;
}

// C++ exceptions
NOINLINE static void throw_down(int n) {
    if (n == 0) throw std::runtime_error("x");
    throw_down(n - 1);
    sink++;
}
static long s_throw() {
    long c = 0;
    for (int i = 0; i < 5000; i++) {
        try {
            throw_down(i % 12);
        } catch (const std::exception &) {
            c++;
        }
    }
    return c;
}

// the vDSO, through the loader's trampolines
static long s_time() {
    long c = 0;
    for (int i = 0; i < 100000; i++) {
        struct timespec ts;
        c += clock_gettime(CLOCK_MONOTONIC, &ts) == 0;
        c += time(nullptr) > 0;
    }
    return c;
}

// setcontext back into a live frame
static ucontext_t back;
static volatile int sc_count;
NOINLINE static void set_down(int n) {
    if (n == 0) setcontext(&back);
    set_down(n - 1);
    sink++;
}
static long s_setcontext() {
    sc_count = 0;
    getcontext(&back);
    if (sc_count < 3000) {
        sc_count = sc_count + 1;
        set_down(sc_count % 10);
    }
    return sc_count;
}

// coroutines: one that switches back and forth, then a pool that finish through uc_link
static ucontext_t main_uc, co_uc;
static char co_stack[256 * 1024];
static volatile long co_val;
static void co_body() {
    for (;;) {
        co_val = co_val + rec(5);
        swapcontext(&co_uc, &main_uc);
    }
}
static void co_finite(int i) { co_val = co_val + rec(i % 7); }
static long s_swapcontext() {
    getcontext(&co_uc);
    co_uc.uc_stack.ss_sp = co_stack;
    co_uc.uc_stack.ss_size = sizeof co_stack;
    co_uc.uc_link = nullptr;
    makecontext(&co_uc, co_body, 0);
    co_val = 0;
    for (int i = 0; i < 20000; i++) swapcontext(&main_uc, &co_uc);
    for (int i = 0; i < 2000; i++) {
        ucontext_t c;
        getcontext(&c);
        c.uc_stack.ss_sp = co_stack;
        c.uc_stack.ss_size = sizeof co_stack;
        c.uc_link = &main_uc;
        makecontext(&c, (void (*)())co_finite, 1, i);
        swapcontext(&main_uc, &c);
    }
    return co_val;
}

// signal handlers, on the thread's stack and on an alternate one
static char alt[64 * 1024];
static volatile long sig_sum;
static void on_sig(int) { sig_sum = sig_sum + rec(10); }
static long s_signals() {
    stack_t ss{};
    ss.ss_sp = alt;
    ss.ss_size = sizeof alt;
    sigaltstack(&ss, nullptr);
    struct sigaction sa{};
    sa.sa_handler = on_sig;
    sa.sa_flags = SA_ONSTACK;
    sigaction(SIGUSR2, &sa, nullptr);
    sa.sa_flags = 0;
    sigaction(SIGWINCH, &sa, nullptr);
    sig_sum = 0;
    for (int i = 0; i < 5000; i++) {
        raise(i % 2 ? SIGUSR2 : SIGWINCH);
        sink = rec(3);
    }
    signal(SIGUSR2, SIG_DFL);
    signal(SIGWINCH, SIG_DFL);
    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, nullptr);
    return sig_sum;
}

// threads that come and go; their rings must go with them
static void *worker(void *arg) {
    long s = (long)arg;
    for (int i = 0; i < 100; i++) {
        s += rec(i % 30);
        try {
            throw_down(i % 5);
        } catch (...) {
            s++;
        }
    }
    return (void *)s;
}
static long thread_round() {
    long total = 0;
    pthread_t t[8];
    for (long i = 0; i < 8; i++) pthread_create(&t[i], nullptr, worker, (void *)i);
    for (int i = 0; i < 8; i++) {
        void *r;
        pthread_join(t[i], &r);
        total += (long)r;
    }
    return total;
}
static int mappings() {
    char buf[1 << 16];
    int fd = open("/proc/self/maps", O_RDONLY), n = 0;
    for (ssize_t k; (k = read(fd, buf, sizeof buf)) > 0;)
        for (ssize_t j = 0; j < k; j++) n += buf[j] == '\n';
    close(fd);
    return n;
}
static long s_threads() {
    long total = thread_round();  // warms glibc's stack cache
    int before = mappings();
    for (int round = 0; round < 20; round++) total += thread_round();
    int grown = mappings() - before;
    if (grown > 50) printf("threads: %d more mappings\n", grown);
    return total;
}

// fork, vfork, posix_spawn
static long s_processes() {
    long c = 0;
    for (int i = 0; i < 100; i++) {
        pid_t p = vfork();
        if (p == 0) _exit(i % 7);
        int st;
        waitpid(p, &st, 0);
        c += WEXITSTATUS(st);
    }
    for (int i = 0; i < 20; i++) {
        pid_t p = fork();
        if (p == 0) {
            sink = rec(20);
            _exit(3);
        }
        int st;
        waitpid(p, &st, 0);
        c += WEXITSTATUS(st);
    }
    for (int i = 0; i < 10; i++) {
        pid_t p;
        char *argv[] = {(char *)"true", nullptr};
        if (posix_spawn(&p, "/bin/true", nullptr, nullptr, argv, environ) == 0) {
            int st;
            waitpid(p, &st, 0);
            c += 100 + WEXITSTATUS(st);
        }
    }
    return c;
}

// deep recursion
static long s_deep() { return rec(20000) & 0xffff; }

// longjmp from a coroutine's stack back to the main stack's jmp_buf: another shadow stack
// region, found by the restore token the switch into the coroutine left (M5d, as CET's
// longjmp); then the coroutine is given a new context on the same stack
static jmp_buf xjb;
static ucontext_t x_main, x_co;
static void x_body(int n) {
    rec(n % 9);
    longjmp(xjb, n + 1);
}
static long s_xlongjmp() {
    long c = 0;
    for (int i = 0; i < 2000; i++) {
        int r = setjmp(xjb);
        if (r == 0) {
            getcontext(&x_co);
            x_co.uc_stack.ss_sp = co_stack;
            x_co.uc_stack.ss_size = sizeof co_stack;
            x_co.uc_link = &x_main;
            makecontext(&x_co, (void (*)())x_body, 1, i);
            swapcontext(&x_main, &x_co);
            c += 1000000;  // not reached
        } else {
            c += r;
        }
    }
    return c;
}

// a context resumed on another thread: the coroutine starts on this thread, and threads
// take turns resuming it
static ucontext_t m_co, m_back[4];
static char m_stack[256 * 1024];
static volatile long m_val;
static std::atomic<int> m_turn;
static void m_body() {
    for (int k = 0;; k++) {
        m_val = m_val + rec(k % 6);
        swapcontext(&m_co, &m_back[k % 4]);
    }
}
static void *m_thread(void *arg) {
    long id = (long)arg;
    for (int round = 0; round < 50; round++) {
        while (m_turn.load() != round * 4 + id) sched_yield();
        swapcontext(&m_back[id], &m_co);
        m_turn.store(round * 4 + id + 1);
    }
    return nullptr;
}
static long s_migrate() {
    getcontext(&m_co);
    m_co.uc_stack.ss_sp = m_stack;
    m_co.uc_stack.ss_size = sizeof m_stack;
    m_co.uc_link = nullptr;
    makecontext(&m_co, m_body, 0);
    m_val = 0;
    m_turn.store(0);
    pthread_t t[4];
    for (long i = 0; i < 4; i++) pthread_create(&t[i], nullptr, m_thread, (void *)i);
    for (int i = 0; i < 4; i++) pthread_join(t[i], nullptr);
    return m_val;
}

// exceptions, M5d P9's shapes: a catch in a recursive function (the deepest activation that
// catches takes it, then a shallower one, rethrown), a frame holding a backtrace() buffer
// between the throw and the catch, cleanups (destructors) that resume the unwinding
struct Counted {
    ~Counted() { sink = sink + 1; }
};
NOINLINE static void bt_frame(int n) {
    void *buf[16];
    int k = backtrace(buf, 16);
    sink = sink + k;
    Counted c;
    throw_down(n);
}
NOINLINE static long catcher(int n) {
    if (n == 0) {
        Counted c;
        bt_frame(n % 3);
        return 0;
    }
    if (n % 3 == 0) {
        try {
            return catcher(n - 1);
        } catch (const std::runtime_error &) {
            if (n % 2) throw;  // to the next catching activation
            return n;
        }
    }
    Counted c;
    return catcher(n - 1) + 1;
}
static long s_throw2() {
    long c = 0;
    for (int i = 0; i < 2000; i++) {
        try {
            c += catcher(i % 20);
        } catch (const std::exception &) {
            c += 7;
        }
    }
    return c;
}

// pthread_cancel of threads blocked in a system call, with C++ cleanups (forced unwinding
// through landing pads, M5d P9)
static void *cancel_body(void *) {
    Counted c;
    for (;;) {
        rec(3);
        pause();
    }
    return nullptr;
}
static long s_cancel() {
    long c = 0;
    for (int i = 0; i < 50; i++) {
        pthread_t t;
        pthread_create(&t, nullptr, cancel_body, nullptr);
        usleep(200);
        pthread_cancel(t);
        void *r;
        pthread_join(t, &r);
        c += r == PTHREAD_CANCELED;
    }
    return c;
}

// the program asks for %gs: refused under binCFI (M5d D7: %gs holds the shadow stack), and
// everything goes on
static long s_setgs() {
    static long gsarea[512];
    long r = syscall(SYS_arch_prctl, 0x1001 /* ARCH_SET_GS */, gsarea);
    printf("arch_prctl(ARCH_SET_GS): %s\n", r == 0 ? "ok" : strerror(errno));
    return s_throw() + thread_round() + s_longjmp();
}

static const struct {
    const char *name;
    long (*run)();
} sections[] = {
    {"longjmp", s_longjmp},   {"siglongjmp", s_siglongjmp}, {"throw", s_throw},     {"time", s_time},
    {"setcontext", s_setcontext}, {"swapcontext", s_swapcontext}, {"signals", s_signals}, {"threads", s_threads},
    {"processes", s_processes}, {"deep", s_deep},             {"xlongjmp", s_xlongjmp}, {"migrate", s_migrate},
    {"throw2", s_throw2},     {"cancel", s_cancel},         {"setgs", s_setgs},
};

static void *other;  // a return address: a valid return target
// The empty asm with a memory clobber: GCC 15 found where() free of side effects and tested
// `other` in landing() before the call, so a return to `other` would not reach the message
// (Ubuntu 26.04). Not `noipa`, which GCC 7 ignores (openSUSE Leap 15.6), inlining where().
NOINLINE static void *where() {
    __asm__ volatile("" ::: "memory");
    return __builtin_return_address(0);
}
NOINLINE static void landing() {
    void *x = where();  // `other` is this call's return address
    if (other) {
        static const char msg[] = "reached the other return site\n";
        write(1, msg, sizeof msg - 1);
        _exit(3);
    }
    other = x;
}

// A stack pivot: the return address is read from memory the shadow stack has no entry for:
// the shadow stack's top is pivot()'s own entry, and the return is a violation.
NOINLINE static void pivot(void **to) {
    __asm__ volatile("mov %0, %%rsp\n\tret" ::"r"(to) : "memory");
    __builtin_unreachable();
}

NOINLINE static void outer(int k, bool attack) {
    long r = sections[k].run();
    printf("%s %ld\n", sections[k].name, r);
    fflush(stdout);
    if (attack) __asm__ volatile("mov %0, 8(%%rbp)" ::"r"(other) : "memory");
}

int main(int argc, char **argv) {
    landing();
    const char *what = argc > 1 ? argv[1] : "all";
    if (!strcmp(what, "pivot") || !strcmp(what, "pivotbad")) {
        static void *fake[4096];  // the program's frames grow down from fake[4000]
        fake[4000] = (char *)other + (what[5] ? 1 : 0);
        pivot(&fake[4000]);
    }
    int n = sizeof sections / sizeof sections[0];
    for (int k = 0; k < n; k++)
        if (!strcmp(what, "all") ? strcmp(sections[k].name, "setgs") != 0 : !strcmp(what, sections[k].name))
            outer(k, argc > 2);
    puts("normal return");
    return 0;
}

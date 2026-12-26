// SPDX-License-Identifier: BSD-2-Clause
// M5d: control flow that leaves frames without returning, run under binCFI's shadow stack
// (tests/e2e/test_shadow_stack.py). `shadow_stack SECTION` runs one section in outer() and
// prints its result; `shadow_stack SECTION attack` then overwrites outer()'s own return
// address with another valid return site: always a violation, whatever ran in the frame
// before ("reached the other return site", exit 3, natively). `shadow_stack all` runs every
// section. `shadow_stack pivot` moves the stack pointer to a buffer holding that return site
// and returns (`pivotbad`: one byte after it); `shadow_stack forged` resumes a forged context,
// `shadow_stack inuse` one forged on a stack another thread runs on.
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
#include <sys/mman.h>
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

// coroutines switched as boost.context switches them (PHP's fibers use its x86-64 code; this
// switch is written for the test): t_jump saves the callee-saved registers on the stack it
// leaves, passes that stack pointer on as the left side's handle (t.from), loads the handle it
// resumes, and jumps to the return address saved there; a new context's first resume enters
// its function through t_start. The shadow stack follows each switch (M5d D7, docs/cases.md
// SS-14). t_on_stack runs a function on another stack and comes back (Rust's psm): calls and
// returns nest there, nothing to follow. t_victim: a return site after a call to t_jump.
struct transfer {
    void *from;
    void *data;
};
extern "C" transfer t_jump(void *to, void *data);
extern "C" transfer t_jumpm(void **to, void *data);  // t_jump, the handle loaded from *to
extern "C" void *t_make(void *top, void (*fn)(transfer));
extern "C" void t_on_stack(void *arg, void *top, void (*fn)(void *));
extern "C" char t_victim[];
__asm__(R"(
    .text
    .globl t_jump
    .type t_jump, @function
t_jump:
    lea -0x30(%rsp), %rsp
    mov %r12, 0x00(%rsp)
    mov %r13, 0x08(%rsp)
    mov %r14, 0x10(%rsp)
    mov %r15, 0x18(%rsp)
    mov %rbx, 0x20(%rsp)
    mov %rbp, 0x28(%rsp)
    mov %rsp, %rax
    mov %rdi, %rsp
    mov 0x30(%rsp), %r8
    mov 0x00(%rsp), %r12
    mov 0x08(%rsp), %r13
    mov 0x10(%rsp), %r14
    mov 0x18(%rsp), %r15
    mov 0x20(%rsp), %rbx
    mov 0x28(%rsp), %rbp
    lea 0x38(%rsp), %rsp
    mov %rsi, %rdx
    mov %rax, %rdi
    jmp *%r8
    .size t_jump, .-t_jump

    .globl t_jumpm
    .type t_jumpm, @function
t_jumpm:
    lea -0x30(%rsp), %rsp
    mov %r12, 0x00(%rsp)
    mov %r13, 0x08(%rsp)
    mov %r14, 0x10(%rsp)
    mov %r15, 0x18(%rsp)
    mov %rbx, 0x20(%rsp)
    mov %rbp, 0x28(%rsp)
    mov %rsp, %rax
    mov (%rdi), %rsp
    mov 0x30(%rsp), %r8
    mov 0x00(%rsp), %r12
    mov 0x08(%rsp), %r13
    mov 0x10(%rsp), %r14
    mov 0x18(%rsp), %r15
    mov 0x20(%rsp), %rbx
    mov 0x28(%rsp), %rbp
    lea 0x38(%rsp), %rsp
    mov %rsi, %rdx
    mov %rax, %rdi
    jmp *%r8
    .size t_jumpm, .-t_jumpm

    .globl t_make
    .type t_make, @function
t_make:
    mov %rdi, %rax
    and $-16, %rax
    lea -0x38(%rax), %rax
    mov %rsi, 0x20(%rax)
    lea t_finish(%rip), %rcx
    mov %rcx, 0x28(%rax)
    lea t_start(%rip), %rcx
    mov %rcx, 0x30(%rax)
    ret
    .size t_make, .-t_make
t_start:
    push %rbp
    jmp *%rbx
t_finish:
    ud2

    .globl t_on_stack
    .type t_on_stack, @function
t_on_stack:
    push %rbp
    push %rbx
    mov %rsp, %rbx
    mov %rsi, %rsp
    call *%rdx
    mov %rbx, %rsp
    pop %rbx
    pop %rbp
    ret
    .size t_on_stack, .-t_on_stack

    .globl t_victim
    .type t_victim, @function
t_victim:
    call t_jump
    ret
    .size t_victim, .-t_victim
)");

static void f_body(transfer t) {  // returns to its resumer with data + 1, until data < 0
    for (;;) {
        long n = (long)t.data;
        if (n < 0) break;
        sink = rec(n % 13);
        t = t_jump(t.from, (void *)(n + 1));
    }
    t_jump(t.from, (void *)-1);  // finished: never resumed
    abort();
}
static void on_stack_body(void *arg) { *(long *)arg = rec(50); }
static const size_t F_STACK = 128 * 1024;
static char f_pool[F_STACK];  // a stack reused by coroutine after coroutine, never freed
static void *f_co;
static std::atomic<int> f_turn;
static void *f_thread(void *arg) {  // threads take turns resuming one coroutine
    long id = (long)arg;
    for (int round = 0; round < 50; round++) {
        while (f_turn.load() != round * 4 + id) sched_yield();
        transfer t = t_jump(f_co, (void *)(long)round);
        f_co = t.from;
        sink = sink + (long)t.data;
        f_turn.store(round * 4 + id + 1);
    }
    return nullptr;
}
static long s_fibers() {
    long sum = 0;
    // ping-pong, then finish; the stack is freed
    char *stk = (char *)mmap(nullptr, F_STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void *c = t_make(stk + F_STACK, f_body);
    for (int i = 0; i < 1000; i++) {
        transfer t = t_jump(c, (void *)(long)i);
        c = t.from;
        sum += (long)t.data + rec(i % 5);
    }
    for (int i = 0; i < 100; i++) {  // the handle loaded from memory
        transfer t = t_jumpm(&c, (void *)(long)i);
        c = t.from;
        sum += (long)t.data;
    }
    sum += (long)t_jump(c, (void *)-1).data;
    munmap(stk, F_STACK);
    // eight coroutines in turn
    char *stks[8];
    void *cs[8];
    for (int k = 0; k < 8; k++) {
        stks[k] = (char *)mmap(nullptr, F_STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        cs[k] = t_make(stks[k] + F_STACK, f_body);
    }
    for (int i = 0; i < 200; i++)
        for (int k = 0; k < 8; k++) {
            transfer t = t_jump(cs[k], (void *)(long)(i + k));
            cs[k] = t.from;
            sum += (long)t.data;
        }
    for (int k = 0; k < 8; k++) {
        t_jump(cs[k], (void *)-1);
        munmap(stks[k], F_STACK);
    }
    // thousands created and finished, on stacks freed, and on one stack reused
    for (int i = 0; i < 3000; i++) {
        bool pool = i % 2;
        char *s2 = pool ? f_pool : (char *)mmap(nullptr, F_STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        void *c2 = t_make(s2 + F_STACK, f_body);
        transfer t = t_jump(c2, (void *)(long)i);
        sum += (long)t.data;
        t_jump(t.from, (void *)-1);
        if (!pool) munmap(s2, F_STACK);
    }
    // one coroutine resumed by four threads in turn
    stk = (char *)mmap(nullptr, F_STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    f_co = t_make(stk + F_STACK, f_body);
    sink = 0;
    f_turn.store(0);
    pthread_t th[4];
    for (long i = 0; i < 4; i++) pthread_create(&th[i], nullptr, f_thread, (void *)i);
    for (int i = 0; i < 4; i++) pthread_join(th[i], nullptr);
    sum += sink;
    t_jump(f_co, (void *)-1);
    munmap(stk, F_STACK);
    // a call made on another stack
    long r = 0;
    t_on_stack(&r, f_pool + F_STACK, on_stack_body);
    return (sum + r) & 0xffffff;
}

// many coroutines started and suspended at once: the mappings they add (binCFI: a stack's
// region is two, docs/cases.md SS-14; a stack mapped next to another may merge with it). 1 if
// at most three for each.
static long maps_count() {
    int fd = open("/proc/self/maps", O_RDONLY);
    char buf[65536];
    long n = 0, k;
    while ((k = read(fd, buf, sizeof buf)) > 0)
        for (long i = 0; i < k; i++) n += buf[i] == '\n';
    close(fd);
    return n;
}
static long s_fibermaps() {
    const int N = 64;
    static char *stks[N];
    static void *cs[N];
    long before = maps_count(), sum = 0;
    for (int k = 0; k < N; k++) {
        stks[k] = (char *)mmap(nullptr, F_STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        transfer t = t_jump(t_make(stks[k] + F_STACK, f_body), (void *)(long)k);
        cs[k] = t.from;
        sum += (long)t.data;
    }
    long added = maps_count() - before;
    for (int k = 0; k < N; k++) {
        t_jump(cs[k], (void *)-1);
        munmap(stks[k], F_STACK);
    }
    return (added <= 3 * N) + (sum == N * (N + 1) / 2) * 2;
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
    {"throw2", s_throw2},     {"cancel", s_cancel},         {"fibers", s_fibers},     {"fibermaps", s_fibermaps},
    {"setgs", s_setgs},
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

// A context forged for t_jump: saved registers (the frame pointer kept), then a return site
// after t_victim's call to t_jump, then t_victim's own return address: the other return site.
// A switch to a stack pointer no switch left starts an empty shadow stack: t_victim's return
// is a violation.
NOINLINE static void forged() {
    static void *fake[64];
    void **h = &fake[16];
    h[5] = __builtin_frame_address(0);
    h[6] = t_victim + 5;  // after `call t_jump` (5 bytes)
    h[7] = other;
    t_jump(h, nullptr);
}

// A switch forged to the first stack pointer of a coroutine running on another thread: its
// shadow stack region is in use there, and is not shared: the switch gets an empty one
// (docs/cases.md SS-14), where t_victim's return is a violation. The coroutine waits on a
// second stack (t_on_stack): the forged side runs below that first stack pointer.
static std::atomic<int> iu_state;
static char iu_stack2[F_STACK];
static void iu_wait(void *) {
    iu_state.store(1);
    for (;;) sched_yield();
}
static void iu_body(transfer) {
    t_on_stack(nullptr, iu_stack2 + F_STACK, iu_wait);
    abort();
}
static void *iu_thread(void *c) {
    t_jump(c, nullptr);
    return nullptr;
}
NOINLINE static void inuse() {
    static char stk[F_STACK];
    void **c0 = (void **)t_make(stk + F_STACK - 64, iu_body);  // room for c0[7] above it
    pthread_t th;
    pthread_create(&th, nullptr, iu_thread, c0);
    while (iu_state.load() != 1) sched_yield();
    c0[5] = __builtin_frame_address(0);
    c0[6] = t_victim + 5;
    c0[7] = other;
    t_jump(c0, nullptr);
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
    if (!strcmp(what, "forged")) forged();
    if (!strcmp(what, "inuse")) inuse();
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

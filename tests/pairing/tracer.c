// SPDX-License-Identifier: BSD-2-Clause
// Pairing tracer (tests/pairing): single-steps a process (main thread) and checks that every
// `ret` goes to the address its `call` pushed, the address the return stack buffer predicts.
//
//   tracer PROG ARGS...
//
// It keeps a stack of {slot, value}: after each call, the address of the return-address slot
// and the value the call pushed. At a ret through slot p, entries below p are dropped (frames
// left by longjmp or an exception); an entry at p must hold the address the ret goes to.
// A ret through a slot no call pushed (a signal handler returning to its restorer) is
// "untracked". A `ret $128` (c2 80 00) is counted apart, as a "jump": binCFI's jump routines
// end that way, going to the translation of the target they checked (runtime/lookup.s;
// every checked jump since header format 6). Each mismatch and untracked ret is printed as
//   mismatch <ret address> <file@offset or mapping of the ret> -> <target> expected <pushed value>
//   untracked <ret address> <file@offset or mapping of the ret> -> <target>
// and the last line is the summary:
//   steps N calls C rets R matched M untracked U mismatched X jumps J
// The exit status is the traced program's (128 + signal if it was killed).
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

struct ent {
    uint64_t slot, value;
};

static struct ent *stack;
static size_t depth, cap;

static uint64_t peek(pid_t pid, uint64_t addr, int *ok) {
    errno = 0;
    long v = ptrace(PTRACE_PEEKDATA, pid, (void *)addr, 0);
    *ok = errno == 0;
    return (uint64_t)v;
}

static void where(pid_t pid, uint64_t addr, char *out, size_t n) {
    char path[64], line[512];
    snprintf(path, sizeof path, "/proc/%d/maps", pid);
    snprintf(out, n, "?");
    FILE *f = fopen(path, "r");
    if (!f) return;
    while (fgets(line, sizeof line, f)) {
        unsigned long lo, hi, off;
        char name[400] = "";
        if (sscanf(line, "%lx-%lx %*s %lx %*s %*s %399[^\n]", &lo, &hi, &off, name) >= 3 && lo <= addr && addr < hi) {
            char *s = name;
            while (*s == ' ') s++;
            if (*s == '/') snprintf(out, n, "%s@%#lx", s, addr - lo + off);  // file offset
            else snprintf(out, n, "%s", *s ? s : "[anon]");
            break;
        }
    }
    fclose(f);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: tracer PROG ARGS...\n");
        return 2;
    }
    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        execv(argv[1], argv + 1);
        _exit(127);
    }
    int st;
    waitpid(pid, &st, 0);  // the exec stop
    ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_EXITKILL);
    unsigned long steps = 0, calls = 0, rets = 0, matched = 0, untracked = 0, mismatched = 0, jumps = 0;
    int sig = 0;
    for (;;) {
        struct user_regs_struct r;
        ptrace(PTRACE_GETREGS, pid, 0, &r);
        int ok1, ok2;
        uint64_t w0 = peek(pid, r.rip, &ok1), w1 = peek(pid, r.rip + 8, &ok2);
        unsigned char b[16];
        memcpy(b, &w0, 8);
        memcpy(b + 8, &w1, 8);
        if (!ok2) memset(b + 8, 0, 8);
        int i = 0;
        while (i < 14 && (strchr("\x66\x67\xf2\xf3\x2e\x3e\x26\x64\x65\x36\xf0", b[i]) && b[i] != 0)) i++;
        if (i < 14 && (b[i] & 0xf0) == 0x40) i++;  // REX
        int is_call = ok1 && (b[i] == 0xe8 || (b[i] == 0xff && ((b[i + 1] >> 3) & 7) == 2));
        int is_ret = ok1 && (b[i] == 0xc3 || b[i] == 0xc2);
        int is_jump = is_ret && b[i] == 0xc2 && b[i + 1] == 0x80 && b[i + 2] == 0x00;
        int delivered = sig;
        ptrace(PTRACE_SINGLESTEP, pid, 0, (void *)(long)sig);
        sig = 0;
        waitpid(pid, &st, 0);
        if (WIFEXITED(st) || WIFSIGNALED(st)) break;
        if (WIFSTOPPED(st) && WSTOPSIG(st) != SIGTRAP) {
            sig = WSTOPSIG(st);  // a signal for the program: deliver it with the next step
            continue;
        }
        steps++;
        if (delivered) continue;  // this step entered a signal handler instead
        if (!is_call && !is_ret) continue;
        struct user_regs_struct a;
        ptrace(PTRACE_GETREGS, pid, 0, &a);
        if (is_call && a.rsp == r.rsp - 8) {
            int ok;
            uint64_t v = peek(pid, a.rsp, &ok);
            if (depth == cap) {
                cap = cap ? 2 * cap : 4096;
                stack = realloc(stack, cap * sizeof *stack);
            }
            stack[depth++] = (struct ent){a.rsp, v};
            calls++;
        } else if (is_ret) {
            rets++;
            uint64_t p = r.rsp;
            // A jump routine's direct exit, `lea 8(%rsp),%rsp; ret $128`: its call's slot is
            // 8 bytes below this ret's.
            if (is_jump) p -= 8;
            while (depth && stack[depth - 1].slot < p) depth--;
            if (is_jump && depth && stack[depth - 1].slot == p) {
                depth--;
                jumps++;
            } else if (depth && stack[depth - 1].slot == p) {
                uint64_t want = stack[--depth].value;
                if (want == a.rip) {
                    matched++;
                } else {
                    char m[400];
                    where(pid, r.rip, m, sizeof m);
                    printf("mismatch %#llx %s -> %#llx expected %#llx\n", (unsigned long long)r.rip, m,
                           (unsigned long long)a.rip, (unsigned long long)want);
                    mismatched++;
                }
            } else {
                char m[400];
                where(pid, r.rip, m, sizeof m);
                printf("untracked %#llx %s -> %#llx\n", (unsigned long long)r.rip, m, (unsigned long long)a.rip);
                untracked++;
            }
        }
    }
    printf("steps %lu calls %lu rets %lu matched %lu untracked %lu mismatched %lu jumps %lu\n", steps, calls, rets,
           matched, untracked, mismatched, jumps);
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    return 128 + WTERMSIG(st);
}

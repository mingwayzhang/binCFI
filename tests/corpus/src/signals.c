/* SPDX-License-Identifier: BSD-2-Clause */
/* Signal handlers: the kernel enters program code directly, and returns via sa_restorer. */
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t usr1_count;
static sigjmp_buf recover;

static void on_usr1(int sig) {
    (void)sig;
    usr1_count++;
}

static void on_usr2_info(int sig, siginfo_t *info, void *uctx) {
    (void)uctx;
    /* Only async-signal-safe calls in a handler. */
    char msg[64];
    int n = snprintf(msg, sizeof msg, "usr2 handler: sig=%d code=%d\n", sig, info->si_code);
    ssize_t w = write(STDOUT_FILENO, msg, (size_t)n);
    (void)w;
}

static void on_fpe(int sig) {
    (void)sig;
    siglongjmp(recover, 1);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);

    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_usr2_info;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR2, &sa, NULL);

    signal(SIGFPE, on_fpe);

    for (int i = 0; i < 5; i++) raise(SIGUSR1);
    printf("usr1 handled %d times\n", (int)usr1_count);
    raise(SIGUSR2);

    /* Query the handler back: transparency means we must see our own function. */
    struct sigaction old;
    sigaction(SIGUSR1, NULL, &old);
    printf("usr1 handler is ours: %s\n", old.sa_handler == on_usr1 ? "yes" : "no");

    if (sigsetjmp(recover, 1) == 0) {
        volatile int zero = 0;
        volatile int x = 10 / zero;
        printf("not reached %d\n", x);
    } else {
        printf("recovered from SIGFPE\n");
    }
    return 0;
}

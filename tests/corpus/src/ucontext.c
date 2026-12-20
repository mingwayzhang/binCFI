/* SPDX-License-Identifier: BSD-2-Clause */
/* User contexts: makecontext/swapcontext switch stacks and enter functions through libc. */
#include <stdio.h>
#include <ucontext.h>

static ucontext_t main_ctx, co_ctx;
static char co_stack[64 * 1024];
static int shared;

static void coroutine(int start, int count) {
    for (int i = 0; i < count; i++) {
        shared = start + i * i;
        printf("coroutine yields %d\n", shared);
        swapcontext(&co_ctx, &main_ctx);
    }
    printf("coroutine done\n");
}

int main(void) {
    getcontext(&co_ctx);
    co_ctx.uc_stack.ss_sp = co_stack;
    co_ctx.uc_stack.ss_size = sizeof co_stack;
    co_ctx.uc_link = &main_ctx;
    makecontext(&co_ctx, (void (*)(void))coroutine, 2, 10, 5);
    for (int i = 0; i < 6; i++) {
        swapcontext(&main_ctx, &co_ctx);
        printf("main got %d\n", shared);
    }
    return 0;
}

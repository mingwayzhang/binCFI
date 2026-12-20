/* SPDX-License-Identifier: BSD-2-Clause */
/* Threads entered through a function pointer, thread-local storage, mutexes. */
#include <pthread.h>
#include <stdio.h>

#define NTHREADS 4
#define ITERS 100000

static __thread long tls_counter;
static __thread int tls_id = -1;
static long totals[NTHREADS];
static long shared_total;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t once = PTHREAD_ONCE_INIT;
static int once_runs;

static void init_once(void) { once_runs++; }

static void *worker(void *arg) {
    tls_id = (int)(long)arg;
    pthread_once(&once, init_once);
    for (long i = 0; i < ITERS; i++) tls_counter += (i % 7) + tls_id;
    totals[tls_id] = tls_counter;
    pthread_mutex_lock(&lock);
    shared_total += tls_counter;
    pthread_mutex_unlock(&lock);
    return (void *)(tls_counter & 0xffff);
}

int main(void) {
    pthread_t t[NTHREADS];
    for (long i = 0; i < NTHREADS; i++) pthread_create(&t[i], NULL, worker, (void *)i);
    for (int i = 0; i < NTHREADS; i++) {
        void *ret;
        pthread_join(t[i], &ret);
        printf("thread %d: total=%ld ret=%ld\n", i, totals[i], (long)ret);
    }
    printf("shared total=%ld once_runs=%d main tls_id=%d tls_counter=%ld\n", shared_total, once_runs, tls_id,
           tls_counter);
    return 0;
}

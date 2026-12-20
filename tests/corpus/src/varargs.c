/* SPDX-License-Identifier: BSD-2-Clause */
/* Variadic functions, va_list forwarding, and alloca / variable-length arrays. */
#include <alloca.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static double average(int count, ...) {
    va_list ap;
    va_start(ap, count);
    double sum = 0;
    for (int i = 0; i < count; i++) sum += va_arg(ap, double);
    va_end(ap);
    return count ? sum / count : 0;
}

static int vformat(char *buf, size_t len, const char *fmt, va_list ap) {
    return vsnprintf(buf, len, fmt, ap);
}

static int format(char *buf, size_t len, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vformat(buf, len, fmt, ap);
    va_end(ap);
    return n;
}

__attribute__((noinline)) static unsigned checksum_alloca(int n) {
    unsigned char *p = alloca((size_t)n);
    for (int i = 0; i < n; i++) p[i] = (unsigned char)(i * 31 + 7);
    unsigned s = 0;
    for (int i = 0; i < n; i++) s = s * 33 + p[i];
    return s;
}

__attribute__((noinline)) static long vla_sum(int n) {
    long v[n];
    for (int i = 0; i < n; i++) v[i] = (long)i * i;
    long s = 0;
    for (int i = 0; i < n; i++) s += v[i];
    return s;
}

int main(void) {
    printf("avg = %.3f\n", average(5, 1.5, 2.5, 3.5, 4.5, 100.25));
    char buf[128];
    int n = format(buf, sizeof buf, "%s-%d-%05.1f-%c-%lx", "fmt", 42, 3.14159, 'z', 0xdeadbeefUL);
    printf("formatted (%d): %s\n", n, buf);
    for (int k = 1; k <= 4096; k *= 4) printf("alloca(%d) = %u, vla(%d) = %ld\n", k, checksum_alloca(k), k, vla_sum(k));
    return 0;
}

// SPDX-License-Identifier: BSD-2-Clause
/* PCRE2's JIT through the system's library, for tests/e2e/test_jit_system.py.

   Built with -DW=8, 16 or 32 and linked against libpcre2-W.so.0. It declares the part of
   PCRE2's API it uses (pcre2.h is in the -dev package, not needed here). Every case is matched
   by the JIT and by the interpreter (PCRE2_NO_JIT), all matches from start to end of its
   subject; the two must agree. The cases reach the features whose JIT code calls back into
   the library: callouts, Unicode properties, \X, script runs, (*SKIP:NAME), caseless
   back references, the JIT stack growing, partial matching and invalid UTF.

   Modes: match (one line per case, then how many cases the JIT compiled), threads, signals,
   fork, churn (each prints one line). Without JIT memory (a program not opted in, under
   binCFI's deny mode) every case falls back to the interpreter: the same lines, "jit 0/N". */
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#if W == 8
typedef uint8_t cu;
#elif W == 16
typedef uint16_t cu;
#elif W == 32
typedef uint32_t cu;
#else
#error "W must be 8, 16 or 32"
#endif
#define CAT_(a, b) a##_##b
#define CAT(a, b) CAT_(a, b)
#define F(name) CAT(pcre2_##name, W)

/* pcre2.h, PCRE2 10.42 (the values have not changed since 10.00) */
#define CASELESS 0x00000008u
#define MULTILINE 0x00000400u
#define UCP 0x00020000u
#define UTF 0x00080000u
#define MATCH_INVALID_UTF 0x04000000u
#define JIT_COMPLETE 0x00000001u
#define JIT_PARTIAL_HARD 0x00000004u
#define PARTIAL_HARD 0x00000020u
#define SUBSTITUTE_GLOBAL 0x00000100u
#define NO_JIT 0x00002000u
#define INFO_JITSIZE 10
#define CONFIG_JIT 1
#define ERROR_NOMATCH (-1)
#define ERROR_PARTIAL (-2)

typedef size_t psize;
void *F(compile)(const cu *, psize, uint32_t, int *, psize *, void *);
int F(jit_compile)(void *, uint32_t);
void F(code_free)(void *);
int F(pattern_info)(const void *, uint32_t, void *);
void *F(match_data_create_from_pattern)(const void *, void *);
void F(match_data_free)(void *);
int F(match)(const void *, const cu *, psize, psize, uint32_t, void *, void *);
int F(jit_match)(const void *, const cu *, psize, psize, uint32_t, void *, void *);
psize *F(get_ovector_pointer)(void *);
const cu *F(get_mark)(void *);
void *F(match_context_create)(void *);
void F(match_context_free)(void *);
int F(set_callout)(void *, int (*)(void *, void *), void *);
void *F(jit_stack_create)(psize, psize, void *);
void F(jit_stack_assign)(void *, void *(*)(void *), void *);
int F(config)(uint32_t, void *);
int F(substitute)(const void *, const cu *, psize, psize, uint32_t, void *, void *, const cu *, psize, cu *, psize *);

struct callout_block { /* version 0's fields */
    uint32_t version, number, capture_top, capture_last;
    psize *ovector;
    const cu *mark, *subject;
    psize length, start, position;
};

/* Code points as code units of width W (UTF-8, UTF-16 or UTF-32). An INVALID code point is
   a sequence no UTF accepts: a lone 0xff byte, a lone low surrogate, a value past 0x10ffff. */
#define INVALID 0xffffffffu
static psize encode(const uint32_t *cp, size_t n, cu *out) {
    psize k = 0;
    for (size_t i = 0; i < n; i++) {
        uint32_t c = cp[i];
#if W == 8
        if (c == INVALID) out[k++] = 0xff;
        else if (c < 0x80) out[k++] = (cu)c;
        else if (c < 0x800) out[k++] = (cu)(0xc0 | c >> 6), out[k++] = (cu)(0x80 | (c & 0x3f));
        else if (c < 0x10000)
            out[k++] = (cu)(0xe0 | c >> 12), out[k++] = (cu)(0x80 | (c >> 6 & 0x3f)), out[k++] = (cu)(0x80 | (c & 0x3f));
        else
            out[k++] = (cu)(0xf0 | c >> 18), out[k++] = (cu)(0x80 | (c >> 12 & 0x3f)), out[k++] = (cu)(0x80 | (c >> 6 & 0x3f)),
            out[k++] = (cu)(0x80 | (c & 0x3f));
#elif W == 16
        if (c == INVALID) out[k++] = 0xdc00;
        else if (c < 0x10000) out[k++] = (cu)c;
        else c -= 0x10000, out[k++] = (cu)(0xd800 | c >> 10), out[k++] = (cu)(0xdc00 | (c & 0x3ff));
#else
        out[k++] = c == INVALID ? 0x110000 : c;
#endif
    }
    return k;
}

/* A UTF-8 C string (with \377 for INVALID) as code points. */
static size_t decode(const char *s, uint32_t *cp) {
    const unsigned char *p = (const unsigned char *)s;
    size_t n = 0;
    while (*p) {
        uint32_t c = *p++;
        if (c == 0xff) c = INVALID;
        else if (c >= 0xf0) c = (c & 7) << 18 | (p[0] & 0x3fu) << 12 | (p[1] & 0x3fu) << 6 | (p[2] & 0x3fu), p += 3;
        else if (c >= 0xe0) c = (c & 15) << 12 | (p[0] & 0x3fu) << 6 | (p[1] & 0x3fu), p += 2;
        else if (c >= 0xc0) c = (c & 31) << 6 | (p[0] & 0x3fu), p += 1;
        cp[n++] = c;
    }
    return n;
}

struct test {
    const char *pattern; /* ASCII; other characters as \x{...} */
    uint32_t options;
    const char *subject; /* UTF-8; "@long" builds a long one */
};

static const struct test tests[] = {
    {"(\\d+)-(\\d+)", 0, "tel 12-345 or 6-7"},
    {"^(?:(a)|b)(?(1)A|B)$", 0, "aA"},
    {"\\((?:[^()]++|(?R))*\\)", 0, "x (a(b)c(d(e)f)) (g y"},                    /* recursion */
    {"(?<=\\d{3})(?<!999)foo", 0, "123foo 999foo 12foo 456foo"},                /* lookbehind */
    {"(?<y>\\d{4})-(?<m>\\d\\d)-(?<d>\\d\\d)", 0, "on 2026-12-24, 1999-01-02."}, /* named groups */
    {"a++b|(?>a+)c|foo\\Kbar(?=baz)", 0, "aaac aab foobarbaz"},                 /* possessive, atomic, \K */
    {"(?C1)ab(?C2)c(?C\"str\")d|(?C3)x", 0, "xxabcd abce x"},                   /* callouts */
    {"(?i)stra\\x{df}e", UTF, "Straße STRAẞE strasse"},                         /* caseless, other case */
    {"(?i)(\\w+) \\1", UTF | UCP, "σίσυφος ΣΊΣΥΦΟΣ ab AB"},                      /* caseless back reference, UTF */
    {"(?i)(abc)\\1", 0, "abcABC abcabd"},                                       /* caseless back reference */
    {"(?i)[k]+", UTF | UCP, "kKK x"},                                           /* the Kelvin sign */
    {"\\p{Lu}\\p{Ll}+\\s\\p{Greek}+", UTF, "Hello κόσμε, World мир"},           /* Unicode properties */
    {"\\p{Nd}+\\P{L}*", UTF, "x٣٤5! ab 7"},
    {"[\\p{Han}\\p{Hiragana}]+", UTF, "日本語のテキスト and 中文"},
    {"^\\X\\X\\X$", UTF, "e\xcc\x81\xf0\x9f\x87\xaf\xf0\x9f\x87\xb5" "a"},  /* \X: e + U+0301, a flag, a */
    {"\\X", 0, "ab\r\nc"},                                                      /* \X without UTF */
    {"\\X\\X", UTF | MATCH_INVALID_UTF, "e\xcc\x81\377a\xcc\x88" "b"},           /* \X in invalid UTF */
    {"(*sr:\\d+)", UTF, "12٣4 567"},                                            /* script runs */
    {"(*sr:\\w+)", 0, "abc def"},
    {"(*MARK:A)a(*SKIP:A)b|ac|(*MARK:B)x(*PRUNE)y", 0, "ac ab xy"},             /* marks, (*SKIP:NAME) */
    {"(a|ab)*c", 0, "@long"},                                                   /* the JIT stack grows */
    {"abc\\d+", PARTIAL_HARD, "xxabc12"},                                       /* partial matching */
    {"\\w+", UTF | MATCH_INVALID_UTF, "ab\377cd é\377f"},                       /* invalid UTF */
    {"(?m)^\\w+$|\\R|\\h+", 0, "ab\ncd\r\n\t e"},                                /* newlines, \R, \h */
    {"needle\\d", 0, "@haystack"},                                              /* the first character search */
};
#define NTESTS (sizeof tests / sizeof tests[0])

static void *code[NTESTS];
static cu *subject[NTESTS];
static psize length[NTESTS];
static int jitted[NTESTS];
static __thread void *stack; /* a JIT stack serves one thread at a time */

static int callout(void *block, void *data) {
    struct callout_block *b = block;
    unsigned long *trace = data;
    *trace = *trace * 31 + b->number * 1000 + b->position;
    return b->number == 3 ? 1 : 0; /* callout 3 fails its branch */
}

static void prepare(void) {
    static uint32_t cp[1 << 21];
    for (size_t i = 0; i < NTESTS; i++) {
        size_t n;
        if (!strcmp(tests[i].subject, "@long")) {
            for (n = 0; n < 60000; n += 2) cp[n] = 'a', cp[n + 1] = 'b';
            cp[n++] = 'c';
        } else if (!strcmp(tests[i].subject, "@haystack")) {
            for (n = 0; n < 1000000; n++) cp[n] = "needlx"[n % 6];
            cp[n++] = 'n', cp[n++] = 'e', cp[n++] = 'e', cp[n++] = 'd', cp[n++] = 'l', cp[n++] = 'e', cp[n++] = '7';
        } else {
            n = decode(tests[i].subject, cp);
        }
        subject[i] = malloc((n * 4 + 1) * sizeof(cu));
        length[i] = encode(cp, n, subject[i]);
    }
}

/* NULL if this PCRE2 does not know the pattern's syntax or options (script runs: 10.33,
   invalid UTF: 10.34; RHEL 8 has 10.32) */
static void *compile(size_t i, int *jit) {
    cu pat[256];
    psize n = 0, off;
    int err;
    for (const char *p = tests[i].pattern; *p; p++) pat[n++] = (cu)*p;
    void *c = F(compile)(pat, n, tests[i].options & ~PARTIAL_HARD, &err, &off, 0);
    *jit = 0;
    if (!c) return 0;
    F(jit_compile)(c, tests[i].options & PARTIAL_HARD ? JIT_PARTIAL_HARD : JIT_COMPLETE);
    size_t size = 0;
    F(pattern_info)(c, INFO_JITSIZE, &size);
    *jit = size > 0;
    return c;
}

/* All matches of case i, as text; `opts` is 0 (the JIT, if compiled) or NO_JIT. */
static size_t run(size_t i, void *c, uint32_t opts, int direct, char *out, size_t cap) {
    void *md = F(match_data_create_from_pattern)(c, 0);
    void *mc = F(match_context_create)(0);
    unsigned long trace = 0;
    F(set_callout)(mc, callout, &trace);
    F(jit_stack_assign)(mc, 0, stack);
    size_t k = 0;
    psize start = 0;
    uint32_t mopts = opts | (tests[i].options & PARTIAL_HARD);
    for (int m = 0; m < 20 && start <= length[i]; m++) {
        int rc = direct ? F(jit_match)(c, subject[i], length[i], start, mopts, md, mc)
                        : F(match)(c, subject[i], length[i], start, mopts, md, mc);
        psize *ov = F(get_ovector_pointer)(md);
        k += (size_t)snprintf(out + k, cap - k, " %d", rc);
        if (rc == ERROR_PARTIAL) k += (size_t)snprintf(out + k, cap - k, ":%zu-%zu", (size_t)ov[0], (size_t)ov[1]);
        if (rc <= 0) break;
        for (int g = 0; g < rc; g++)
            k += (size_t)snprintf(out + k, cap - k, ov[2 * g] == ~(psize)0 ? ":-" : ":%zu-%zu", (size_t)ov[2 * g], (size_t)ov[2 * g + 1]);
        const cu *mark = F(get_mark)(md);
        if (mark) k += (size_t)snprintf(out + k, cap - k, "(*%c)", (char)mark[0]);
        start = ov[1] > ov[0] ? ov[1] : ov[1] + 1;
    }
    k += (size_t)snprintf(out + k, cap - k, " callouts %lx", trace);
    if (i == 0) { /* pcre2_substitute matches through the JIT too */
        cu rep[] = {'<', '$', '2', '$', '1', '>'}, buf[256];
        psize len = 256;
        int rc = F(substitute)(c, subject[i], length[i], 0, opts | SUBSTITUTE_GLOBAL, md, mc, rep, 6, buf, &len);
        k += (size_t)snprintf(out + k, cap - k, " substitute %d:", rc);
        for (psize j = 0; rc >= 0 && j < len; j++) out[k++] = (char)buf[j];
        out[k] = 0;
    }
    F(match_data_free)(md);
    F(match_context_free)(mc);
    return k;
}

static unsigned long check(void **codes, int *jit, int print) {
    unsigned long h = 1469598103934665603ul;
    for (size_t i = 0; i < NTESTS; i++) {
        static __thread char a[4096], b[4096], d[4096];
        if (!codes[i]) {
            if (print) printf("case %zu: not supported here\n", i);
            continue;
        }
        run(i, codes[i], 0, 0, a, sizeof a);
        run(i, codes[i], NO_JIT, 0, b, sizeof b);
        if (strcmp(a, b)) printf("case %zu: JIT%s, interpreter%s\n", i, a, b);
        if (jit[i]) {
            run(i, codes[i], 0, 1, d, sizeof d);
            if (strcmp(a, d)) printf("case %zu: pcre2_jit_match%s, pcre2_match%s\n", i, d, a);
        }
        if (print) printf("case %zu:%s\n", i, a);
        for (char *p = a; *p; p++) h = (h ^ (unsigned char)*p) * 1099511628211ul;
    }
    return h;
}

static unsigned long expected;
static void *worker(void *arg) {
    (void)arg;
    stack = F(jit_stack_create)(32 * 1024, 64 * 1024 * 1024, 0);
    void *own[NTESTS];
    int jit[NTESTS];
    unsigned long bad = 0;
    for (int round = 0; round < 3; round++) {
        for (size_t i = 0; i < NTESTS; i++) own[i] = compile(i, &jit[i]);
        bad += check(own, jit, 0) != expected;
        bad += check(code, jitted, 0) != expected; /* shared with the other threads */
        for (size_t i = 0; i < NTESTS; i++) F(code_free)(own[i]);
    }
    return (void *)bad;
}

static volatile long ticks;
static int small_jit;
static void *small, *small_md;
static cu small_subject[] = {'x', 'y', '4', '2'};
static void alarm_handler(int sig) {
    (void)sig;
    ticks++;
    if (small_jit && F(match)(small, small_subject, 4, 0, 0, small_md, 0) != 1) _exit(3); /* JIT code inside a handler */
}

#ifdef PLAIN
__attribute__((used)) static const char variant[] = "plain"; /* another build-id */
#endif

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    const char *mode = argc > 1 ? argv[1] : "match";
    uint32_t has_jit = 0;
    F(config)(CONFIG_JIT, &has_jit);
    if (!has_jit) return puts("no JIT support"), 0;
    prepare();
    stack = F(jit_stack_create)(32 * 1024, 64 * 1024 * 1024, 0);
    int n = 0, total = 0;
    for (size_t i = 0; i < NTESTS; i++) code[i] = compile(i, &jitted[i]), n += jitted[i], total += code[i] != 0;
    expected = check(code, jitted, !strcmp(mode, "match"));
    if (!strcmp(mode, "match")) {
        printf("jit %d/%d\n", n, total);
    } else if (!strcmp(mode, "threads")) {
        pthread_t t[8];
        unsigned long bad = 0;
        for (int i = 0; i < 8; i++) pthread_create(&t[i], 0, worker, 0);
        for (int i = 0; i < 8; i++) {
            void *r;
            pthread_join(t[i], &r);
            bad += (unsigned long)r;
        }
        printf("threads: %lu different, jit %d/%d\n", bad, n, total);
    } else if (!strcmp(mode, "signals")) {
        cu pat[] = {'\\', 'd', '+'};
        int err;
        psize off;
        small = F(compile)(pat, 3, 0, &err, &off, 0);
        F(jit_compile)(small, JIT_COMPLETE);
        size_t size = 0;
        F(pattern_info)(small, INFO_JITSIZE, &size);
        small_jit = size > 0; /* the interpreter may call malloc: not in a handler */
        small_md = F(match_data_create_from_pattern)(small, 0);
        signal(SIGALRM, alarm_handler);
        struct itimerval it = {{0, 50}, {0, 50}};
        setitimer(ITIMER_REAL, &it, 0);
        unsigned long bad = 0;
        for (int round = 0; round < 20; round++) bad += check(code, jitted, 0) != expected;
        memset(&it, 0, sizeof it);
        setitimer(ITIMER_REAL, &it, 0);
        printf("signals: %lu different, interrupted: %d, jit %d/%d\n", bad, ticks > 20, n, total);
    } else if (!strcmp(mode, "fork")) {
        pid_t p = fork();
        if (!p) _exit(check(code, jitted, 0) == expected ? 0 : 1);
        for (size_t i = 0; i < NTESTS; i++) F(code_free)(code[i]); /* the parent's zones go, the child's stay */
        int st;
        waitpid(p, &st, 0);
        for (size_t i = 0; i < NTESTS; i++) code[i] = compile(i, &jitted[i]);
        printf("fork: child %s, parent %s, jit %d/%d\n", WIFEXITED(st) && !WEXITSTATUS(st) ? "same" : "different",
               check(code, jitted, 0) == expected ? "same" : "different", n, total);
    } else if (!strcmp(mode, "churn")) {
        /* sljit frees a chunk when its last code goes: zones made and removed */
        unsigned long bad = 0;
        for (int round = 0; round < 300; round++) {
            size_t i = (size_t)round % NTESTS;
            int jit;
            F(code_free)(code[i]);
            code[i] = compile(i, &jit);
            bad += jit != jitted[i];
        }
        printf("churn: %lu different, %s, jit %d/%d\n", bad, check(code, jitted, 0) == expected ? "same" : "different", n, total);
    }
    return 0;
}

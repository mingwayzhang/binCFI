/* SPDX-License-Identifier: 0BSD */
/* binCFI runtime inside the instrumented ld.so (docs/design.md, M3).
 *
 * It keeps the global translation table (GTT): the address ranges of every module in the
 * process and, for rewritten modules, where their two module translation tables (MTTs) are.
 * ld.so's own system calls keep it current: rewrite/ldso.py replaces ld.so's openat, mmap,
 * munmap and close `syscall` instructions with calls to the rt_* hooks below, and ld.so's
 * entry point runs rt_init first. The two dispatchers answer cross-module lookups from every
 * rewritten module (their addresses are written into each module's link page when the
 * module is mapped).
 *
 * Freestanding: no libc, no global or static variables (all state is in struct state, in
 * ld.so's data segment, read-only except while a hook updates it), PC-relative addressing
 * only, general-purpose registers only. rewrite/ldso.py compiles this file with `gcc -S`
 * and assembles it into ld.so's code segment together with rt.s.
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef int i32;
typedef unsigned short u16;
typedef unsigned char u8;

#define HID __attribute__((visibility("hidden")))

#ifndef STATE_SIZE
#error "STATE_SIZE must be defined (bytes of ld.so's data segment after the link page)"
#endif

/* Defined in the generated assembly (rewrite/emit.py, rewrite/ldso.py). */
extern char __bincfi_base[] HID;          /* ld.so's load base */
extern char __bincfi_header[] HID;        /* ld.so's own binCFI header */
extern char __bincfi_rt_state[] HID;      /* struct state */
extern char __bincfi_dispatch_ret[] HID;  /* rt.s wrappers around rt_dispatch */
extern char __bincfi_dispatch_call[] HID;
extern char __bincfi_dispatch_ijmp[] HID;
extern char __bincfi_dispatch_jcall[] HID;
extern char __bincfi_dispatch_jijmp[] HID;
extern char __bincfi_sys_generic[] HID;   /* rt.s wrapper around rt_syscall */
extern char __bincfi_rt_start[] HID;      /* ld.so's new entry point (rt.s) */
extern char __bincfi_rt_orig_entry[] HID; /* ld.so's original entry point, absolute */
extern char __bincfi_vdso_tramp[] HID;    /* rt.s: NVDSO trampolines, VDSO_STRIDE bytes apart */
extern char __bincfi_sig_tramp[] HID;     /* rt.s: the handler the kernel enters (rt_sig_enter) */
extern char __bincfi_sys_plain[] HID;     /* rt.s: the generic hook's own `syscall` (rt_sig_enter) */
extern char __bincfi_child_init[] HID;    /* rt.s: a clone-family child's first code (rt_clone_child) */
extern char __bincfi_ss_entry[] HID;      /* rt.s: the shadow stack hooks' entry (rt_ss_hook) */
extern char __bincfi_seg[] HID, __bincfi_end[] HID; /* this copy's binCFI code (rewrite/emit.py) */

enum {
    SYS_write = 1, SYS_close = 3, SYS_fstat = 5, SYS_mmap = 9, SYS_mprotect = 10, SYS_munmap = 11,
    SYS_rt_sigprocmask = 14, SYS_pread64 = 17, SYS_getuid = 102, SYS_exit_group = 231,
    SYS_openat = 257, SYS_dup3 = 292, SYS_getpid = 39, SYS_getcwd = 79, SYS_open = 2, SYS_execve = 59,
    SYS_readlink = 89, SYS_fgetxattr = 193, SYS_readlinkat = 267, SYS_execveat = 322, SYS_pkey_mprotect = 329,
    SYS_gettid = 186, SYS_tgkill = 234, SYS_rt_sigaction = 13, SYS_exit = 60, SYS_arch_prctl = 158,
    SYS_prlimit64 = 302, SYS_personality = 135, SYS_prctl = 157, SYS_rseq = 334,
};
#define RSEQ_SIG 0x53053053u /* the only rseq signature allowed (rewrite/rseq.py) */
#define RSEQ_AREA 2048       /* the translated rseq descriptors in a link page (rewrite/rseq.py) */
enum { PR_SET_SYSCALL_USER_DISPATCH = 59, PR_SYS_DISPATCH_OFF = 0, READ_IMPLIES_EXEC = 0x400000 };
enum { ARCH_SET_GS = 0x1001 };
enum { MAP_PRIVATE = 2, MAP_ANONYMOUS = 0x20, MAP_NORESERVE = 0x4000, MAP_FIXED_NOREPLACE = 0x100000 };
enum { SYS_getrandom = 318 };
enum { PROT_NONE = 0, PROT_READ = 1, PROT_WRITE = 2, PROT_EXEC = 4 };
enum { EPERM = 1, ESRCH = 3, ENOMEM = 12, EACCES = 13, EEXIST = 17, EINVAL = 22, ENOSYS = 38 };
enum { O_RDONLY = 0, O_WRONLY = 1, O_CREAT = 0x40, O_APPEND = 0x400, O_CLOEXEC = 0x80000 };
enum { AT_FDCWD = -100 };
enum { AT_PHDR = 3, AT_PHNUM = 5, AT_BASE = 7, AT_ENTRY = 9, AT_SECURE = 23, AT_EXECFN = 31, AT_SYSINFO_EHDR = 33 };
enum { PT_LOAD = 1, PT_NOTE = 4, PT_PHDR = 6, PT_BINCFI = 0x62434649 };
enum { PAGE = 4096 };

#define FORMAT 11
#define FLAG_STATIC 4 /* header flags: a static program carrying this runtime (rewrite/ldso.py) */
#define FLAG_FFI 8    /* header flags: libffi, closure entries in ffi[] (rewrite/libffi.py) */
#define FLAG_DEBUG 32 /* header flags: this runtime honours BINCFI_DEBUG_SS */
#define FLAG_FFI_CARRY 64 /* libffi before 3.3: ffi[0] takes CF; ffi[1], ffi[2]: stc, clc stubs to it */
#define MAP_FFI 0x1000000 /* mmap flags bit libffi's copy sets on its requests (rewrite/libffi.py) */
#define STATE_MAGIC 0x5254494643424eUL /* "NBCFITR" */

/* The binCFI header of a rewritten module (rewrite/emit.py, format 11). */
struct hdr {
    char magic[8];
    u32 format, flags;
    u32 mtt_ret, ret_log2;
    u32 mtt_call, call_log2;
    u32 code_lo, code_hi;
    u32 segment, span;
    u32 r_ret, r_plt, r_icall, r_ij;
    u32 link, data_size;
    u32 r_tail, r_jtab, relaxed;
    u32 ffi[3]; /* FLAG_FFI: libffi's closure entries (rewrite/libffi.py), 0 if unused */
    u8 bid_len;
    u8 bid[31];
    u32 sys, sys_size; /* struct syssite[sys_size / 16]: the generic-hook system-call sites */
    u32 lp, lp_size;   /* {u32 start, end, pad}[lp_size / 12]: call sites with a landing pad (M5d P9) */
    u32 jit_engine;    /* the JIT engine this module belongs to, 0 for none (jit.c) */
    u32 jit_engines;   /* a program's opt-in: bit id-1 per engine it enables (`bincfi jit enable`) */
    u32 jit, jit_size; /* the module's JIT record (jit.c struct jitrec), 0 for none */
};
_Static_assert(sizeof(struct hdr) == 160, "binCFI header size");

/* A generic-hook `syscall` site (rewrite/emit.py, the system-call site table), module offsets:
   the site, its translation, the return address of its call to __bincfi_syscall, and the
   translation of the next instruction. Entries are in address order, and translations are
   emitted in that order: sorted by every field. */
struct syssite { u32 site, xlat, ret, next; };

/* K_ANON: executable memory a program mapped itself (JIT code): not instrumented, treated
   like an original module. K_FFI: memory libffi mapped for its closures' trampolines,
   without PROT_EXEC: a branch there is interpreted (ffi_target), never run. K_JIT: a JIT
   engine's zone, made from a verified allocation site of one of its modules in a process
   whose program enables the engine; only that engine's modules may call into it (jit.c). */
enum { K_FREE, K_REWRITTEN, K_ORIGINAL, K_VDSO, K_ANON, K_FFI, K_JIT };
/* CLS_IJMP: an indirect jump the analysis could not label (not a tail call, not a jump-table
   dispatch) may reach either class: CALL first, then RET (docs/design.md, "Policy"). Tail
   calls and jump-table dispatches use CLS_CALL. CLS_JCALL: an engine module's indirect call
   or tail call, CLS_CALL that may also enter its engine's zones; CLS_JIJMP: an engine
   module's indirect jump, CLS_IJMP that may also enter them (jit.c). */
enum { CLS_RET = 0, CLS_CALL = 1, CLS_IJMP = 2, CLS_JCALL = 3, CLS_JIJMP = 4 };
#define JIT_MARK (1UL << 63) /* rt_dispatch's result for a zone: go there natively */
enum { MODE_WARN = 0, MODE_QUIET = 1, MODE_DENY = 2 };
enum { FOLLOW_ON = 0, FOLLOW_WARN = 1, FOLLOW_OFF = 2 }; /* BINCFI_FOLLOW_EXEC */

/* A GTT entry: absolute [lo, hi), load bias, the MTTs and the binCFI header (module-relative);
   linked: its link page is filled (fill_link); engine: a rewritten module's jit_engine, or a
   zone's engine (K_JIT). */
struct mod {
    u64 lo, hi, base;
    u32 kind, mtt_ret, ret_log2, mtt_call, call_log2, hdr, linked, engine;
};

#define MAXMODS 512
#define MAXLOADS 12
#define MAXFDS 32
#define MAXPATH 256
/* The vDSO's functions that rewritten code may call: each through its trampoline in rt.s,
   which calls the function and returns through the caller's __bincfi_ret (the shadow stack,
   or the table), so the vDSO never returns into original code. */
#define NVDSO 16
#define VDSO_STRIDE 16

struct load { u64 off, vaddr, filesz, memsz; };

/* A file ld.so opened that is an x86-64 ELF module, until ld.so closes it. */
struct fdent {
    i32 fd, kind, registered, nload;
    u64 base, hdr_vaddr;
    struct load load[MAXLOADS];
    struct hdr hdr; /* K_REWRITTEN */
    char path[MAXPATH];
};

struct state {
    u64 magic;
    u32 seq; /* odd while the table is being changed */
    i32 nmods;
    u64 vdso_fn[NVDSO]; /* at offset 16: rt.s reads it (__bincfi_rt_state+16) */
    i32 nvdso, pad0;
    i32 mode, secure, nwarned, pad;
    struct mod mods[MAXMODS]; /* sorted by lo, disjoint */
    struct fdent fds[MAXFDS];
    u32 warned[256]; /* hashes of the paths already warned about */
    char store[512]; /* store root, empty if none */
    char log[512];   /* BINCFI_LOG=FILE, absolute (logto LOG_FILE) */
    char loader[256]; /* this loader's path, for exec following; empty: not followed */
    char main[256];   /* the program's path when ld.so was run as the program (/proc/self/exe) */
    i32 follow, main_pending, anon_warned, nanon;
    u64 sig_orig[65], sig_xlat[65]; /* per signal: the handler the program gave, its translation */
    u64 sig_r10[65];                /* and %r10 for it: a libffi closure's trampoline, else 0 */
    i32 debug_ss;    /* BINCFI_DEBUG_SS (debug loaders only): report shadow stack events */
    i32 pad1;
    u64 ss_bytes;    /* RLIMIT_STACK: the main thread's shadow stack size, and threads' without a clone3 size */
    u64 registry;    /* the registry of shadow stack regions (struct registry) */
    u64 vdso_lo, vdso_hi; /* the vDSO's pages (add_mod splits an image's entry around them) */
    const char **argv0_slot; /* `ld.so --argv0 A PROG`: the program's argv[0] slot, set to */
    const char *argv0;       /* argv0 when the program is opened (rt_openat; LDR-13) */
    const char **argv;       /* ld.so run as the program: its argument vector (argc entries) */
    i64 argc;                /* and environment, for a static program run as glibc 2.34 */
    char **envp;             /* and later run one (rt_openat, static_main; LDR-15) */
    u32 jit_engines;         /* the main program's opt-in (its header's jit_engines): engines */
                             /* whose modules may make and use JIT code in this process */
    u32 jit_noted;           /* jit.c said once that an engine's request was not opted in */
    i32 logto, pad3;         /* where messages go: LOG_AUTO, LOG_STDERR, LOG_SYSLOG, LOG_FILE (log) */
    char syslog[108];        /* BINCFI_SYSLOG: the syslog socket; empty for /dev/log */
};

/* JIT engines: everything is in jit.c, included at the end of this file; these are its only
   entry points (docs/design.md, "JIT engines"). */
static void jit_open(const struct state *s, u64 base, const struct hdr *h);
static u64 jit_dispatch(const struct mod *m, u64 target, i64 cls, u64 caller);
static int jit_exec_request(struct state *s, i64 nr, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5, i64 a6, u64 site, i64 *r);
static int zone_cut(struct mod *m, u64 lo, u64 hi, struct mod *right);
static void jit_gate_miss(u64 r, u64 engine);
__attribute__((noreturn)) static void jit_sigreturn(u64 rip);
/* struct state is read-only except during an update; the last page of the area stays
   writable and holds the lock that serialises updates (ld.so's own hooks run under its load
   lock, but since M5 any thread's mmap, mprotect and munmap can update the GTT). */
#define STATE_RO (STATE_SIZE - PAGE)
_Static_assert(sizeof(struct state) <= STATE_RO, "struct state does not fit in STATE_SIZE");
_Static_assert(__builtin_offsetof(struct state, vdso_fn) == 16, "rt.s reads vdso_fn at offset 16");

static inline struct state *ST(void) { return (struct state *)__bincfi_rt_state; }

/* -- system calls, memory, strings ------------------------------------------------------- */

static inline i64 sc6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 r10 __asm__("r10") = d;
    register i64 r8 __asm__("r8") = e;
    register i64 r9 __asm__("r9") = f;
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
#define sc0(n) sc6(n, 0, 0, 0, 0, 0, 0)
#define sc1(n, a) sc6(n, (i64)(a), 0, 0, 0, 0, 0)
#define sc2(n, a, b) sc6(n, (i64)(a), (i64)(b), 0, 0, 0, 0)
#define sc3(n, a, b, c) sc6(n, (i64)(a), (i64)(b), (i64)(c), 0, 0, 0)
#define sc4(n, a, b, c, d) sc6(n, (i64)(a), (i64)(b), (i64)(c), (i64)(d), 0, 0)

HID void *memset(void *d, int c, u64 n) {
    u8 *p = d;
    while (n--) *p++ = (u8)c;
    return d;
}

HID void *memcpy(void *d, const void *s, u64 n) {
    u8 *p = d;
    const u8 *q = s;
    while (n--) *p++ = *q++;
    return d;
}

static u64 slen(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}

static int prefix(const char *s, const char *p) {
    while (*p)
        if (*s++ != *p++) return 0;
    return 1;
}

/* Append `s` to buf (capacity cap, always NUL-terminated); returns the new length. */
static u64 cat(char *buf, u64 len, u64 cap, const char *s) {
    while (*s && len + 1 < cap) buf[len++] = *s++;
    buf[len] = 0;
    return len;
}

static u16 rd16(const u8 *p) { u16 v; __builtin_memcpy(&v, p, 2); return v; }
static u32 rd32(const u8 *p) { u32 v; __builtin_memcpy(&v, p, 4); return v; }
static u64 rd64(const u8 *p) { u64 v; __builtin_memcpy(&v, p, 8); return v; }

static u32 hash(const char *s) {
    u32 h = 2166136261u;
    while (*s) h = (h ^ (u8)*s++) * 16777619u;
    return h ? h : 1;
}

/* -- messages ---------------------------------------------------------------------------- */

/* Where messages go (docs/usage.md section 5; docs/cases.md LDR-29). A message must never
   change what a program does, and fd 2 is not always a terminal: a program may have put a pipe
   there that its parent reads as a protocol (Wireshark's dumpcap child writes its sync pipe to
   fd 2), or a test may compare its stderr. So by default (LOG_AUTO) a note goes to fd 2 only
   when fd 2 is a terminal, else to syslog (dropped if there is none: no file of the program's
   is ever written). A message that ends the process also goes to fd 2, so that whoever started
   it can see why it stopped. BINCFI_LOG=stderr, syslog or a file chooses one channel for all. */
enum { LOG_AUTO, LOG_STDERR, LOG_SYSLOG, LOG_FILE };
enum { SYS_writev = 20, SYS_ioctl = 16, SYS_socket = 41, SYS_connect = 42, SYS_sendmsg = 46 };
enum { TCGETS = 0x5401, AF_UNIX = 1, SOCK_STREAM = 1, SOCK_DGRAM = 2, SOCK_NONBLOCK = 0x800, SOCK_CLOEXEC = 0x80000 };
enum { MSG_DONTWAIT = 0x40, MSG_NOSIGNAL = 0x4000 };
enum { EPROTOTYPE = 91, SYSLOG_USER_ERR = 8 + 3, SYSLOG_USER_WARNING = 8 + 4 };

/* Each message is one writev or one datagram from pieces in place: no copy of the text on a
   stack that may be a posix_spawn child's or a small signal stack. */
struct iov { const void *base; u64 len; };
struct msghdr_ { void *name; u32 namelen, pad; struct iov *iov; u64 iovlen; void *control; u64 controllen; i32 flags, pad2; };

static struct iov piece(const char *s) { return (struct iov){s, slen(s)}; }

static u64 cat_dec(char *buf, u64 n, u64 cap, u64 v) {
    char t[24];
    i32 k = sizeof t;
    t[--k] = 0;
    do t[--k] = (char)('0' + v % 10); while (v /= 10);
    return cat(buf, n, cap, t + k);
}

static void to_stderr(const char *text) {
    struct iov v[3] = {piece("binCFI: "), piece(text), piece("\n")};
    sc3(SYS_writev, 2, v, 3);
}

/* Opened for each message: a descriptor kept open could be closed or reused by the program.
   The pid tells processes apart in a shared log. */
static void to_file(const struct state *s, const char *text) {
    char tail[40];
    u64 n = cat(tail, 0, sizeof tail, " (pid ");
    n = cat_dec(tail, n, sizeof tail, (u64)sc0(SYS_getpid));
    cat(tail, n, sizeof tail, ")\n");
    struct iov v[3] = {piece("binCFI: "), piece(text), piece(tail)};
    i64 fd = sc4(SYS_openat, AT_FDCWD, s->log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) fd = 2;
    sc3(SYS_writev, fd, v, 3);
    if (fd != 2) sc1(SYS_close, fd);
}

/* One datagram to the syslog socket, as syslog(3) sends it ("<pri>binCFI[pid]: text"; the
   daemon adds the time), on a socket made for it and closed again; a stream socket (some
   syslog daemons) gets the message NUL-terminated. Never waits: the runtime writes messages
   in vfork children and under ld.so's load lock, so a syslog daemon that is not reading (a
   full queue or listen backlog) costs the message, not a hang. Returns 0 if it was not sent. */
static int to_syslog(const struct state *s, int pri, const char *text) {
    char head[48];
    u64 n = cat(head, 0, sizeof head, "<");
    n = cat_dec(head, n, sizeof head, (u64)pri);
    n = cat(head, n, sizeof head, ">binCFI[");
    n = cat_dec(head, n, sizeof head, (u64)sc0(SYS_getpid));
    cat(head, n, sizeof head, "]: ");
    struct iov v[3] = {piece(head), piece(text), {"", 1}};
    struct { u16 family; char path[108]; } addr;
    addr.family = AF_UNIX;
    cat(addr.path, 0, sizeof addr.path, s->syslog[0] ? s->syslog : "/dev/log");
    struct msghdr_ m = {&addr, sizeof addr, 0, v, 2, 0, 0, 0, 0};
    i64 fd = sc3(SYS_socket, AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 0;
    i64 r = sc3(SYS_sendmsg, fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT);
    sc1(SYS_close, fd);
    if (r == -EPROTOTYPE && (fd = sc3(SYS_socket, AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)) >= 0) {
        r = sc3(SYS_connect, fd, &addr, sizeof addr);
        m.name = 0;
        m.namelen = 0;
        m.iovlen = 3;
        if (r == 0) r = sc3(SYS_sendmsg, fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT);
        sc1(SYS_close, fd);
    }
    return r >= 0;
}

static int stderr_is_terminal(void) {
    u8 termios[64];
    return sc3(SYS_ioctl, 2, TCGETS, termios) == 0;
}

static void message(int fatal, const char *a, const char *b, const char *c) {
    char text[600];
    u64 n = cat(text, 0, sizeof text, a);
    n = cat(text, n, sizeof text, b);
    cat(text, n, sizeof text, c);
    const struct state *s = ST();
    if (s->logto == LOG_FILE) {
        to_file(s, text);
        return;
    }
    if (s->logto == LOG_STDERR || (s->logto == LOG_AUTO && stderr_is_terminal())) {
        to_stderr(text);
        return;
    }
    to_syslog(s, fatal ? SYSLOG_USER_ERR : SYSLOG_USER_WARNING, text);
    if (fatal) to_stderr(text);
}

/* A message the process goes on after (a warning, a refusal), by the rules above. */
static void say(const char *a, const char *b, const char *c) { message(0, a, b, c); }

/* A message before the process exits: also on fd 2, unless BINCFI_LOG names a file. */
static void say_fatal(const char *a, const char *b, const char *c) { message(1, a, b, c); }

/* Debug loaders' reports (BINCFI_DEBUG_SS, tests only): always on fd 2. */
static void say_debug(const char *a, const char *b, const char *c) {
    char text[600];
    u64 n = cat(text, 0, sizeof text, a);
    n = cat(text, n, sizeof text, b);
    cat(text, n, sizeof text, c);
    to_stderr(text);
}

/* A CFI violation the runtime finds itself: reported like lookup.s's (on stderr,
   "binCFI: CFI violation: <kind> <where> to <target>"), then SIGABRT, as abort(3) does. */
static u64 cat_hex(char *buf, u64 n, u64 cap, u64 v) {
    static const char digits[] = "0123456789abcdef";
    char t[19];
    i32 k = sizeof t;
    t[--k] = 0;
    do t[--k] = digits[v & 15]; while (v >>= 4);
    t[--k] = 'x';
    t[--k] = '0';
    return cat(buf, n, cap, t + k);
}

__attribute__((noreturn)) static void violation(const char *kind, const char *where, u64 target) {
    char buf[200];
    u64 n = cat(buf, 0, sizeof buf, "binCFI: CFI violation: ");
    n = cat(buf, n, sizeof buf, kind);
    n = cat(buf, n, sizeof buf, where);
    n = cat(buf, n, sizeof buf, " to ");
    n = cat_hex(buf, n, sizeof buf, target);
    n = cat(buf, n, sizeof buf, "\n");
    sc3(SYS_write, 2, buf, n);
    u64 dfl[4] = {0, 0, 0, 0}, abrt = 1UL << 5;
    sc4(SYS_rt_sigaction, 6, dfl, 0, 8);
    sc4(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */, &abrt, 0, 8);
    sc3(SYS_tgkill, sc0(SYS_getpid), sc0(SYS_gettid), 6);
    for (;;) sc1(SYS_exit_group, 134);
}

/* -- updating the state: signals blocked, pages writable, sequence count odd -------------- */

struct upd { u64 oldmask; };

/* The lock word holds the owner's tid (0: free). An owner that is not a thread of this process
   is gone: the lock was held when another thread called fork(), and this is the child. Its
   successor takes the lock over and repairs the table (repair_mods, after the GTT code).
   Within one process an owner cannot die holding it: signals are blocked, and only exit_group
   ends a thread inside the runtime. */
static u32 *update_lock(void) { return (u32 *)(__bincfi_rt_state + STATE_RO); }

static int owner_gone(u32 owner) {
    return owner && sc3(SYS_tgkill, sc0(SYS_getpid), owner, 0) == -ESRCH;
}

static int take(u32 *l) {
    u32 me = (u32)sc0(SYS_gettid);
    for (u32 n = 1;; n++) {
        u32 cur = 0;
        if (__atomic_compare_exchange_n(l, &cur, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 0;
        if (!(n & 1023) && owner_gone(cur) &&
            __atomic_compare_exchange_n(l, &cur, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return 1;
        __asm__ volatile("pause");
    }
}

static int take_lock(void) { return take(update_lock()); }

static void repair_mods(struct state *s);

static void begin_update(struct upd *u) {
    u64 all = ~0UL;
    sc4(SYS_rt_sigprocmask, 0 /* SIG_BLOCK */, &all, &u->oldmask, 8);
    int took_over = take_lock();
    sc3(SYS_mprotect, __bincfi_rt_state, STATE_RO, PROT_READ | PROT_WRITE);
    struct state *s = ST();
    /* odd; already odd if the previous owner was interrupted mid-update */
    __atomic_store_n(&s->seq, (s->seq + 1) | 1, __ATOMIC_SEQ_CST);
    if (took_over) repair_mods(s);
}

static void end_update(struct upd *u) {
    struct state *s = ST();
    __atomic_store_n(&s->seq, s->seq + 1, __ATOMIC_SEQ_CST);
    sc3(SYS_mprotect, __bincfi_rt_state, STATE_RO, PROT_READ);
    __atomic_store_n(update_lock(), 0, __ATOMIC_RELEASE);
    sc4(SYS_rt_sigprocmask, 2 /* SIG_SETMASK */, &u->oldmask, 0, 8);
}

/* -- the GTT ----------------------------------------------------------------------------- */

static void remove_range(struct state *s, u64 lo, u64 hi) {
    i32 k = 0;
    for (i32 i = 0; i < s->nmods; i++)
        if (!(s->mods[i].lo < hi && lo < s->mods[i].hi)) s->mods[k++] = s->mods[i];
    s->nmods = k;
}

static void add_mod(struct state *s, const struct mod *m) {
    /* The kernel can put the vDSO in a hole of an image it maps itself (a static-pie, this
       loader) before rt_init reserves the holes: the image's entry is split around it
       (docs/cases.md LDR-11). rt_init registers the vDSO first. */
    if (m->kind != K_VDSO && s->vdso_hi && m->lo < s->vdso_lo && s->vdso_hi < m->hi) {
        struct mod a = *m, b = *m;
        a.hi = s->vdso_lo;
        b.lo = s->vdso_hi;
        add_mod(s, &a);
        add_mod(s, &b);
        return;
    }
    remove_range(s, m->lo, m->hi); /* a stale entry for the same addresses */
    if (s->nmods >= MAXMODS) {
        say("too many modules; not tracked: ", "", "");
        return;
    }
    i32 i = s->nmods;
    while (i > 0 && s->mods[i - 1].lo > m->lo) {
        s->mods[i] = s->mods[i - 1];
        i--;
    }
    s->mods[i] = *m;
    s->nmods++;
}

/* After a takeover: an interrupted remove_range or add_mod leaves the array with stale or
   duplicated entries, never without a kept one (only the entry being added can be lost, which
   makes calls into it violations, not escapes). Sort by lo, keep the first of overlapping ones. */
static void repair_mods(struct state *s) {
    for (i32 i = 1; i < s->nmods; i++) {
        struct mod m = s->mods[i];
        i32 j = i;
        while (j > 0 && s->mods[j - 1].lo > m.lo) {
            s->mods[j] = s->mods[j - 1];
            j--;
        }
        s->mods[j] = m;
    }
    i32 k = 0;
    for (i32 i = 0; i < s->nmods; i++)
        if (!k || s->mods[i].lo >= s->mods[k - 1].hi) s->mods[k++] = s->mods[i];
    s->nmods = k;
}

/* Reading the state without the lock: wait for an even sequence count, read, and read again
   if it changed meanwhile (read_end). */
static u32 read_begin(struct state *s) {
    for (u32 spins = 0;;) {
        u32 q = __atomic_load_n(&s->seq, __ATOMIC_ACQUIRE);
        if (!(q & 1)) return q;
        if (!(++spins & 0xfffff) && owner_gone(__atomic_load_n(update_lock(), __ATOMIC_RELAXED))) {
            struct upd u; /* forked mid-update: take over, repair, release */
            begin_update(&u);
            end_update(&u);
        }
        __asm__ volatile("pause");
    }
}
static int read_end(struct state *s, u32 q) {
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return __atomic_load_n(&s->seq, __ATOMIC_RELAXED) == q;
}

static int find_mod(struct state *s, u64 a, struct mod *out) {
    for (;;) {
        u32 q = read_begin(s);
        i32 lo = 0, hi = s->nmods, found = 0;
        while (lo < hi) {
            i32 mid = (lo + hi) / 2;
            const struct mod *m = &s->mods[mid];
            if (a < m->lo)
                hi = mid;
            else if (a >= m->hi)
                lo = mid + 1;
            else {
                *out = *m;
                found = 1;
                break;
            }
        }
        if (read_end(s, q)) return found;
    }
}

static void mod_from_hdr(struct mod *m, u64 base, u64 lo, const struct hdr *h, u64 hdr_vaddr) {
    m->lo = lo;
    m->hi = base + h->span;
    m->base = base;
    m->kind = K_REWRITTEN;
    m->mtt_ret = h->mtt_ret;
    m->ret_log2 = h->ret_log2;
    m->mtt_call = h->mtt_call;
    m->call_log2 = h->call_log2;
    m->hdr = (u32)hdr_vaddr;
    m->linked = 0;
    m->engine = h->jit_engine;
}

/* Write the dispatcher addresses and the loader's handlers into a rewritten module's link page,
   relocate its translated rseq descriptors, then seal it. The state is writable (rt_init, or
   an update). */
static void fill_link(struct state *s, u64 page, u64 base) {
    u64 *p = (u64 *)page;
    /* The rewriter wrote each translated rseq descriptor {u32 0, flags; start', length,
       abort'} module-relative, from RSEQ_AREA (rewrite/rseq.py; docs/cases.md LDR-25). The
       area is zero elsewhere. */
    for (u64 *d = (u64 *)(page + RSEQ_AREA); d < (u64 *)(page + PAGE); d += 4)
        if (d[1]) {
            d[1] += base;
            d[3] += base;
        }
    p[0] = (u64)__bincfi_dispatch_ret;
    p[1] = (u64)__bincfi_dispatch_call;
    p[2] = (u64)__bincfi_dispatch_ijmp;
    p[4] = (u64)__bincfi_sys_generic;
    p[5] = (u64)__bincfi_dispatch_jcall;
    p[11] = (u64)__bincfi_dispatch_jijmp;
    p[6] = (u64)__bincfi_child_init;
    p[10] = (u64)__bincfi_ss_entry;
    if (!(((const struct hdr *)__bincfi_header)->flags & FLAG_STATIC)) {
        /* ld.so's code and base, for libc's `_dl_find_object` (docs/cases.md LDR-19) */
        p[7] = (u64)__bincfi_seg;
        p[8] = (u64)__bincfi_end;
        p[9] = (u64)__bincfi_base;
    }
    sc3(SYS_mprotect, page, PAGE, PROT_READ);
    for (i32 i = 0; i < s->nmods; i++)
        if (s->mods[i].lo <= page && page < s->mods[i].hi) s->mods[i].linked = 1;
}

/* Look `target` up in one of a module's MTTs: translated target, or 0. */
static u64 mtt_lookup(const struct mod *m, u64 target, u32 off, u32 log2) {
    const u32 *t = (const u32 *)(m->base + off);
    u32 key = (u32)(target - m->base);
    u32 mask = (1u << log2) - 1;
    u32 h = (key * 0x9E3779B1u) >> (32 - log2);
    for (;;) {
        u32 k = t[2 * h];
        if (k == key) return m->base + t[2 * h + 1];
        if (k == 0) return 0;
        h = (h + 1) & mask;
    }
}

/* The trampoline for one of the vDSO's functions, or 0 (not a function entry, or excluded:
   find_vdso_fns). Nothing in the vDSO is a return target: its functions call nothing. */
static u64 vdso_tramp(const struct state *s, u64 target) {
    for (i32 i = 0; i < s->nvdso; i++)
        if (s->vdso_fn[i] == target) return (u64)__bincfi_vdso_tramp + (u64)i * VDSO_STRIDE;
    return 0;
}

/* A call or jump into libffi's memory (K_FFI, [lo, hi)): never run. If `target` holds a
   closure's trampoline, `[endbr64;] lea -N(%rip),%r10; jmp *M(%rip); nop`, followed by the
   address of one of the closure entries listed in a rewritten libffi's header, the result
   is that entry's translation, with %r10 = target (what the lea computes), as running the
   trampoline would. Before libffi 3.3 the trampoline is `movabs $ENTRY,%r11; movabs
   $CLOSURE,%r10; clc|stc; jmp *%r11`, ENTRY the listed one: the result is the stub that
   clears or sets CF and jumps to ENTRY's translation, with %r10 = CLOSURE (docs/cases.md
   LDR-14; %r11, scratch, is not set). Anything else is a violation (0). */
static const u8 FFI_TRAMP_ENDBR[24] = {0xf3, 0x0f, 0x1e, 0xfa, 0x4c, 0x8d, 0x15, 0xf5, 0xff, 0xff, 0xff, 0xff,
                                       0x25, 0x07, 0x00, 0x00, 0x00, 0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00};
static const u8 FFI_TRAMP[16] = {0x4c, 0x8d, 0x15, 0xf9, 0xff, 0xff, 0xff, 0xff,
                                 0x25, 0x03, 0x00, 0x00, 0x00, 0x0f, 0x1f, 0x00};

static int same_bytes(const u8 *a, const u8 *b, u64 n) {
    while (n--)
        if (*a++ != *b++) return 0;
    return 1;
}

static u64 ffi_target(struct state *s, u64 target, u64 hi, u64 *r10) {
    const u8 *t = (const u8 *)target;
    u64 at, carry = 0;
    if (target + 32 <= hi && same_bytes(t, FFI_TRAMP_ENDBR, 24)) at = 24;
    else if (target + 24 <= hi && same_bytes(t, FFI_TRAMP, 16)) at = 16;
    else if (target + 24 <= hi && t[0] == 0x49 && t[1] == 0xbb && t[10] == 0x49 && t[11] == 0xba &&
             (t[20] == 0xf8 || t[20] == 0xf9) && t[21] == 0x49 && t[22] == 0xff && t[23] == 0xe3)
        at = 2, carry = 1;
    else return 0;
    u64 entry = rd64(t + at);
    struct mod m;
    if (!find_mod(s, entry, &m) || m.kind != K_REWRITTEN || !m.hdr) return 0;
    const struct hdr *h = (const struct hdr *)(m.base + m.hdr);
    if (!(h->flags & FLAG_FFI) || carry != !!(h->flags & FLAG_FFI_CARRY)) return 0;
    if (carry) {
        if (entry - m.base != h->ffi[0]) return 0;
        *r10 = rd64(t + 12);
        return m.base + (t[20] == 0xf9 ? h->ffi[1] : h->ffi[2]);
    }
    u32 off = (u32)(entry - m.base);
    if (!off || (off != h->ffi[0] && off != h->ffi[1] && off != h->ffi[2])) return 0;
    u64 r = mtt_lookup(&m, entry, m.mtt_call, m.call_log2);
    if (r) *r10 = target;
    return r;
}

/* The cross-module lookup: translated target, or 0 for a violation. `r10` points at the
   caller's saved %r10, which a libffi closure gets (ffi_target). `caller`: the calling
   routine's return address, in the module that branches. A target in a zone: jit.c. */
HID u64 rt_dispatch(u64 target, i64 cls, u64 *r10, u64 caller) {
    struct mod m;
    if (!find_mod(ST(), target, &m)) return 0; /* not in any module: heap, stack, unmapped */
    if (m.kind == K_JIT) return jit_dispatch(&m, target, cls, caller);
    if (cls == CLS_JCALL) cls = CLS_CALL;
    if (cls == CLS_JIJMP) cls = CLS_IJMP;
    if (m.kind == K_ORIGINAL || m.kind == K_ANON) return target; /* not instrumented; reported when mapped */
    if (m.kind == K_VDSO) return cls != CLS_RET ? vdso_tramp(ST(), target) : 0;
    if (m.kind == K_FFI) return cls != CLS_RET ? ffi_target(ST(), target, m.hi, r10) : 0;
    u64 r = 0;
    if (cls != CLS_RET) r = mtt_lookup(&m, target, m.mtt_call, m.call_log2);
    if (!r && cls != CLS_CALL) r = mtt_lookup(&m, target, m.mtt_ret, m.ret_log2);
    return r;
}

/* -- reading ELF files ------------------------------------------------------------------- */

static i64 pread(i64 fd, void *buf, u64 n, u64 off) { return sc4(SYS_pread64, fd, buf, n, off); }

/* Fill e (kind, loads, header) from an open file; bid receives the GNU build-id. Returns 0
   if the file is not an x86-64 ELF executable or shared object. */
static int read_elf(i64 fd, struct fdent *e, u8 *bid, i32 *bidlen) {
    u8 eh[64];
    *bidlen = 0;
    if (pread(fd, eh, 64, 0) != 64) return 0;
    if (rd32(eh) != 0x464c457f || eh[4] != 2 || eh[5] != 1) return 0;
    u16 type = rd16(eh + 16), machine = rd16(eh + 18), phentsize = rd16(eh + 54), phnum = rd16(eh + 56);
    if ((type != 2 && type != 3) || machine != 62 || phentsize != 56 || phnum == 0 || phnum > 64) return 0;
    u8 ph[64 * 56];
    if (pread(fd, ph, (u64)phnum * 56, rd64(eh + 32)) != (i64)phnum * 56) return 0;
    e->nload = 0;
    e->kind = K_ORIGINAL;
    for (u32 i = 0; i < phnum; i++) {
        const u8 *p = ph + i * 56;
        u32 pt = rd32(p);
        u64 off = rd64(p + 8), vaddr = rd64(p + 16), filesz = rd64(p + 32), memsz = rd64(p + 40);
        if (pt == PT_LOAD && e->nload < MAXLOADS) {
            struct load *l = &e->load[e->nload++];
            l->off = off;
            l->vaddr = vaddr;
            l->filesz = filesz;
            l->memsz = memsz;
        } else if (pt == PT_BINCFI && filesz >= sizeof(struct hdr)) {
            if (pread(fd, &e->hdr, sizeof e->hdr, off) == sizeof e->hdr && prefix(e->hdr.magic, "BINCFI") &&
                e->hdr.format == FORMAT) {
                e->kind = K_REWRITTEN;
                e->hdr_vaddr = vaddr;
            }
        } else if (pt == PT_NOTE && filesz <= 2048 && !*bidlen) {
            u8 notes[2048];
            if (pread(fd, notes, filesz, off) != (i64)filesz) continue;
            for (u64 q = 0; q + 12 <= filesz;) {
                u32 namesz = rd32(notes + q), descsz = rd32(notes + q + 4), ntype = rd32(notes + q + 8);
                u64 name = q + 12, desc = name + ((namesz + 3) & ~3u);
                if (desc + descsz > filesz) break;
                if (ntype == 3 && namesz == 4 && rd32(notes + name) == 0x00554e47 /* "GNU\0" */ && descsz <= 31) {
                    memcpy(bid, notes + desc, descsz);
                    *bidlen = (i32)descsz;
                    break;
                }
                q = desc + ((descsz + 3) & ~3u);
            }
        }
    }
    if (e->kind == K_REWRITTEN && e->hdr.bid_len && e->hdr.bid_len <= 31) {
        memcpy(bid, e->hdr.bid, e->hdr.bid_len);
        *bidlen = e->hdr.bid_len;
    }
    return e->nload > 0;
}

/* -- the store --------------------------------------------------------------------------- */

/* Open the store's copy of the original with build-id bid, checked: path receives its
   name (640 bytes), se its ELF description. Returns the descriptor, 0 on a miss, -1 for a
   stale or unsafe store file (reported). */
static i64 store_open(struct state *s, const u8 *bid, i32 bidlen, char *path, struct fdent *se) {
    static const char hex[] = "0123456789abcdef";
    if (!s->store[0] || bidlen < 2) return 0;
    char name[80];
    u64 k = 0;
    for (i32 i = 0; i < bidlen; i++) {
        name[k++] = hex[bid[i] >> 4];
        name[k++] = hex[bid[i] & 15];
        if (i == 0) name[k++] = '/';
    }
    name[k] = 0;
    u64 n = cat(path, 0, 640, s->store);
    n = cat(path, n, 640, "/f11/");
    cat(path, n, 640, name);
    i64 sfd = sc4(SYS_openat, AT_FDCWD, path, O_CLOEXEC, 0);
    if (sfd < 0) return 0;
    u8 st[144];
    u32 uid = (u32)sc1(SYS_getuid, 0);
    u8 sbid[32];
    i32 sbidlen;
    int ok = sc2(SYS_fstat, sfd, st) == 0;
    u32 mode = rd32(st + 24), owner = rd32(st + 28);
    if (!ok || (mode & 0170000) != 0100000 || (owner != uid && owner != 0) || (mode & 022)) {
        say("WARNING: unsafe store file ignored (not a regular file owned by you, or writable by others): ", path, "");
        sc1(SYS_close, sfd);
        return -1;
    }
    if (!read_elf(sfd, se, sbid, &sbidlen) || se->kind != K_REWRITTEN || sbidlen != bidlen) {
        say("WARNING: stale or broken store file ignored: ", path, "");
        sc1(SYS_close, sfd);
        return -1;
    }
    for (i32 i = 0; i < bidlen; i++)
        if (sbid[i] != bid[i]) {
            say("WARNING: stale store file ignored (build-id differs): ", path, "");
            sc1(SYS_close, sfd);
            return -1;
        }
    return sfd;
}

/* If the store has a rewritten copy of the original open as `fd` (build-id bid), make `fd`
   refer to it and fill e from it. Returns 1 on a swap, 0 on a miss, -1 for a stale or unsafe
   store file (reported). */
static int swap_in(struct state *s, i64 fd, i64 flags, const u8 *bid, i32 bidlen, struct fdent *e) {
    char path[640];
    struct fdent se;
    i64 sfd = store_open(s, bid, bidlen, path, &se);
    if (sfd <= 0) return (int)sfd;
    if (sc3(SYS_dup3, sfd, fd, flags & O_CLOEXEC) < 0) {
        sc1(SYS_close, sfd);
        return 0;
    }
    sc1(SYS_close, sfd);
    e->kind = K_REWRITTEN;
    e->nload = se.nload;
    memcpy(e->load, se.load, sizeof se.load);
    e->hdr = se.hdr;
    e->hdr_vaddr = se.hdr_vaddr;
    return 1;
}

/* -- hooks on ld.so's system calls ------------------------------------------------------- */

static struct fdent *find_fd(struct state *s, i64 fd) {
    for (i32 i = 0; i < MAXFDS; i++)
        if (s->fds[i].kind != K_FREE && s->fds[i].fd == fd) return &s->fds[i];
    return 0;
}

enum { X_PASS, X_LOADER, X_LDSO, X_STATIC, X_MISS, X_NOCOPY, X_SETID, X_NOTELF };
static int exec_class(struct state *s, i64 fd, char *copy);
static void unprotected_child(const struct state *s, const char *path, const char *why);
static int streq(const char *a, const char *b);

/* ld.so run as a static program's loader (`ld.so PROG`, `bincfi run PROG`): glibc 2.34 and
   later execute PROG again by its path, earlier ones crash on it. binCFI does what the later
   ones do, on every version, when ld.so opens PROG: it runs PROG's store copy, which carries
   the runtime, with PROG's arguments (argv[0] the path ld.so was given, or --argv0's). Without
   a copy, deny mode refuses it, as it refuses an original module; the other modes run PROG as
   it is, with a warning, as exec following does. Returns 0 if PROG is not in ld.so's
   arguments (fd still open), -1 if the exec failed (fd closed) (docs/cases.md LDR-15). */
static int static_main(struct state *s, const char *path, i64 fd, int cls, const char *copy) {
    i64 at = 1;
    while (at < s->argc && !streq(s->argv[at], path)) at++;
    if (at >= s->argc) return 0;
    if (cls == X_MISS) {
        if (s->mode == MODE_DENY) {
            say_fatal("denied: not instrumented: ", path, "");
            sc1(SYS_exit_group, 127);
        }
        unprotected_child(s, path, " (static, not in the store)");
    }
    const char *nv[s->argc - at + 1];
    nv[0] = s->argv0 ? s->argv0 : s->argv[at];
    for (i64 i = at + 1; i < s->argc; i++) nv[i - at] = s->argv[i];
    nv[s->argc - at] = 0;
    sc1(SYS_close, fd);
    sc3(SYS_execve, cls == X_STATIC ? copy : path, nv, s->envp);
    return -1;
}

HID i64 rt_openat(i64 dirfd, i64 path, i64 flags, i64 mode) {
    i64 fd = sc4(SYS_openat, dirfd, path, flags, mode);
    if (fd < 0) return fd;
    struct state *s = ST();
    struct fdent e;
    u8 bid[32];
    i32 bidlen;
    if (!read_elf(fd, &e, bid, &bidlen)) return fd;
    int is_main = s->main_pending;
    if (s->main_pending && s->argv) {
        char copy[640];
        int cls = exec_class(s, fd, copy);
        if ((cls == X_STATIC || cls == X_MISS) && static_main(s, (const char *)path, fd, cls, copy) < 0) {
            fd = sc4(SYS_openat, dirfd, path, flags, mode); /* the exec failed: ld.so goes on */
            if (fd < 0) return fd;
        }
    }
    if (s->main_pending) {
        /* ld.so runs as the program: the first module it opens is the program. Its path as
           the kernel names it, before a store copy is swapped in, is what /proc/self/exe
           would have said (rt_syscall). */
        char link[32], buf[256];
        u64 n = cat(link, 0, sizeof link, "/proc/self/fd/");
        char num[12];
        i32 k = sizeof num;
        num[--k] = 0;
        for (u64 v = (u64)fd; v || k == sizeof num - 1; v /= 10) num[--k] = (char)('0' + v % 10);
        cat(link, n, sizeof link, num + k);
        i64 len = sc4(SYS_readlinkat, AT_FDCWD, link, buf, sizeof buf - 1);
        struct upd u;
        begin_update(&u);
        if (len > 0 && len < (i64)sizeof buf) {
            buf[len] = 0;
            cat(s->main, 0, sizeof s->main, buf);
        }
        s->main_pending = 0;
        /* --argv0, as glibc 2.33 and later do it (`_dl_argv[0] = argv0` once the program
           is loaded); ld.so has copied the name it opens. Before ld.so drops its own
           arguments (_dl_skip_args, or _dl_start_args_adjust from 2.36). LDR-13. */
        if (s->argv0_slot) *s->argv0_slot = s->argv0;
        s->argv0_slot = 0;
        end_update(&u);
    }
    if (e.kind == K_ORIGINAL) swap_in(s, fd, flags, bid, bidlen, &e);
    if (is_main && e.kind == K_REWRITTEN) {
        struct upd u;
        begin_update(&u);
        s->jit_engines = e.hdr.jit_engines;
        end_update(&u);
    }
    e.fd = (i32)fd;
    e.registered = 0;
    e.base = 0;
    u64 n = cat(e.path, 0, sizeof e.path, (const char *)path);
    (void)n;
    struct upd u;
    begin_update(&u);
    struct fdent *slot = find_fd(s, fd);
    for (i32 i = 0; !slot && i < MAXFDS; i++)
        if (s->fds[i].kind == K_FREE) slot = &s->fds[i];
    if (slot) *slot = e;
    else say("too many open modules; not tracked: ", e.path, "");
    end_update(&u);
    return fd;
}

/* PROT_NONE over the unmapped pages of [lo, hi): the kernel may already have put something
   in a hole (the vDSO lands in a static program's), so a range that is partly taken is
   split until each part is free or one taken page. */
static void reserve_range(u64 lo, u64 hi) {
    i64 r = sc6(SYS_mmap, lo, hi - lo, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
    if (r != -EEXIST || hi - lo <= PAGE) return;
    u64 mid = lo + ((hi - lo) / 2 & ~(u64)(PAGE - 1));
    reserve_range(lo, mid);
    reserve_range(mid, hi);
}

/* Reserve the page-aligned holes between an image's segments [lo[k], hi[k]) (any order,
   rounded out to pages here), as glibc's loader does in the ET_DYN images it maps
   (docs/cases.md LDR-9). */
static void reserve_gaps(u64 *lo, u64 *hi, u32 n) {
    for (u32 i = 0; i < n; i++) {
        u64 a = lo[i] & ~(u64)(PAGE - 1), b = (hi[i] + PAGE - 1) & ~(u64)(PAGE - 1);
        u32 k = i;
        for (; k > 0 && lo[k - 1] > a; k--) lo[k] = lo[k - 1], hi[k] = hi[k - 1];
        lo[k] = a, hi[k] = b;
    }
    u64 end = n ? hi[0] : 0;
    for (u32 k = 1; k < n; k++) {
        if (lo[k] > end) reserve_range(end, lo[k]);
        if (hi[k] > end) end = hi[k];
    }
}

static void report_original(struct state *s, const struct fdent *e) {
    if (s->mode == MODE_DENY) {
        say_fatal("denied: not instrumented: ", e->path, "");
        sc1(SYS_exit_group, 127);
    }
    if (s->mode == MODE_QUIET) return;
    u32 h = hash(e->path);
    for (i32 i = 0; i < s->nwarned; i++)
        if (s->warned[i] == h) return;
    if (s->nwarned < 256) s->warned[s->nwarned++] = h;
    say("WARNING: not instrumented, CFI not enforced: ", e->path, "");
}

HID i64 rt_mmap(i64 addr, i64 len, i64 prot, i64 flags, i64 fd, i64 off) {
    struct state *s = ST();
    struct fdent *e = fd >= 0 ? find_fd(s, fd) : 0;
    if (e && e->kind == K_ORIGINAL && s->mode == MODE_DENY) report_original(s, e); /* before mapping */
    i64 r = sc6(SYS_mmap, addr, len, prot, flags, fd, off);
    if (!e || (u64)r > (u64)-4096) return r;
    const struct load *l = 0;
    for (i32 i = 0; i < e->nload; i++)
        if ((e->load[i].off & ~(u64)(PAGE - 1)) <= (u64)off && (u64)off < e->load[i].off + e->load[i].filesz) {
            l = &e->load[i];
            break;
        }
    if (!l) return r;
    u64 base = (u64)r - ((u64)off - l->off + l->vaddr);
    struct upd u;
    begin_update(&u);
    if (!e->registered) {
        u64 lo = ~0UL, hi = 0;
        for (i32 i = 0; i < e->nload; i++) {
            if (e->load[i].vaddr < lo) lo = e->load[i].vaddr;
            if (e->load[i].vaddr + e->load[i].memsz > hi) hi = e->load[i].vaddr + e->load[i].memsz;
        }
        struct mod m;
        if (e->kind == K_REWRITTEN) {
            mod_from_hdr(&m, base, base + (lo & ~(u64)(PAGE - 1)), &e->hdr, e->hdr_vaddr);
        } else {
            m.lo = base + (lo & ~(u64)(PAGE - 1));
            m.hi = base + hi;
            m.base = base;
            m.kind = K_ORIGINAL;
            m.mtt_ret = m.ret_log2 = m.mtt_call = m.call_log2 = m.hdr = m.linked = m.engine = 0;
        }
        add_mod(s, &m);
        e->registered = 1;
        e->base = base;
        /* glibc's loader reserves the holes of an ET_DYN image only: a fixed-address program
           (ET_EXEC, base 0) it maps segment by segment, as the kernel does. rt_init reserves
           them when the kernel mapped the program; here when ld.so does (`bincfi run`, a
           followed exec), so both launches have the same address space (docs/cases.md
           LDR-26). A copy has a hole before its appended segments (LDR-10). */
        if (base == 0) {
            u64 a[MAXLOADS], b[MAXLOADS];
            for (i32 i = 0; i < e->nload; i++) a[i] = e->load[i].vaddr, b[i] = e->load[i].vaddr + e->load[i].memsz;
            reserve_gaps(a, b, (u32)e->nload);
        }
        if (e->kind == K_ORIGINAL) report_original(s, e);
    }
    if (e->kind == K_REWRITTEN && (prot & PROT_WRITE)) {
        u64 link = e->hdr.link; /* module-relative; in the data segment */
        u64 link_off = ~0UL;
        for (i32 i = 0; i < e->nload; i++)
            if (e->load[i].vaddr <= link && link < e->load[i].vaddr + e->load[i].filesz)
                link_off = e->load[i].off + (link - e->load[i].vaddr);
        if (link_off != ~0UL && (u64)off <= link_off && link_off + PAGE <= (u64)off + (u64)len)
            fill_link(s, base + link, base);
    }
    /* The segment holding the binCFI header, the last one: the image is mapped. */
    if (e->kind == K_REWRITTEN && l->vaddr <= e->hdr_vaddr && e->hdr_vaddr < l->vaddr + l->filesz)
        jit_open(s, base, &e->hdr);
    end_update(&u);
    return r;
}

HID i64 rt_munmap(i64 addr, i64 len) {
    i64 r = sc2(SYS_munmap, addr, len);
    if (r == 0) {
        struct upd u;
        begin_update(&u);
        remove_range(ST(), (u64)addr, (u64)addr + (u64)len);
        end_update(&u);
    }
    return r;
}

HID i64 rt_close(i64 fd) {
    struct state *s = ST();
    struct fdent *e = find_fd(s, fd);
    if (e) {
        struct upd u;
        begin_update(&u);
        e->kind = K_FREE;
        end_update(&u);
    }
    return sc1(SYS_close, fd);
}

/* -- every module's hooked system calls (M5; docs/design.md, "Special system calls") ------ */

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}

/* Whether path names this process's executable, while ld.so runs as the program (then the
   kernel's answer would be the loader). */
static int is_self_exe(const struct state *s, const char *p) {
    if (!s->main[0] || !p) return 0;
    if (streq(p, "/proc/self/exe") || streq(p, "/proc/thread-self/exe")) return 1;
    if (!prefix(p, "/proc/")) return 0;
    p += 6;
    u64 v = 0, pid = (u64)sc0(SYS_getpid);
    int digits = 0;
    for (; *p >= '0' && *p <= '9'; p++, digits++) v = v * 10 + (u64)(*p - '0');
    return digits && v == pid && streq(p, "/exe");
}

static i64 readlink_main(const struct state *s, char *buf, i64 size) {
    i64 n = (i64)slen(s->main);
    if (size < 0) return -22; /* EINVAL */
    if (n > size) n = size;
    memcpy(buf, s->main, (u64)n);
    return n;
}

/* What an exec target is (exec_class). */

static int system_interp(const char *p) {
    return streq(p, "/lib64/ld-linux-x86-64.so.2") || streq(p, "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2") ||
           streq(p, "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2") || streq(p, "/usr/lib64/ld-linux-x86-64.so.2");
}

/* Classify the file open as fd for exec following. X_LOADER: a dynamically linked program
   that uses the system ld.so and has a store copy, or a rewritten one, to be run by this
   loader; X_NOCOPY: one without a store copy, which runs as it is (under this loader it would
   be an original among rewritten libraries: its first call into one faults); X_LDSO: the
   system ld.so itself (the build this loader was made from); X_STATIC: a static program whose
   store copy is in copy (640 bytes); X_MISS: a static program without one; X_SETID: set-id or
   with file capabilities (running it through the loader would drop its privileges); X_PASS:
   anything else that is ELF (another interpreter). Little stack: this runs in
   vfork and posix_spawn children. */
static int exec_class(struct state *s, i64 fd, char *copy) {
    u8 eh[64];
    if (pread(fd, eh, 64, 0) != 64 || rd32(eh) != 0x464c457f || eh[4] != 2 || eh[5] != 1) return X_NOTELF;
    u16 type = rd16(eh + 16), machine = rd16(eh + 18), phentsize = rd16(eh + 54), phnum = rd16(eh + 56);
    if ((type != 2 && type != 3) || machine != 62 || phentsize != 56 || phnum == 0 || phnum > 64) return X_NOTELF;
    u8 st[144];
    if (sc2(SYS_fstat, fd, st) == 0 && (rd32(st + 24) & 06000)) return X_SETID;
    if (sc4(SYS_fgetxattr, fd, "security.capability", 0, 0) >= 0) return X_SETID;
    u8 ph[64 * 56];
    if (pread(fd, ph, (u64)phnum * 56, rd64(eh + 32)) != (i64)phnum * 56) return X_NOTELF;
    int interp = 0, rewritten = 0;
    char ibuf[128];
    u8 bid[32];
    i32 bidlen = 0;
    for (u32 i = 0; i < phnum; i++) {
        const u8 *p = ph + i * 56;
        u32 pt = rd32(p);
        u64 off = rd64(p + 8), filesz = rd64(p + 32);
        if (pt == 3 /* PT_INTERP */) {
            interp = 1;
            ibuf[0] = 0;
            if (filesz < sizeof ibuf && pread(fd, ibuf, filesz, off) == (i64)filesz) ibuf[filesz] = 0;
            ibuf[sizeof ibuf - 1] = 0;
        } else if (pt == PT_BINCFI) {
            rewritten = 1;
        } else if (pt == PT_NOTE && filesz <= 512 && !bidlen) {
            u8 notes[512];
            if (pread(fd, notes, filesz, off) != (i64)filesz) continue;
            for (u64 q = 0; q + 12 <= filesz;) {
                u32 namesz = rd32(notes + q), descsz = rd32(notes + q + 4), ntype = rd32(notes + q + 8);
                u64 name = q + 12, desc = name + ((namesz + 3) & ~3u);
                if (desc + descsz > filesz) break;
                if (ntype == 3 && namesz == 4 && rd32(notes + name) == 0x00554e47 && descsz <= 31) {
                    memcpy(bid, notes + desc, descsz);
                    bidlen = (i32)descsz;
                    break;
                }
                q = desc + ((descsz + 3) & ~3u);
            }
        }
    }
    if (interp) {
        /* A rewritten copy (started directly, its interpreter the binCFI loader): run by this
           loader too, which tells it the store (LDR-16). */
        if (rewritten) return X_LOADER;
        if (!system_interp(ibuf)) return X_PASS;
        struct fdent de;
        i64 dfd = store_open(s, bid, bidlen, copy, &de);
        if (dfd > 0) sc1(SYS_close, dfd);
        return dfd > 0 ? X_LOADER : X_NOCOPY;
    }
    if (rewritten) return X_PASS;
    const struct hdr *h = (const struct hdr *)__bincfi_header;
    if (!(h->flags & FLAG_STATIC) && bidlen && bidlen == h->bid_len) {
        int same = 1;
        for (i32 i = 0; i < bidlen; i++) same &= bid[i] == h->bid[i];
        if (same) return X_LDSO;
    }
    struct fdent se;
    i64 sfd = store_open(s, bid, bidlen, copy, &se);
    if (sfd > 0) {
        sc1(SYS_close, sfd);
        return X_STATIC;
    }
    return X_MISS;
}

/* A child binCFI cannot protect runs as it is, in every mode: exec following is best effort,
   CFI protects the process itself, and the program may run anything (user decision,
   2026-12-21). Reported unless quiet. */
static void unprotected_child(const struct state *s, const char *path, const char *why) {
    if (s->mode != MODE_QUIET) say("WARNING: exec not followed, CFI not enforced: ", path, why);
}

/* Whether this process may execute `path` (faccessat: the real ids, as access(2)). If it may
   not, the exec fails (the kernel says why) and no child runs, protected or not: nothing to
   warn about (dumpcap is mode 0750, group wireshark, on Ubuntu; docs/cases.md LDR-29). */
enum { SYS_faccessat = 269, X_OK = 1 };
static int may_execute(const char *path) { return sc3(SYS_faccessat, AT_FDCWD, path, X_OK) == 0; }

/* execve(path, argv, envp), followed: a child that is ready for CFI (a store copy) runs
   protected (docs/design.md, M5); any other runs as it is. Runs in vfork and posix_spawn
   children, which share the parent's memory: no state is written, and the new argument
   vector is on the stack (glibc gives a spawn child argc pointers of stack and a 32 KiB
   margin). If the redirected exec fails, the original one is made. */
static i64 exec_follow(struct state *s, const char *path, char *const *argv, char *const *envp) {
    if (is_self_exe(s, path)) path = s->main;
    if (s->follow == FOLLOW_OFF || !path) return sc3(SYS_execve, path, argv, envp);
    i64 fd = sc4(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return sc3(SYS_execve, path, argv, envp); /* the kernel reports why */
    char head[256];
    i64 hn = pread(fd, head, sizeof head - 1, 0);
    char copy[640];
    /* A script: its interpreter, as the kernel would run it (one level). */
    const char *interp = 0, *optarg = 0;
    int cls;
    if (hn > 2 && head[0] == '#' && head[1] == '!') {
        sc1(SYS_close, fd);
        head[hn] = 0;
        char *q = head + 2;
        while (*q == ' ' || *q == '\t') q++;
        interp = q;
        while (*q && *q != ' ' && *q != '\t' && *q != '\n') q++;
        if (*q == ' ' || *q == '\t') {
            *q++ = 0;
            while (*q == ' ' || *q == '\t') q++;
            char *e = q;
            while (*e && *e != '\n') e++;
            while (e > q && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) e--;
            *e = 0;
            if (*q) optarg = q;
        } else {
            *q = 0;
        }
        if (!*interp) return sc3(SYS_execve, path, argv, envp);
        fd = sc4(SYS_openat, AT_FDCWD, interp, O_RDONLY | O_CLOEXEC, 0);
        if (fd < 0) return sc3(SYS_execve, path, argv, envp);
    }
    cls = exec_class(s, fd, copy);
    sc1(SYS_close, fd);
    const char *what = interp ? interp : path;
    if (cls == X_NOTELF || cls == X_PASS) return sc3(SYS_execve, path, argv, envp);
    /* No loader path (a static program's runtime): dynamically linked children are not
       followed. */
    if (!s->loader[0] && (cls == X_LOADER || cls == X_NOCOPY || cls == X_LDSO)) return sc3(SYS_execve, path, argv, envp);
    int runs = may_execute(path) && (!interp || may_execute(interp));
    if (cls == X_SETID || cls == X_MISS || cls == X_NOCOPY) {
        if (runs)
            unprotected_child(s, what,
                              cls == X_SETID  ? " (set-id or capabilities)"
                              : cls == X_MISS ? " (static, not in the store)"
                                              : " (not in the store)");
        return sc3(SYS_execve, path, argv, envp);
    }
    if (s->follow == FOLLOW_WARN) {
        if (runs && s->mode != MODE_QUIET)
            say("WARNING: exec not followed (BINCFI_FOLLOW_EXEC=warn), CFI not enforced: ", what, "");
        return sc3(SYS_execve, path, argv, envp);
    }
    i64 argc = 0;
    if (argv)
        while (argv[argc]) argc++;
    const char *nv[argc + 10];
    i64 k = 0;
    const char *file;
    if (cls == X_LDSO && !interp) { /* the system ld.so run as a program: this loader instead */
        file = s->loader;
        nv[k++] = argc ? argv[0] : file;
        if (s->store[0]) { /* the store that has the copies, whatever the environment (LDR-16) */
            nv[k++] = "--bincfi-store";
            nv[k++] = s->store;
        }
        for (i64 i = 1; i < argc; i++) nv[k++] = argv[i];
    } else if (cls == X_STATIC) { /* its store copy runs on its own */
        file = copy;
        if (interp) {
            nv[k++] = interp;
            if (optarg) nv[k++] = optarg;
            nv[k++] = path;
        } else {
            nv[k++] = argc ? argv[0] : path;
        }
        for (i64 i = 1; i < argc; i++) nv[k++] = argv[i];
    } else if (cls == X_LOADER) { /* loader [--bincfi-store DIR] --argv0 ARGV0 PROGRAM ARGS */
        file = s->loader;
        nv[k++] = s->loader;
        if (s->store[0]) { /* the store that has the copy, whatever the environment (LDR-16) */
            nv[k++] = "--bincfi-store";
            nv[k++] = s->store;
        }
        nv[k++] = "--argv0";
        if (interp) {
            nv[k++] = interp;
            nv[k++] = interp;
            if (optarg) nv[k++] = optarg;
            nv[k++] = path;
        } else {
            nv[k++] = argc ? argv[0] : path;
            nv[k++] = path;
        }
        for (i64 i = 1; i < argc; i++) nv[k++] = argv[i];
    } else {
        return sc3(SYS_execve, path, argv, envp);
    }
    nv[k] = 0;
    sc3(SYS_execve, file, nv, envp);
    return sc3(SYS_execve, path, argv, envp);
}

static int is_anon(u32 kind) { return kind == K_ANON || kind == K_FFI || kind == K_JIT; }

static i32 count_anon(const struct state *s) {
    i32 n = 0;
    for (i32 i = 0; i < s->nmods; i++) n += is_anon(s->mods[i].kind);
    return n;
}

/* Whether [lo, hi) overlaps a module's own pages (not K_ANON, K_FFI or K_JIT: a zone's
   protection is checked again whenever it gains PROT_EXEC): under the update lock, or ... */
static int overlaps_locked(const struct state *s, u64 lo, u64 hi) {
    for (i32 i = 0; i < s->nmods; i++)
        if (!is_anon(s->mods[i].kind) && s->mods[i].lo < hi && lo < s->mods[i].hi) return 1;
    return 0;
}

/* ... without it, retried like find_mod: other threads' updates move entries (torn reads). */
static int overlaps_module(struct state *s, u64 lo, u64 hi) {
    for (;;) {
        u32 q = __atomic_load_n(&s->seq, __ATOMIC_ACQUIRE);
        if (q & 1) {
            __asm__ volatile("pause");
            continue;
        }
        int r = overlaps_locked(s, lo, hi);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&s->seq, __ATOMIC_RELAXED) == q) return r;
    }
}

static void add_exec_memory(struct state *s, u64 lo, u64 hi) {
    lo &= ~(u64)(PAGE - 1);
    struct upd u;
    begin_update(&u);
    if (!overlaps_locked(s, lo, hi)) {
        struct mod m = {lo, hi, lo, K_ANON, 0, 0, 0, 0, 0};
        add_mod(s, &m);
        s->nanon++;
        if (!s->anon_warned && s->mode != MODE_QUIET)
            say("WARNING: executable memory outside any module, CFI not enforced in it (JIT code, closures)", "", "");
        s->anon_warned = 1;
    }
    end_update(&u);
}

/* munmap, with the K_ANON and K_FFI entries in the range removed under the same lock: another
   thread's mmap can return the range as soon as it is unmapped, and its registration must
   come after the removal, not before. A zone (K_JIT) loses only the unmapped pages: what is
   left of it on either side stays (with MAXMODS entries already, a right part is lost, and
   calls into it are violations). */
static void ss_unmapped(u64 lo, u64 hi);

static i64 unmap(struct state *s, u64 lo, u64 len) {
    ss_unmapped(lo, lo + len);
    if (!__atomic_load_n(&s->nanon, __ATOMIC_RELAXED)) return sc2(SYS_munmap, lo, len);
    struct upd u;
    begin_update(&u);
    i64 r = sc2(SYS_munmap, lo, len);
    if (r == 0) {
        u64 hi = lo + ((len + PAGE - 1) & ~(u64)(PAGE - 1));
        struct mod right = {0};
        i32 k = 0;
        for (i32 i = 0; i < s->nmods; i++) {
            struct mod m = s->mods[i];
            if (!(is_anon(m.kind) && m.lo < hi && lo < m.hi)) {
                s->mods[k++] = m;
                continue;
            }
            if (m.kind == K_JIT && zone_cut(&m, lo, hi, &right)) s->mods[k++] = m; /* a zone keeps the rest */
        }
        s->nmods = k;
        if (right.hi) add_mod(s, &right); /* in order: the range between is empty now */
        s->nanon = count_anon(s);
    }
    end_update(&u);
    return r;
}

/* Executable memory the program makes itself (mmap, mprotect with PROT_EXEC), outside the
   modules: a zone if a JIT engine's verified allocator asks for it in a process that enables
   the engine (jit.c jit_exec_request); otherwise refused in deny mode (-EACCES), or made,
   registered as K_ANON and reported once. A module's own pages (overlapping a GTT entry) are
   left alone. `site`: the return address of the hooked `syscall`'s call. */
static i64 exec_memory(struct state *s, i64 nr, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5, i64 a6, u64 site) {
    int fixed = nr != SYS_mmap || (a4 & 0x10 /* MAP_FIXED */);
    if (fixed && overlaps_module(s, (u64)a1, (u64)a1 + (u64)a2)) return sc6(nr, a1, a2, a3, a4, a5, a6);
    i64 jr;
    if (jit_exec_request(s, nr, a1, a2, a3, a4, a5, a6, site, &jr)) return jr;
    if (s->mode == MODE_DENY) {
        say("denied: executable memory outside any module (CFI cannot check code there)", "", "");
        return -EACCES;
    }
    i64 r = sc6(nr, a1, a2, a3, a4, a5, a6);
    if ((u64)r <= (u64)-4096) {
        u64 lo = nr == SYS_mmap ? (u64)r : (u64)a1;
        add_exec_memory(s, lo, lo + (u64)a2);
    }
    return r;
}

/* rt_sigaction: the kernel enters every handler of a rewritten module at rt.s
   __bincfi_sig_tramp, which goes on to the handler's translation (a CALL-class target, else a
   violation) through the table (rt_sig_enter); the program gets back the address it gave
   (oldact). The table entry is written before the system call (a signal may arrive as soon as
   the kernel has the trampoline), and put back if the call fails. The restorer stays original:
   the kernel pushes it as the handler's return address, which the handler's rewritten `ret`
   translates (it is CK, in the RET class). The table is written only for a handler that is an
   address, so vfork and posix_spawn children resetting handlers to SIG_DFL write nothing. A
   handler with bit 63 set is no user address (SIG_ERR, -1, which vim installs for SIGTSTP;
   docs/cases.md LDR-6): the kernel accepts it, and a delivery faults as in the original. It is
   passed through. A libffi closure (a ctypes callback) needs %r10 at its entry, as its
   trampoline would set it (ffi_target): it is kept with the translation, and the trampoline
   sets it (docs/cases.md LDR-21). */
static i64 sigaction_hook(struct state *s, i64 sig, const u64 *act, u64 *oldact, i64 size) {
    u64 k[4];
    const u64 *a = act;
    u64 orig = 0, xlat = 0, r10 = 0, prev_orig = 0, prev_xlat = 0, prev_r10 = 0;
    int tracked = sig > 0 && sig <= 64;
    if (act && act[0] > 1 /* not SIG_DFL or SIG_IGN */ && !(act[0] >> 63)) {
        orig = act[0];
        xlat = rt_dispatch(orig, CLS_CALL, &r10, 0);
        if (!xlat) violation("signal handler", "", orig);
        memcpy(k, act, sizeof k);
        k[0] = tracked ? (u64)__bincfi_sig_tramp : xlat; /* untracked: the kernel refuses it */
        a = k;
    }
    struct upd u;
    if (xlat && tracked) {
        begin_update(&u);
        prev_orig = s->sig_orig[sig];
        prev_xlat = s->sig_xlat[sig];
        prev_r10 = s->sig_r10[sig];
        s->sig_orig[sig] = orig;
        s->sig_r10[sig] = r10;
        __atomic_store_n(&s->sig_xlat[sig], xlat, __ATOMIC_RELEASE);
    }
    i64 r = sc4(SYS_rt_sigaction, sig, a, oldact, size);
    if (xlat && tracked) {
        if (r != 0) {
            s->sig_orig[sig] = prev_orig;
            s->sig_r10[sig] = prev_r10;
            __atomic_store_n(&s->sig_xlat[sig], prev_xlat, __ATOMIC_RELEASE);
        }
        end_update(&u);
    }
    if (r == 0 && tracked && oldact && oldact[0] == (u64)__bincfi_sig_tramp)
        oldact[0] = xlat ? prev_orig : s->sig_orig[sig];
    return r;
}

/* -- the shadow stack (M5d; docs/design.md) ---------------------------------------------- */

/* Each thread's header page, at its %gs base (runtime/lookup.s BINCFI_SS_*): the top entry
   (SSP) and the distance to its twin; the pending switch (a jmp_buf | 1, a ucontext | 2 for
   setcontext, | 3 for swapcontext; recorded at the entry of glibc's longjmp or of the context
   functions and made at their final jump or context return); SSP saved around a clone; the
   current region [LO, HI); the owner's tid; the thread's own mapping (the header and its
   first region) and its size; the signal mask while it creates a thread (lookup.s
   __bincfi_clone_parent); makecontext's ucontext between its entry and its exits. */
enum {
    SS_SSP = 0, SS_TWIN = 8, SS_PEND = 16, SS_SAVED = 24, SS_LO = 32, SS_HI = 40,
    SS_OWNER = 48, SS_SELF = 56, SS_SIZE = 64, SS_MASK = 72, SS_MKCTX = 80,
    SS_JIT = 88, /* 88-111: JIT engines' gate cache (jit.c, runtime/jit.s) */
};
/* Bit 63: a signal frame's words (its token, the pending switch it saved); no return address
   has it. A restore token is (its address + 8) | 1, as CET's: where a stack was left. */
#define SS_MARK (1UL << 63)
#define SS_MAXREG 32768
#define SS_HINTS (1 << 18) /* ss_stack's hints: 2 MiB, reserved (pages touched as hints are written) */
/* ucontext_t: uc_stack.ss_sp, uc_stack.ss_size, gregs[REG_RSP], and binCFI's {SSP, region
   base, region size}: in __fpregs_mem's bytes 464-511, which the processor leaves to software
   and glibc never writes (getcontext stores only fnstenv and mxcsr there). Every glibc's
   ucontext_t has them; CET's __ssp (+0x3a8) exists only with glibc 2.28 or later headers,
   which a program does not show (docs/cases.md SS-10). */
enum { UC_SS_SP = 0x10, UC_SS_SIZE = 0x20, UC_RSP = 0xa0, UC_SSP = 0x378 };

static inline u64 gs_get(u64 off) {
    u64 v;
    __asm__ volatile("mov %%gs:(%1), %0" : "=r"(v) : "r"(off) : "memory");
    return v;
}
static inline void gs_set(u64 off, u64 v) { __asm__ volatile("mov %0, %%gs:(%1)" ::"r"(v), "r"(off) : "memory"); }

static inline u64 rd(u64 a) { return *(volatile u64 *)a; }
static inline void wr(u64 a, u64 v) { *(volatile u64 *)a = v; }

/* The registry of shadow stack regions (a mapping of its own; struct state holds its address):
   every thread's first region (key 0), makecontext's (key: the context's stack) and those of
   stacks a stack switch went to (key: the stack pointer it loaded, keysize 8), sorted by lo.
   Changed under its lock with signals blocked; read without the lock, by its sequence count,
   as the modules are. */
struct region {
    u64 lo, hi;      /* the slots: [lo, hi); the last one holds 0 */
    i64 twin;        /* from a slot to its R' */
    u64 key, keysize; /* makecontext's uc_stack, a switch's stack pointer, 0 for a thread's first region */
    u64 map, mapsize; /* the mapping, unmapped with the region (0: the thread's own, with its header) */
    u64 handle, ssp; /* left at a stack switch (ss_stack): the stack pointer it left, and SSP; else 0 */
};
struct registry {
    u32 seq, n, nctx, lock; /* lock: as the update lock (take), its own */
    u64 pad2[7];
    struct region r[SS_MAXREG];
    u64 hint[SS_HINTS]; /* by a hash of a stack pointer a region recorded: lo | index << 48 (ss_stack) */
};
#define REGISTRY_SIZE (((sizeof(struct registry)) + PAGE - 1) & ~(u64)(PAGE - 1))

static struct registry *REG(void) { return (struct registry *)ST()->registry; }

static void repair_regions(struct registry *g) {
    for (u32 i = 1; i < g->n; i++) {
        struct region r = g->r[i];
        u32 j = i;
        while (j > 0 && g->r[j - 1].lo > r.lo) {
            g->r[j] = g->r[j - 1];
            j--;
        }
        g->r[j] = r;
    }
    u32 k = 0, nctx = 0;
    for (u32 i = 0; i < g->n; i++)
        if (!k || g->r[i].lo >= g->r[k - 1].hi) {
            g->r[k++] = g->r[i];
            nctx += g->r[i].key != 0;
        }
    g->n = k;
    g->nctx = nctx;
}

static void reg_begin(struct upd *u) {
    u64 all = ~0UL;
    sc4(SYS_rt_sigprocmask, 0 /* SIG_BLOCK */, &all, &u->oldmask, 8);
    struct registry *g = REG();
    int took_over = take(&g->lock);
    __atomic_store_n(&g->seq, (g->seq + 1) | 1, __ATOMIC_SEQ_CST);
    if (took_over) repair_regions(g);
}

static void reg_end(struct upd *u) {
    struct registry *g = REG();
    __atomic_store_n(&g->seq, g->seq + 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g->lock, 0, __ATOMIC_RELEASE);
    sc4(SYS_rt_sigprocmask, 2 /* SIG_SETMASK */, &u->oldmask, 0, 8);
}

static void reg_insert(const struct region *r) {
    struct registry *g = REG();
    if (g->n >= SS_MAXREG) return;
    u32 i = g->n;
    while (i > 0 && g->r[i - 1].lo > r->lo) {
        g->r[i] = g->r[i - 1];
        i--;
    }
    g->r[i] = *r;
    g->n++;
    g->nctx += r->key != 0;
}

/* The index of the region whose lo is `lo`, or g->n: `guess` first (an index a hint recorded,
   right until a region is inserted or removed), then by binary search. */
static u32 reg_at(struct registry *g, u64 lo, u64 guess) {
    if (guess < g->n && g->r[guess].lo == lo) return (u32)guess;
    u32 a = 0, b = g->n;
    while (a < b) {
        u32 m = (a + b) / 2;
        if (g->r[m].lo < lo)
            a = m + 1;
        else
            b = m;
    }
    return a < g->n && g->r[a].lo == lo ? a : g->n;
}

/* A hint: the region that recorded a stack pointer, by its lo and a guess of its index (a
   region's lo is below 2^47: map_random); never trusted. */
#define HINT_LO 0xffffffffffffUL
static u64 *hint_of(struct registry *g, u64 sp) { return &g->hint[((sp >> 4) * 0x9e3779b97f4a7c15UL) >> (64 - 18)]; }

static void reg_remove(u32 i) {
    struct registry *g = REG();
    g->nctx -= g->r[i].key != 0;
    for (u32 j = i + 1; j < g->n; j++) g->r[j - 1] = g->r[j];
    g->n--;
}

/* The region holding slot address `a`, without the lock. */
static int region_of(u64 a, struct region *out) {
    struct registry *g = REG();
    for (u32 spins = 0;;) {
        u32 q = __atomic_load_n(&g->seq, __ATOMIC_ACQUIRE);
        if (q & 1) {
            if (!(++spins & 0xfffff) && owner_gone(__atomic_load_n(&g->lock, __ATOMIC_RELAXED))) {
                struct upd u; /* forked mid-update: take over, repair, release */
                reg_begin(&u);
                reg_end(&u);
            }
            __asm__ volatile("pause");
            continue;
        }
        u32 lo = 0, hi = g->n;
        int found = 0;
        while (lo < hi) {
            u32 mid = (lo + hi) / 2;
            if (a < g->r[mid].lo)
                hi = mid;
            else if (a >= g->r[mid].hi)
                lo = mid + 1;
            else {
                *out = g->r[mid];
                found = 1;
                break;
            }
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&g->seq, __ATOMIC_RELAXED) == q) return found;
    }
}

/* Map `total` bytes PROT_NONE at a random page in [1 TiB, 126 TiB), not next to the other
   mappings, so a leaked library or stack address does not give the shadow stacks away (their
   addresses are otherwise only in %gs bases and the registry; /proc/self/maps shows them: M7).
   The address, or 0. */
static u64 map_random(u64 total) {
    i64 r = -1;
    for (int tries = 0; tries < 4 && (u64)r > (u64)-4096; tries++) {
        u64 rnd = 0;
        if (sc3(SYS_getrandom, (i64)&rnd, 8, 1 /* GRND_NONBLOCK */) != 8) break;
        u64 lo = 1UL << 40, span = (126UL << 40) - lo - total;
        u64 hint = (lo + rnd % span) & ~(u64)(PAGE - 1);
        r = sc6(SYS_mmap, hint, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
    }
    if ((u64)r > (u64)-4096) r = sc6(SYS_mmap, 0, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    return (u64)r > (u64)-4096 ? 0 : (u64)r;
}

/* A new region of `bytes` slots (page-rounded). A thread's (with_header): [guard][shadow]
   [header][guard][twin], the header right above its first region, which grows down, away from
   it; four mappings in the kernel's count (vm.max_map_count). Any other (makecontext's, a
   stack switch's: a process may have thousands): [guard][twin][shadow], two mappings, the
   twin right below. Either way an overflow meets a guard page: every push writes a slot's twin
   (__bincfi_ss_push, jit.s, a signal frame), and the twin of a slot below the shadow stack is
   in the guard page; the slot itself, written first by some, is then the top of the twin:
   the twin of the last slot, which holds 0 and is never a return's. Fills *r (map/mapsize: the
   whole mapping); 0 if it cannot. */
static int region_new(u64 bytes, int with_header, struct region *r) {
    bytes = (bytes + PAGE - 1) & ~(u64)(PAGE - 1);
    if (bytes < PAGE) bytes = PAGE;
    u64 head = with_header ? PAGE : 0;
    u64 total = with_header ? PAGE + bytes + head + PAGE + bytes : PAGE + bytes + bytes;
    u64 m = map_random(total);
    if (!m) return 0;
    u64 lo = with_header ? m + PAGE : m + PAGE + bytes;
    i64 twin = with_header ? (i64)(bytes + head + PAGE) : -(i64)bytes;
    if (with_header ? sc3(SYS_mprotect, lo, bytes + head, PROT_READ | PROT_WRITE) != 0 ||
                          sc3(SYS_mprotect, lo + (u64)twin, bytes, PROT_READ | PROT_WRITE) != 0
                    : sc3(SYS_mprotect, m + PAGE, 2 * bytes, PROT_READ | PROT_WRITE) != 0) {
        sc2(SYS_munmap, m, total);
        return 0;
    }
    r->lo = lo;
    r->hi = lo + bytes;
    r->twin = twin;
    r->key = r->keysize = 0;
    r->map = m;
    r->mapsize = total;
    r->handle = r->ssp = 0;
    return 1;
}

/* A shadow stack's size for a stack of `stack` bytes: as large, so it cannot overflow before
   the stack does (a call takes at least 8 bytes of stack and 8 of shadow stack), as the kernel
   sizes CET shadow stacks, but at most 2 GiB where the kernel takes 4: with its twin, a region
   then reserves as much address space as a CET shadow stack, so `ulimit -s unlimited` under an
   address-space limit works as under CET (docs/cases.md SS-13). 2 GiB holds 256M nested calls;
   an overflow meets the guard page. */
#define SS_MAX (2UL << 30)
/* A stack switch's region (ss_stack), for a stack whose size binCFI does not see: as a
   thread's, but at most 8 MiB, the usual thread stack. Coroutine stacks are smaller (2 MiB
   and 128 KiB by default in the libraries docs/cases.md SS-14 names), and under `ulimit -s
   unlimited` thousands of coroutines would each reserve 4 GiB. A coroutine stack larger than 8 MiB, with more than a
   million calls nested on it, overflows the shadow stack first: a fault at the guard page. */
#define SS_COROUTINE (8UL << 20)
static u64 ss_size(u64 stack) {
    if (!stack || stack > SS_MAX) stack = SS_MAX;
    return stack;
}

/* Give the calling thread a header and a first region of `bytes`, at its %gs base; stops the
   process if it cannot. */
static void ss_install(u64 bytes) {
    struct region r = {0}; /* GCC 8 and 9: maybe-uninitialized (docs/cases.md TC-7) */
    u64 tid = (u64)sc0(SYS_gettid);
    if (!region_new(ss_size(bytes), 1, &r)) {
        say_fatal("cannot map a shadow stack for a thread", "", "");
        sc1(SYS_exit_group, 127);
    }
    u64 h = r.hi; /* the header, above the region */
    u64 *hp = (u64 *)h;
    hp[SS_SSP / 8] = r.hi - 8;
    hp[SS_TWIN / 8] = (u64)r.twin;
    hp[SS_LO / 8] = r.lo;
    hp[SS_HI / 8] = r.hi;
    hp[SS_OWNER / 8] = tid;
    hp[SS_SELF / 8] = r.map;
    hp[SS_SIZE / 8] = r.mapsize;
    r.map = r.mapsize = 0; /* unmapped with the header (ss_release) */
    struct upd u;
    reg_begin(&u);
    reg_insert(&r);
    reg_end(&u);
    if (sc2(SYS_arch_prctl, ARCH_SET_GS, h) != 0) {
        say_fatal("cannot set %gs for a thread's shadow stack", "", "");
        sc1(SYS_exit_group, 127);
    }
}

/* A thread's exit (60): its header and first region go, with signals blocked (a handler
   would use them); the registry forgets the region. Only the owner does it: a vfork child
   shares its parent's. */
static void ss_release(void) {
    if (gs_get(SS_OWNER) != (u64)sc0(SYS_gettid)) return;
    u64 base = gs_get(SS_SELF), size = gs_get(SS_SIZE), lo = base + PAGE;
    struct upd u;
    reg_begin(&u); /* signals stay blocked: the thread exits */
    struct registry *g = REG();
    for (u32 i = 0; i < g->n; i++)
        if (g->r[i].lo == lo && !g->r[i].key) {
            reg_remove(i);
            break;
        }
    __atomic_store_n(&g->seq, g->seq + 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g->lock, 0, __ATOMIC_RELEASE);
    sc2(SYS_arch_prctl, ARCH_SET_GS, 0);
    sc2(SYS_munmap, base, size);
}

/* The regions of makecontext's and switched-to stacks that a munmap of [lo, hi) removes go
   with them. */
static void ss_unmapped(u64 lo, u64 hi) {
    struct registry *g = REG();
    if (!g || !__atomic_load_n(&g->nctx, __ATOMIC_RELAXED)) return;
    struct upd u;
    reg_begin(&u);
    for (u32 i = 0; i < g->n;) {
        struct region *r = &g->r[i];
        if (r->key && r->key < hi && lo < r->key + r->keysize) {
            u64 m = r->map, n = r->mapsize;
            reg_remove(i);
            sc2(SYS_munmap, m, n);
        } else {
            i++;
        }
    }
    reg_end(&u);
}

/* A shadow stack event the debug loader reports (BINCFI_DEBUG_SS): something binCFI does not
   follow, which fails closed if it matters. */
static void ss_event(const char *what, u64 v) {
    struct state *s = ST();
    if (!s->debug_ss) return;
    char buf[24];
    buf[cat_hex(buf, 0, sizeof buf, v)] = 0;
    say_debug("shadow stack: ", what, buf);
}

/* A clone-family child (rt.s __bincfi_child_init), before it runs anything else. Its %gs
   base is still its parent's. It may read nothing its parent can change meanwhile (the
   parent may even have exited, its header gone), so the site classified the clone in the
   flags before the system call, which the child inherits (lookup.s __bincfi_clone_parent;
   docs/cases.md SS-3): CF a copy of the parent's memory (no CLONE_VM), ZF or SF a thread
   (CLONE_VM without CLONE_VFORK), neither a vfork child. A copy has a copy of everything:
   the header only becomes the child's. A thread gets a header and a shadow stack of its own,
   empty, as the kernel gives a CET thread, sized as the kernel sizes it: clone3's stack_size,
   which the parent left in mask[-1] with ZF (0 for clone), else RLIMIT_STACK (docs/cases.md
   SS-13). Until then it must take no signal, whose frame would go on its parent's shadow
   stack: with ZF, the parent blocked every signal and left the mask in `mask`, right below the
   thread's first stack pointer (docs/cases.md SS-11); SF, a thread without a stack of its own,
   is not covered. A vfork
   child shares the parent's header and shadow stack until it execs or exits, and the parent
   restores its SSP afterwards: the child gets a copy of the top entry (the call into vfork,
   or into syscall()), which its return from it pops, as glibc's CET vfork leaves the parent's
   entry in place (docs/compat.md P7). */
HID void rt_clone_child(u64 flags, const u64 *mask) {
    struct state *s = ST();
    if (flags & 1 /* CF */) {
        gs_set(SS_OWNER, (u64)sc0(SYS_gettid));
    } else if (flags & 0xc0 /* ZF, SF */) {
        ss_install(flags & 0x40 && mask[-1] ? mask[-1] : s->ss_bytes);
        if (flags & 0x40) sc4(SYS_rt_sigprocmask, 2 /* SIG_SETMASK */, mask, 0, 8);
    } else {
        u64 ssp = gs_get(SS_SSP), tw = gs_get(SS_TWIN);
        gs_set(SS_SSP, ssp - 8);
        wr(ssp - 8, rd(ssp));
        wr(ssp - 8 + tw, rd(ssp + tw));
    }
}

/* Switch to `target`, a shadow stack pointer saved by setjmp or a context function, from
   `cur` (the current SSP, after the switching function's own entry is gone if it does not
   return). On the current region, a target at or above cur pops to it (CET's incssp). On
   another region (the registry), as CET's rstorssp: the nearest restore token at or below
   the target must be there; it is consumed, a restore token is left on the region being left
   (CET's saveprevssp: a later switch back finds it), and the region becomes the current one,
   with signals blocked while the header changes. Anything else (no token, no region, a
   position below cur) is not followed: nothing changes, and the returns that follow fail.
   Returns whether it switched or popped. */
static int ss_switch(u64 cur, u64 target, const char *what) {
    u64 lo = gs_get(SS_LO), hi = gs_get(SS_HI);
    if (target & 7) {
        ss_event(what, target);
        return 0;
    }
    if (lo <= target && target < hi) {
        if (target < cur) {
            ss_event(what, target);
            return 0;
        }
        gs_set(SS_SSP, target);
        return 1;
    }
    struct region r = {0}; /* GCC 8 and 9: maybe-uninitialized (docs/cases.md TC-7) */
    if (!region_of(target, &r)) {
        ss_event(what, target);
        return 0;
    }
    u64 tok = 0;
    for (u64 a = target - 8; a >= r.lo; a -= 8) {
        u64 v = rd(a);
        if ((v & 1) && !(v & SS_MARK) && (v & ~(u64)7) == a + 8) {
            tok = a;
            break;
        }
    }
    if (!tok) {
        ss_event(what, target);
        return 0;
    }
    u64 all = ~0UL, old;
    sc4(SYS_rt_sigprocmask, 0 /* SIG_BLOCK */, &all, &old, 8);
    wr(tok, 0);
    if (cur - 8 >= lo && cur <= hi) wr(cur - 8, cur | 1);
    gs_set(SS_LO, r.lo);
    gs_set(SS_HI, r.hi);
    gs_set(SS_TWIN, (u64)r.twin);
    gs_set(SS_SSP, target);
    sc4(SYS_rt_sigprocmask, 2 /* SIG_SETMASK */, &old, 0, 8);
    return 1;
}

/* A landing pad's module's table (rewrite/emit.py): {u32 start, end, pad} module offsets of
   the call sites with a landing pad, sorted by start. Whether `ra` - 1 (a return address) is
   in a call site whose landing pad is `pad`. */
static int lands_at(const struct mod *m, u64 ra, u64 pad) {
    if (ra - 1 < m->lo || ra - 1 >= m->hi) return 0;
    const struct hdr *h = (const struct hdr *)(m->base + m->hdr);
    const u32 *t = (const u32 *)(m->base + h->lp);
    u64 n = h->lp_size / 12, off = ra - 1 - m->base, p = pad - m->base, lo = 0, hi = n;
    while (lo < hi) { /* the first call site starting after off */
        u64 mid = (lo + hi) / 2;
        if (t[3 * mid] <= off)
            lo = mid + 1;
        else
            hi = mid;
    }
    /* call-site tables are per function and do not overlap: the one before, if it holds off */
    return lo > 0 && off < t[3 * (lo - 1) + 1] && t[3 * (lo - 1) + 2] == p;
}

/* P9: libgcc moved %rsp to the landing frame's (sp), with the landing pad at sp[0]: pop the
   entries of the frames the unwinder discarded, up to and including the first whose return
   address is a call site the landing pad's LSDA maps to that pad (the landing frame's own
   call into them), and the signal frames' words between. If no entry maps to it, nothing is
   popped and it is reported: the landing frame's next return fails. */
static void ss_eh_return(u64 *sp) {
    struct state *s = ST();
    u64 pad = sp[0];
    struct mod m;
    if (find_mod(s, pad, &m) && m.kind == K_REWRITTEN && m.hdr) {
        u64 hi = gs_get(SS_HI);
        for (u64 a = gs_get(SS_SSP); a < hi - 8; a += 8) {
            u64 v = rd(a);
            if (!(v & SS_MARK) && lands_at(&m, v, pad)) {
                gs_set(SS_SSP, a + 8);
                return;
            }
        }
    }
    say("WARNING: shadow stack: no frame lands at the landing pad at ", "", "");
    ss_event("eh_return: no entry for the landing pad ", pad);
}

/* P6: makecontext's exit: the context gets a region of its own (or the one it had: the same
   stack again, as coroutine pools do), sized as its stack, with the entry of the return to
   __start_context, which makecontext stored at the context's stack pointer and the context
   function's `ret` pops, and a restore token below it, the context's shadow stack pointer;
   binCFI's fields (UC_SSP) get {that pointer, the region's base, its size}, as glibc's CET
   makecontext's __ssp. */
static void ss_makecontext(u64 *ucp) {
    u64 sp = ucp[UC_RSP / 8], ret = rd(sp);
    u64 key = ucp[UC_SS_SP / 8], keysize = ucp[UC_SS_SIZE / 8];
    u64 x = rt_dispatch(ret, CLS_RET, 0, 0);
    if (!x) {
        ss_event("makecontext: no translation for the return to ", ret);
        return;
    }
    struct region r = {0}; /* GCC 8 and 9: maybe-uninitialized (docs/cases.md TC-7) */
    int have = 0;
    struct upd u;
    reg_begin(&u);
    struct registry *g = REG();
    for (u32 i = 0; i < g->n; i++)
        if (g->r[i].key && g->r[i].key < key + keysize && key < g->r[i].key + g->r[i].keysize) {
            if (g->r[i].key == key && g->r[i].keysize == keysize) {
                r = g->r[i];
                have = 1;
                break;
            }
            sc2(SYS_munmap, g->r[i].map, g->r[i].mapsize); /* another context on part of it: gone */
            reg_remove(i);
            i--;
        }
    if (!have) {
        if (g->n >= SS_MAXREG || !region_new(keysize, 0, &r)) {
            reg_end(&u);
            say("WARNING: shadow stack: no region for a makecontext context", "", "");
            return;
        }
        r.key = key;
        r.keysize = keysize;
        reg_insert(&r);
    }
    reg_end(&u);
    u64 top = r.hi - 16;
    wr(r.hi - 8, 0);
    wr(r.hi - 8 + (u64)r.twin, 0);
    wr(top, ret);
    wr(top + (u64)r.twin, x);
    wr(top - 8, top | 1);
    ucp[UC_SSP / 8] = top;
    ucp[UC_SSP / 8 + 1] = r.lo;
    ucp[UC_SSP / 8 + 2] = r.hi - r.lo;
}

/* D7: before a `%rsp` load that leaves the stack (analysis/anchors.py; docs/cases.md SS-14),
   `old` the stack pointer and `nsp` the value loaded: a coroutine switch (boost.context's
   jump_fcontext), which saves the stack pointer it leaves and loads the one the
   other side saved when it left. As boost's CET code does with its shadow stacks, the current
   region is left with a restore token and records {old, SSP}, and a region that recorded `nsp`
   is resumed through its token (consumed; the record cleared). A stack pointer no region
   recorded gets an empty region (a coroutine's first run), sized as a thread's up to 8 MiB
   (SS_COROUTINE), keyed by `nsp` so that a munmap of its stack removes it (ss_unmapped), and
   reused when that stack pointer is switched to again after its region was left (pools reuse
   stacks; a finished coroutine's region was left at its last switch). A region no switch left
   is in use on a thread (handle 0): never given to another switch, which gets a new region.
   A stack freed without munmap (a malloc'd one) keeps its region until a coroutine starts at
   the same stack pointer (docs/cases.md SS-14). Resuming needs a recorded stack pointer with its
   token, as CET's rstorssp needs a token: a switch anywhere else starts an empty region, where
   every return fails (#CP under CET). The coroutine's return into the side it resumes is a jump
   to the top entry's return address (lookup.s BINCFI_TOP). One registry update, with signals
   blocked until the header has changed. The region to resume is found through a hint (g->hint,
   by the stack pointer it recorded; checked against the registry), in O(1) while no region comes
   or goes, the one left by binary search: servers keep thousands of fibers. A new stack, or a
   hint lost to a collision, scans the registry. */
static void ss_stack(u64 old, u64 nsp) {
    struct state *s = ST();
    u64 cur = gs_get(SS_SSP), lo = gs_get(SS_LO), hi = gs_get(SS_HI), size = ss_size(s->ss_bytes);
    struct region r = {0}; /* GCC 8 and 9: maybe-uninitialized (docs/cases.md TC-7) */
    struct upd u;
    reg_begin(&u);
    struct registry *g = REG();
    u64 h = *hint_of(g, nsp);
    u32 from = reg_at(g, lo, g->n), to = reg_at(g, h & HINT_LO, h >> 48), keyed = g->n;
    if (to == from || to == g->n || !nsp || g->r[to].handle != nsp) {
        to = g->n;
        for (u32 i = 0; i < g->n; i++)
            if (i == from)
                continue;
            else if (nsp && g->r[i].handle == nsp)
                to = i;
            else if (g->r[i].key == nsp && g->r[i].keysize == 8 && g->r[i].handle)
                keyed = i;
            else if (g->r[i].key == nsp && g->r[i].keysize == 8)
                ss_event("stack switch to a stack in use: a new region for ", nsp);
    }
    u64 target;
    if (to < g->n) {
        r = g->r[to];
        target = r.ssp;
        g->r[to].handle = g->r[to].ssp = 0;
        if (target < r.lo + 8 || target >= r.hi || rd(target - 8) != (target | 1)) {
            reg_end(&u); /* its token is gone: the stack was entered since (a longjmp) */
            ss_event("stack switch not followed (no restore token): ", nsp);
            return;
        }
        wr(target - 8, 0);
    } else {
        if (keyed < g->n) { /* the same stack pointer again: its region, emptied */
            r = g->r[keyed];
            if (r.ssp) wr(r.ssp - 8, 0);
            g->r[keyed].handle = g->r[keyed].ssp = 0;
        } else if (g->n >= SS_MAXREG || !region_new(size < SS_COROUTINE ? size : SS_COROUTINE, 0, &r)) {
            reg_end(&u);
            say("WARNING: shadow stack: no region for a stack switch", "", "");
            return;
        }
        target = r.hi - 8;
        wr(target, 0);
        wr(target + (u64)r.twin, 0);
    }
    if (from < g->n) {
        g->r[from].handle = old;
        g->r[from].ssp = cur;
        *hint_of(g, old) = lo | (u64)from << 48;
    }
    if (cur - 8 >= lo && cur <= hi) wr(cur - 8, cur | 1);
    if (to == g->n && keyed == g->n) {
        r.key = nsp;
        r.keysize = 8;
        reg_insert(&r);
    }
    gs_set(SS_LO, r.lo);
    gs_set(SS_HI, r.hi);
    gs_set(SS_TWIN, (u64)r.twin);
    gs_set(SS_SSP, target);
    reg_end(&u);
}

/* The hooks of runtime/lookup.s (rt.s __bincfi_ss_entry): `op` (BINCFI_SS_HOOK), the hooked
   function's first two arguments, and the stack pointer at the hook's call site (at a
   function's entry, sp[0] is the function's return address). */
HID void rt_ss_hook(u64 op, u64 a1, u64 a2, u64 *sp) {
    switch (op) {
    case 1: /* P4: getcontext(ucp): SSP + 8 (its own entry goes when it returns) */
        ((u64 *)a1)[UC_SSP / 8] = gs_get(SS_SSP) + 8;
        ((u64 *)a1)[UC_SSP / 8 + 1] = gs_get(SS_LO);
        break;
    case 2: /* P5: setcontext(ucp): pending */
        gs_set(SS_PEND, a1 | 2);
        break;
    case 3: /* P5: swapcontext(oucp, ucp): oucp gets SSP with swapcontext's own entry, which a
               switch back to it pops by the context return; ucp is pending */
        ((u64 *)a1)[UC_SSP / 8] = gs_get(SS_SSP);
        ((u64 *)a1)[UC_SSP / 8 + 1] = gs_get(SS_LO);
        gs_set(SS_PEND, a2 | 3);
        break;
    case 4: /* P6: makecontext(ucp, ...) */
        gs_set(SS_MKCTX, a1);
        break;
    case 5: {
        u64 ucp = gs_get(SS_MKCTX);
        gs_set(SS_MKCTX, 0);
        if (ucp) ss_makecontext((u64 *)ucp);
        break;
    }
    case 6: /* P9 */
        ss_eh_return(sp);
        break;
    case 9: /* a JIT gate's slow check (runtime/jit.s) */
        jit_gate_miss(a1, a2);
        break;
    case 10: /* D7: a stack switch; sp[0] = the value loaded, 128 bytes of red zone above */
        ss_stack((u64)sp + 136, sp[0]);
        break;
    case 7: { /* P2: a longjmp to another stack, or to no shadow stack address */
        u64 pend = gs_get(SS_PEND);
        gs_set(SS_PEND, 0);
        if ((pend & 3) == 1) {
            u64 saved = rd(pend - 1 + 0x60); /* binCFI's slot (lookup.s __bincfi_ss_setjmp) */
            ss_switch(gs_get(SS_SSP), saved + 8, "longjmp not followed: ");
        }
        break;
    }
    case 8: { /* P5: the context return of setcontext (its own entry goes) or swapcontext */
        u64 pend = gs_get(SS_PEND);
        gs_set(SS_PEND, 0);
        u64 kind = pend & 3, ucp = pend & ~(u64)3;
        if (kind != 2 && kind != 3) break;
        u64 cur = gs_get(SS_SSP) + (kind == 2 ? 8 : 0);
        ss_switch(cur, ((u64 *)ucp)[UC_SSP / 8], "context switch not followed: ");
        break;
    }
    }
}

/* -- system calls the generic hook makes, in signal frames ------------------------------------ */

/* The system-call site table of the rewritten module holding `a`, or 0. */
static const struct syssite *sys_sites(struct state *s, u64 a, u64 *base, u64 *n) {
    struct mod m;
    if (!find_mod(s, a, &m) || m.kind != K_REWRITTEN) return 0;
    const struct hdr *h = (const struct hdr *)(m.base + m.hdr);
    *base = m.base;
    *n = h->sys_size / sizeof(struct syssite);
    return (const struct syssite *)(m.base + h->sys);
}

/* The first entry whose field at `field` (a u32 index into struct syssite) is at least `off`. */
static u64 sys_lower(const struct syssite *e, u64 n, int field, u64 off) {
    u64 lo = 0, hi = n;
    while (lo < hi) {
        u64 mid = (lo + hi) / 2;
        if (((const u32 *)&e[mid])[field] < off)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

/* The site whose call to __bincfi_syscall returns to `ret`, or 0. */
static const struct syssite *site_by_ret(struct state *s, u64 ret, u64 *base) {
    u64 n;
    const struct syssite *e = sys_sites(s, ret, base, &n);
    if (!e) return 0;
    u64 i = sys_lower(e, n, 2, ret - *base);
    return i < n && e[i].ret == ret - *base ? &e[i] : 0;
}

/* The site at `a` (*after = 0) or right before it (`a` is the next instruction, *after = 1),
   or 0. */
static const struct syssite *site_by_orig(struct state *s, u64 a, u64 *base, int *after) {
    u64 n;
    const struct syssite *e = sys_sites(s, a, base, &n);
    if (!e) return 0;
    u64 off = a - *base, i = sys_lower(e, n, 0, off);
    if (i < n && e[i].site == off) {
        *after = 0;
        return &e[i];
    }
    if (i > 0 && e[i - 1].site + 2 == off) {
        *after = 1;
        return &e[i - 1];
    }
    return 0;
}

/* Every handler of a rewritten module is entered at rt.s __bincfi_sig_tramp, which calls this
   with the kernel's frame (`uc`; the restorer's address, the handler's return address, is
   right below it) and then enters the handler's translation, which this returns, with the
   frame as the kernel built it. The interrupted RIP stays the translated address the kernel
   saved (docs/syscalls.md §0, B1), except for a system call the generic hook makes for a site
   (rt.s __bincfi_sys_plain, with the site's registers but %rsp, %rcx and the flags): it is
   shown as made at the site, at its `syscall` (as the kernel leaves it when it restarts the
   call) or after it, with the site's %rsp and %rcx. The hook is called through the site's
   __bincfi_syscall below the site's red zone, so its return address is at %rsp. glibc 2.41
   and later cancel a thread blocked in a system call only when the interrupted address is
   inside their __syscall_cancel_arch (cases.md LDR-18). rt_sigreturn_fix maps it back.

   The shadow stack gets the kernel's CET signal frame (M5d D3): a token (the SSP before the
   frame, with bit 63), whose twin keeps the RIP the handler is shown; the pending switch
   (bit 63 set), which is cleared for the handler, with SAVED in its twin (a clone in the
   handler saves over it; docs/cases.md SS-12); and the restorer's entry (R = the restorer
   the program gave, R' = its translation), which the handler's return pops. rt_sigreturn
   checks the token and puts SSP, the pending switch and SAVED back.
   Returns the handler's translation and the %r10 it needs (sigaction_hook), in %rax and %rdx. */
struct sig_entry {
    u64 handler, r10;
};
HID struct sig_entry rt_sig_enter(i64 sig, u64 *uc) {
    struct state *s = ST();
    u64 *rcx = uc + 19, *rsp = uc + 20, *rip = uc + 21; /* uc_mcontext (offset 40), gregs[14..16] */
    u64 plain = (u64)__bincfi_sys_plain;
    if (*rip == plain || *rip == plain + 2) {
        u64 base;
        const struct syssite *e = site_by_ret(s, *(const u64 *)*rsp, &base);
        if (e) {
            u64 site = base + e->site;
            *rip = *rip == plain ? site : site + 2;
            if (*rcx == plain + 2) *rcx = site + 2;
            *rsp += 8 + 128; /* the return address, the red zone */
        }
    }
    struct sig_entry e = {0, 0};
    if (sig > 0 && sig <= 64)
        for (;;) { /* the pair as one sigaction wrote it */
            u32 q = read_begin(s);
            e.handler = s->sig_xlat[sig];
            e.r10 = s->sig_r10[sig];
            if (read_end(s, q)) break;
        }
    if (!e.handler) violation("signal delivery", " without a handler", (u64)sig);
    u64 restorer = uc[-1], rx = rt_dispatch(restorer, CLS_RET, 0, 0);
    if (!rx) violation("signal restorer", "", restorer);
    u64 ssp = gs_get(SS_SSP), tw = gs_get(SS_TWIN);
    gs_set(SS_SSP, ssp - 24); /* first: a signal while the frame is written goes below it */
    wr(ssp - 8, ssp | SS_MARK);
    wr(ssp - 8 + tw, *rip);
    wr(ssp - 16, gs_get(SS_PEND) | SS_MARK);
    wr(ssp - 16 + tw, gs_get(SS_SAVED));
    wr(ssp - 24, restorer);
    wr(ssp - 24 + tw, rx);
    gs_set(SS_PEND, 0);
    return e;
}

/* rt_sigreturn (rt.s, before the system call, which it makes at the site's stack pointer):
   the kernel resumes at the frame's RIP (docs/syscalls.md §0, A3). The shadow stack's top
   must be the signal frame rt_sig_enter pushed, the handler's return having popped the
   restorer's entry: otherwise it is a violation (CET's sigreturn token check). SSP, the
   pending switch and SAVED are put back.
   - The RIP the handler was shown resumes; a generic-hook site or the instruction after one
     at its translation (LDR-18).
   - A RIP the handler changed resumes at the translation of an original address that is a
     CALL or RET target (a function, a label). Any other original address is a violation, as
     is a translated address (the kernel saved another: SROP, M5d D3) and an address outside
     every module's code (the vDSO's `syscall`s, libffi's trampolines, no module): LDR-28.
     Code binCFI does not instrument (warn and quiet modes) is left as it is. */
HID void rt_sigreturn_fix(u64 *uc) {
    struct state *s = ST();
    u64 *rip = uc + 21; /* uc_mcontext (offset 40), gregs[REG_RIP = 16] */
    u64 ssp = gs_get(SS_SSP), tw = gs_get(SS_TWIN);
    u64 pend = rd(ssp), tok = rd(ssp + 8);
    if (!(pend & SS_MARK) || tok != ((ssp + 16) | SS_MARK)) violation("rt_sigreturn", " without its signal frame", *rip);
    u64 shown = rd(ssp + 8 + tw);
    gs_set(SS_PEND, pend & ~SS_MARK);
    gs_set(SS_SAVED, rd(ssp + tw));
    gs_set(SS_SSP, ssp + 16);
    struct mod m;
    int found = find_mod(s, *rip, &m);
    if (*rip == shown) {
        u64 base;
        int after;
        const struct syssite *e = found && m.kind == K_REWRITTEN ? site_by_orig(s, *rip, &base, &after) : 0;
        if (e) *rip = base + (after ? e->next : e->xlat);
        return;
    }
    if (found && (m.kind == K_ORIGINAL || m.kind == K_ANON)) return;
    if (found && m.kind == K_JIT) jit_sigreturn(*rip);
    if (!found || m.kind != K_REWRITTEN) violation("rt_sigreturn", " to an address outside every module's code", *rip);
    if (m.hdr && *rip - m.base >= ((const struct hdr *)(m.base + m.hdr))->segment)
        violation("rt_sigreturn", " to a translated address the kernel did not save", *rip);
    u64 r = mtt_lookup(&m, *rip, m.mtt_call, m.call_log2);
    if (!r) r = mtt_lookup(&m, *rip, m.mtt_ret, m.ret_log2);
    if (!r) violation("rt_sigreturn", " to an original address that is no CALL or RET target", *rip);
    *rip = r;
}

/* libffi's request for its closures' memory (MAP_FFI and PROT_EXEC): mapped without
   PROT_EXEC and registered as K_FFI, in every mode. The trampolines libffi writes there are
   interpreted (ffi_target), never run. Mapped under the update lock, like unmap. */
static i64 ffi_memory(struct state *s, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5, i64 a6) {
    struct upd u;
    begin_update(&u);
    i64 r = sc6(SYS_mmap, a1, a2, a3 & ~PROT_EXEC, a4, a5, a6);
    if ((u64)r <= (u64)-4096) {
        u64 lo = (u64)r, hi = lo + (((u64)a2 + PAGE - 1) & ~(u64)(PAGE - 1));
        if (!overlaps_locked(s, lo, hi)) {
            struct mod m = {lo, hi, lo, K_FFI, 0, 0, 0, 0, 0};
            add_mod(s, &m);
            s->nanon++;
        }
    }
    end_update(&u);
    return r;
}

/* The numbers rt_syscall handles (rewrite/ldso.py FOLLOWED; 15 is rt.s's own): rt.s makes
   every other system call itself, at __bincfi_sys_plain, with the site's registers. */
#define FOLLOWED_BIT(n, w) ((n) / 64 == (w) ? 1UL << ((n) % 64) : 0)
#define FOLLOWED_WORD(w)                                                                          \
    (FOLLOWED_BIT(SYS_rt_sigaction, w) | FOLLOWED_BIT(SYS_execve, w) | FOLLOWED_BIT(SYS_execveat, w) | \
     FOLLOWED_BIT(SYS_readlink, w) | FOLLOWED_BIT(SYS_readlinkat, w) | FOLLOWED_BIT(SYS_open, w) |      \
     FOLLOWED_BIT(SYS_openat, w) | FOLLOWED_BIT(SYS_mmap, w) | FOLLOWED_BIT(SYS_mprotect, w) |          \
     FOLLOWED_BIT(SYS_pkey_mprotect, w) | FOLLOWED_BIT(SYS_munmap, w) | FOLLOWED_BIT(SYS_exit, w) |     \
     FOLLOWED_BIT(SYS_arch_prctl, w) | FOLLOWED_BIT(SYS_prctl, w) | FOLLOWED_BIT(SYS_personality, w) | \
     FOLLOWED_BIT(SYS_rseq, w))
HID const u64 rt_followed[6] = {FOLLOWED_WORD(0), FOLLOWED_WORD(1), FOLLOWED_WORD(2),
                                FOLLOWED_WORD(3), FOLLOWED_WORD(4), FOLLOWED_WORD(5)};
/* rt_syscall's result for a system call it passes on unchanged: rt.s makes it at
   __bincfi_sys_plain, with the site's registers. No system call rt_syscall handles returns it
   (it is no address, length or descriptor, and no error number). */
#define RT_PASS (-4096L)

HID i64 rt_syscall(i64 nr, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5, i64 a6, u64 site) {
    struct state *s = ST();
    switch (nr) {
    case SYS_rt_sigaction:
        return sigaction_hook(s, a1, (const u64 *)a2, (u64 *)a3, a4);
    case SYS_execve:
        return exec_follow(s, (const char *)a1, (char *const *)a2, (char *const *)a3);
    case SYS_execveat:
        if (a1 == AT_FDCWD && a5 == 0) return exec_follow(s, (const char *)a2, (char *const *)a3, (char *const *)a4);
        if (s->follow == FOLLOW_ON)
            unprotected_child(s, a2 && *(const char *)a2 ? (const char *)a2 : "(a file descriptor)", " (execveat)");
        break;
    case SYS_readlink:
        if (is_self_exe(s, (const char *)a1)) return readlink_main(s, (char *)a2, a3);
        break;
    case SYS_readlinkat:
        if (is_self_exe(s, (const char *)a2)) return readlink_main(s, (char *)a3, a4);
        break;
    case SYS_open:
        if (is_self_exe(s, (const char *)a1)) return sc4(SYS_openat, AT_FDCWD, s->main, a2, a3);
        break;
    case SYS_openat:
        if (is_self_exe(s, (const char *)a2)) return sc4(SYS_openat, AT_FDCWD, s->main, a3, a4);
        break;
    case SYS_mmap:
        if (a4 & MAP_FFI) { /* from libffi's copy (rewrite/libffi.py); never passed on */
            a4 &= ~(i64)MAP_FFI;
            /* A file mapped executable: libffi's static trampolines (3.4 built with them, 3.5),
               a code page of libffi's own file whose trampolines hand the closure over on the
               stack. Refused, so libffi falls back to the template the dispatcher interprets
               (docs/cases.md LDR-12). */
            if ((a3 & PROT_EXEC) && !(a4 & MAP_ANONYMOUS)) return -EACCES;
            if (a3 & PROT_EXEC) return ffi_memory(s, a1, a2, a3, a4, a5, a6);
            return sc6(nr, a1, a2, a3, a4, a5, a6); /* without MAP_FFI */
        }
        if (a3 & PROT_EXEC) return exec_memory(s, nr, a1, a2, a3, a4, a5, a6, site);
        break;
    case SYS_mprotect:
    case SYS_pkey_mprotect:
        if (a3 & PROT_EXEC) return exec_memory(s, nr, a1, a2, a3, a4, a5, a6, site);
        break;
    case SYS_munmap: {
        return unmap(s, (u64)a1, (u64)a2);
    }
    case SYS_exit:
        ss_release();
        break;
    case SYS_arch_prctl:
        /* %gs holds the thread's shadow stack header (M5d D7): refused, as CET refuses to
           turn its shadow stack off */
        if (a1 == ARCH_SET_GS) {
            if (s->mode != MODE_QUIET) say("WARNING: arch_prctl(ARCH_SET_GS) refused (EPERM): ", "%gs holds the shadow stack", "");
            return -EPERM;
        }
        break;
    case SYS_prctl:
        /* Syscall user dispatch sends SIGSYS for system calls made outside one code range:
           binCFI makes them from its own code, so the program's handler would get binCFI's
           (docs/syscalls.md §0, A5; docs/cases.md LDR-22). */
        if (a1 == PR_SET_SYSCALL_USER_DISPATCH && a2 != PR_SYS_DISPATCH_OFF) {
            if (s->mode != MODE_QUIET) say("WARNING: syscall user dispatch refused (EINVAL): ", "binCFI makes system calls outside any range", "");
            return -EINVAL;
        }
        break;
    case SYS_rseq: {
        /* Only RSEQ_SIG: the copies carry it only before translated abort handlers, so a
           forged descriptor sends the kernel nowhere else. Another signature: ENOSYS, as from
           a kernel without rseq, and the program does without (docs/cases.md LDR-25). */
        u32 sig = RSEQ_SIG - 1;
        __asm__("" : "+r"(sig)); /* not as an immediate: the signature stays out of this code */
        if ((u32)a4 != sig + 1) {
            if (s->mode != MODE_QUIET) say("WARNING: rseq registration refused (ENOSYS): ", "its signature is not RSEQ_SIG", "");
            return -ENOSYS;
        }
        break;
    }
    case SYS_personality:
        /* READ_IMPLIES_EXEC would make every later readable mapping executable, the original
           code of the libraries ld.so maps included: stripped (docs/syscalls.md §0, A11;
           docs/cases.md LDR-23). A 64-bit exec clears it; kernels before 5.8 set it again for
           a program whose stack is marked executable, which no copy's is (LDR-24). */
        if ((u32)a1 != 0xffffffffu && (a1 & READ_IMPLIES_EXEC)) {
            if (s->mode != MODE_QUIET) say("WARNING: personality READ_IMPLIES_EXEC ignored: ", "original code stays not executable", "");
            return sc1(SYS_personality, a1 & ~(i64)READ_IMPLIES_EXEC);
        }
        break;
    }
    return RT_PASS;
}

/* -- start-up: called by rt.s before ld.so's own entry point runs ------------------------ */

static const char *getenv_(char **envp, const char *name) {
    u64 n = slen(name);
    for (char **e = envp; *e; e++)
        if (prefix(*e, name) && (*e)[n] == '=') return *e + n + 1;
    return 0;
}

/* The kernel maps the images it loads itself (this loader, a program it starts, a static
   program) segment by segment and leaves the page-aligned holes between PT_LOAD segments
   unmapped, where glibc's loader reserves them PROT_NONE in the libraries it maps. A later
   mmap could land in such a hole, inside a module's range: exec_memory would take it for the
   module's own pages (docs/cases.md LDR-9). Reserve the holes the way glibc does. */
static void reserve_holes(u64 base, const u8 *ph, u64 phnum) {
    u64 lo[16], hi[16];
    u32 n = 0;
    for (u64 i = 0; i < phnum && n < 16; i++) {
        const u8 *p = ph + i * 56;
        if (rd32(p) != PT_LOAD) continue;
        lo[n] = base + rd64(p + 16);
        hi[n++] = base + rd64(p + 16) + rd64(p + 40);
    }
    reserve_gaps(lo, hi, n);
}

/* Register a module the kernel mapped, from its program headers in memory. */

/* A copy's own program header table: at the start of its code segment, after the data
   segment (rewrite/emit.py, plan_layout), not at base + e_phoff (the file offset). */
static const u8 *own_phdrs(u64 base, const struct hdr *h) {
    return (const u8 *)(base + h->segment + h->data_size);
}

static void register_mapped(struct state *s, u64 base, const u8 *ph, u64 phnum, u32 kind) {
    u64 lo = ~0UL, hi = 0;
    const struct hdr *h = 0;
    for (u64 i = 0; i < phnum; i++) {
        const u8 *p = ph + i * 56;
        u32 pt = rd32(p);
        u64 vaddr = rd64(p + 16), memsz = rd64(p + 40);
        if (pt == PT_LOAD) {
            if (vaddr < lo) lo = vaddr;
            if (vaddr + memsz > hi) hi = vaddr + memsz;
        } else if (pt == PT_BINCFI) {
            h = (const struct hdr *)(base + vaddr);
            if (!prefix(h->magic, "BINCFI") || h->format != FORMAT) h = 0;
        }
    }
    if (hi == 0) return;
    struct mod m;
    if (kind == K_ORIGINAL && h) {
        mod_from_hdr(&m, base, base + (lo & ~(u64)(PAGE - 1)), h, (u64)h - base);
        add_mod(s, &m);
        fill_link(s, base + h->link, base);
        return;
    }
    m.lo = base + (lo & ~(u64)(PAGE - 1));
    m.hi = base + hi;
    m.base = base;
    m.kind = kind;
    if (kind == K_VDSO) s->vdso_lo = m.lo, s->vdso_hi = m.hi;
    m.mtt_ret = m.ret_log2 = m.mtt_call = m.call_log2 = m.hdr = m.linked = m.engine = 0;
    add_mod(s, &m);
}

static int contains(const char *s, const char *w) {
    for (; *s; s++)
        if (prefix(s, w)) return 1;
    return 0;
}

/* Number of symbols in a DT_GNU_HASH table: one past the last chain's end. */
static u32 gnu_hash_count(const u32 *h) {
    u32 nbuckets = h[0], symoffset = h[1], bloom = h[2];
    const u32 *buckets = h + 4 + 2 * bloom, *chain = buckets + nbuckets;
    u32 last = 0;
    for (u32 b = 0; b < nbuckets; b++)
        if (buckets[b] > last) last = buckets[b];
    if (last < symoffset) return symoffset;
    while (!(chain[last - symoffset] & 1)) last++;
    return last + 1;
}

/* The vDSO's function entries, from its dynamic symbol table (aliases such as `time` and
   `__vdso_time` share an entry). `__vdso_sgx_enter_enclave` is left out: it takes arguments
   on the stack, which the trampoline's frame would move. */
static void find_vdso_fns(struct state *s, u64 base) {
    const u8 *eh = (const u8 *)base, *ph = (const u8 *)(base + rd64(eh + 32));
    u64 bias = 0, dyn = 0;
    int have_bias = 0;
    for (u32 i = 0; i < rd16(eh + 56); i++) {
        const u8 *p = ph + i * 56;
        if (rd32(p) == PT_LOAD && !have_bias) {
            bias = base + rd64(p + 8) - rd64(p + 16); /* file offset 0 is at base */
            have_bias = 1;
        } else if (rd32(p) == 2 /* PT_DYNAMIC */) {
            dyn = rd64(p + 16);
        }
    }
    if (!have_bias || !dyn) return;
    u64 symtab = 0, strtab = 0, hash = 0, gnuhash = 0;
    for (const u64 *d = (const u64 *)(bias + dyn); d[0]; d += 2) {
        if (d[0] == 6) symtab = bias + d[1];
        else if (d[0] == 5) strtab = bias + d[1];
        else if (d[0] == 4) hash = bias + d[1];
        else if (d[0] == 0x6ffffef5) gnuhash = bias + d[1];
    }
    if (!symtab || !strtab) return;
    u32 nsym = hash ? ((const u32 *)hash)[1] : gnuhash ? gnu_hash_count((const u32 *)gnuhash) : 0;
    for (u32 i = 1; i < nsym; i++) {
        const u8 *sym = (const u8 *)(symtab + (u64)i * 24);
        u64 value = rd64(sym + 8);
        if ((sym[4] & 15) != 2 /* STT_FUNC */ || !rd16(sym + 6) || !value) continue;
        if (contains((const char *)(strtab + rd32(sym)), "sgx")) continue;
        u64 a = bias + value;
        int dup = 0;
        for (i32 k = 0; k < s->nvdso; k++) dup |= s->vdso_fn[k] == a;
        if (dup) continue;
        if (s->nvdso == NVDSO) {
            say("WARNING: the vDSO has more functions than binCFI's trampolines; calls to the rest are violations", "", "");
            return;
        }
        s->vdso_fn[s->nvdso++] = a;
    }
}

/* The loader is a rewrite of one build of ld.so, and ld.so and libc come from the same glibc
   build. After an upgrade replaces the system ld.so (and libc), this loader is stale until
   `bincfi install-loader` runs again (an apt hook does it; docs/design.md, "Known gaps").
   Report it by the mode: quiet says nothing, warn and wait warn, deny stops. `other` (tests,
   ignored under AT_SECURE) names the system loader to compare with. */
static void check_current(struct state *s, const struct hdr *h, const char *other) {
    const char *sys = other && *other ? other : "/lib64/ld-linux-x86-64.so.2";
    i64 fd = sc4(SYS_openat, AT_FDCWD, sys, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return;
    struct fdent e;
    u8 bid[32];
    i32 bidlen;
    int ok = read_elf(fd, &e, bid, &bidlen);
    sc1(SYS_close, fd);
    if (!ok || !bidlen || !h->bid_len) return;
    int same = bidlen == h->bid_len;
    for (i32 i = 0; same && i < bidlen; i++) same = bid[i] == h->bid[i];
    if (same || s->mode == MODE_QUIET) return;
    if (s->mode == MODE_DENY) {
        say_fatal("denied: the binCFI loader is stale (made from another build than ", sys, "): run `sudo bincfi install-loader`");
        sc1(SYS_exit_group, 127);
    }
    say("WARNING: the binCFI loader is stale (made from another build than ", sys, "): run `sudo bincfi install-loader`");
}

/* Returns the stack pointer ld.so starts with: sp, or above a `--argv0 A` that rt_init took
   off the argument vector (LDR-13). */
HID u64 *rt_init(u64 *sp) {
    struct state *s = ST();
    i64 argc = (i64)sp[0];
    char **envp = (char **)(sp + 1 + argc + 1);
    char **e = envp;
    while (*e) e++;
    u64 phdr = 0, phnum = 0, vdso = 0, secure = 0;
    const char *execfn = "the main program";
    for (u64 *a = (u64 *)(e + 1); a[0]; a += 2) {
        if (a[0] == AT_PHDR) phdr = a[1];
        else if (a[0] == AT_PHNUM) phnum = a[1];
        else if (a[0] == AT_SYSINFO_EHDR) vdso = a[1];
        else if (a[0] == AT_SECURE) secure = a[1];
        else if (a[0] == AT_EXECFN) execfn = (const char *)a[1];
        /* ld.so run as a program (`ld.so prog`) recognises that case by AT_ENTRY being its
           own entry point: give it the original one (the paper's entry-point compensation). */
        else if (a[0] == AT_ENTRY && a[1] == (u64)__bincfi_rt_start) a[1] = (u64)__bincfi_rt_orig_entry;
    }
    s->magic = STATE_MAGIC;
    s->secure = (i32)secure;
    s->mode = MODE_WARN;
    s->log[0] = 0;
    s->logto = LOG_AUTO;
    s->syslog[0] = 0;
    s->store[0] = 0;
    s->loader[0] = 0;
    s->main[0] = 0;
    s->follow = FOLLOW_ON;
    s->main_pending = s->anon_warned = s->nanon = 0;
    s->jit_engines = s->jit_noted = 0;
    s->nvdso = 0;
    s->vdso_lo = s->vdso_hi = 0;
    s->argv0_slot = 0;
    s->argv0 = 0;
    s->argv = 0;
    s->argc = 0;
    s->envp = envp;
    memset(s->sig_orig, 0, sizeof s->sig_orig);
    memset(s->sig_xlat, 0, sizeof s->sig_xlat);
    memset(s->sig_r10, 0, sizeof s->sig_r10);
    if (!secure) {
        const char *f = getenv_(envp, "BINCFI_FOLLOW_EXEC");
        if (f && prefix(f, "warn")) s->follow = FOLLOW_WARN;
        else if (f && prefix(f, "off")) s->follow = FOLLOW_OFF;
        const char *v = getenv_(envp, "BINCFI_UNINSTRUMENTED");
        if (v && prefix(v, "quiet")) s->mode = MODE_QUIET;
        else if (v && prefix(v, "deny")) s->mode = MODE_DENY;
        const char *log = getenv_(envp, "BINCFI_LOG");
        if (log && prefix(log, "stderr") && !log[6]) s->logto = LOG_STDERR;
        else if (log && prefix(log, "syslog") && !log[6]) s->logto = LOG_SYSLOG;
        else if (log && *log) {
            s->logto = LOG_FILE;
            u64 n = 0;
            if (*log != '/' && sc2(SYS_getcwd, s->log, sizeof s->log - 1) > 0) {
                n = slen(s->log);
                n = cat(s->log, n, sizeof s->log, "/");
            }
            cat(s->log, n, sizeof s->log, log);
        }
        const char *sock = getenv_(envp, "BINCFI_SYSLOG");
        if (sock && *sock == '/') cat(s->syslog, 0, sizeof s->syslog, sock);
        const char *store = getenv_(envp, "BINCFI_STORE");
        if (store && *store) {
            cat(s->store, 0, sizeof s->store, store);
        } else if ((store = getenv_(envp, "XDG_CACHE_HOME")) && *store == '/') {
            u64 n = cat(s->store, 0, sizeof s->store, store);
            cat(s->store, n, sizeof s->store, "/bincfi/store");
        } else if ((store = getenv_(envp, "HOME")) && *store == '/') {
            u64 n = cat(s->store, 0, sizeof s->store, store);
            cat(s->store, n, sizeof s->store, "/.cache/bincfi/store");
        }
    }

    u64 self = (u64)__bincfi_base;
    const struct hdr *h = (const struct hdr *)__bincfi_header;
    struct mod m;

    /* The shadow stack (M5d): the registry, and the main thread's header and shadow stack,
       before any rewritten code runs, sized from RLIMIT_STACK as the kernel sizes a CET
       shadow stack (at most 2 GiB: ss_size). A loader rewritten with --debug-options reports shadow stack events
       under BINCFI_DEBUG_SS (tests; ignored under AT_SECURE). */
    s->debug_ss = (h->flags & FLAG_DEBUG) && !secure && getenv_(envp, "BINCFI_DEBUG_SS");
    if (s->debug_ss) say_debug("debug options: shadow stack events reported", "", "");
    u64 lim[2] = {8UL << 20, 8UL << 20};
    sc4(SYS_prlimit64, 0, 3 /* RLIMIT_STACK */, 0, lim);
    s->ss_bytes = lim[0];
    i64 reg = sc6(SYS_mmap, 0, REGISTRY_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if ((u64)reg > (u64)-4096) {
        say_fatal("cannot map the shadow stack registry", "", "");
        sc1(SYS_exit_group, 127);
    }
    s->registry = (u64)reg;
    ss_install(s->ss_bytes);
    /* The vDSO, first: an image registered after it is split around it (add_mod). */
    if (vdso) {
        const u8 *eh = (const u8 *)vdso;
        register_mapped(s, vdso, (const u8 *)(vdso + rd64(eh + 32)), rd16(eh + 56), K_VDSO);
        find_vdso_fns(s, vdso);
    }
    if (h->flags & FLAG_STATIC) {
        /* A static program carrying the runtime (docs/cases.md LDR-7): the only module, with
           the vDSO. Not followed into dynamically linked children: no loader path. */
        if (phdr && phnum) {
            reserve_holes(self, (const u8 *)phdr, phnum);
            register_mapped(s, self, (const u8 *)phdr, phnum, K_ORIGINAL);
        } else {
            mod_from_hdr(&m, self, self, h, (u64)h - self);
            add_mod(s, &m);
            fill_link(s, self + h->link, self);
        }
    } else {
        /* ld.so itself (ET_DYN: self is its ELF header). */
        reserve_holes(self, own_phdrs(self, h), *(const u16 *)(self + 56));
        mod_from_hdr(&m, self, self, h, (u64)h - self);
        add_mod(s, &m);
        fill_link(s, self + h->link, self);

        check_current(s, h, secure ? 0 : getenv_(envp, "BINCFI_SYSTEM_LOADER"));

        /* The main program, unless ld.so was run as the program (`ld.so prog`). The loader's
           path, for exec following: the program's PT_INTERP, or the executable itself. */
        int ldso_is_program = 1;
        if (phdr && phnum) {
            const u8 *ph = (const u8 *)phdr;
            u64 mbase = ~0UL;
            for (u64 i = 0; i < phnum; i++)
                if (rd32(ph + i * 56) == PT_PHDR) mbase = phdr - rd64(ph + i * 56 + 16);
            if (mbase != ~0UL && mbase != self) {
                ldso_is_program = 0;
                for (u64 i = 0; i < phnum; i++)
                    if (rd32(ph + i * 56) == 3 /* PT_INTERP */)
                        cat(s->loader, 0, sizeof s->loader, (const char *)(mbase + rd64(ph + i * 56 + 16)));
                reserve_holes(mbase, ph, phnum);
                register_mapped(s, mbase, ph, phnum, K_ORIGINAL);
                struct mod mm;
                if (find_mod(s, phdr, &mm) && mm.kind == K_REWRITTEN && mm.hdr) {
                    const struct hdr *mh = (const struct hdr *)(mm.base + mm.hdr);
                    s->jit_engines = mh->jit_engines;
                    jit_open(s, mm.base, mh); /* the program may be an engine module itself */
                }
                if (find_mod(s, phdr, &mm) && mm.kind == K_ORIGINAL) {
                    struct fdent fe;
                    cat(fe.path, 0, sizeof fe.path, execfn);
                    report_original(s, &fe);
                }
            }
        }

        if (ldso_is_program) {
            char buf[256];
            i64 len = sc4(SYS_readlinkat, AT_FDCWD, "/proc/self/exe", buf, sizeof buf - 1);
            if (len > 0 && len < (i64)sizeof buf) {
                buf[len] = 0;
                cat(s->loader, 0, sizeof s->loader, buf);
            }
            s->main_pending = 1;
            const char **argv = (const char **)(sp + 1);
            /* `ld.so --bincfi-store DIR ...` (exec following, rt_exec): the store the parent
               found this program's copy in. A child whose environment names no store, or
               another one (`env -i`), still gets its modules from there. Taken off like
               --argv0 (docs/cases.md LDR-16). */
            if (argc >= 4 && streq(argv[1], "--bincfi-store")) {
                if (!secure) cat(s->store, 0, sizeof s->store, argv[2]);
                sp[3] = sp[1];
                sp[2] = (u64)(argc - 2);
                sp += 2;
                argc -= 2;
                argv = (const char **)(sp + 1);
            }
            /* `ld.so --argv0 A PROG ARGS` (exec following, rt_exec): ld.so before 2.33 takes
               --argv0 for the program. Take it off: argc and argv[0] move up two slots,
               and the program's argv[0] slot (PROG's) gets A once PROG is open. */
            if (argc >= 4 && streq(argv[1], "--argv0")) {
                s->argv0 = argv[2];
                s->argv0_slot = &argv[3];
                sp[3] = sp[1];
                sp[2] = (u64)(argc - 2);
                sp += 2;
            }
            s->argv = (const char **)(sp + 1); /* for a static program (static_main) */
            s->argc = (i64)sp[0];
        }
    }

    *update_lock() = 0;
    sc3(SYS_mprotect, __bincfi_rt_state, STATE_RO, PROT_READ);
    return sp;
}

#include "jit.c" /* JIT engines (see the declarations after struct state) */

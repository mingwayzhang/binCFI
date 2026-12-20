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
extern char __bincfi_sys_generic[] HID;   /* rt.s wrapper around rt_syscall */
extern char __bincfi_rt_start[] HID;      /* ld.so's new entry point (rt.s) */
extern char __bincfi_rt_orig_entry[] HID; /* ld.so's original entry point, absolute */

enum {
    SYS_write = 1, SYS_close = 3, SYS_fstat = 5, SYS_mmap = 9, SYS_mprotect = 10, SYS_munmap = 11,
    SYS_rt_sigprocmask = 14, SYS_pread64 = 17, SYS_getuid = 102, SYS_exit_group = 231,
    SYS_openat = 257, SYS_dup3 = 292, SYS_getpid = 39, SYS_getcwd = 79, SYS_open = 2, SYS_execve = 59,
    SYS_readlink = 89, SYS_fgetxattr = 193, SYS_readlinkat = 267, SYS_execveat = 322, SYS_pkey_mprotect = 329,
    SYS_gettid = 186, SYS_tgkill = 234,
};
enum { PROT_READ = 1, PROT_WRITE = 2, PROT_EXEC = 4 };
enum { ESRCH = 3, EACCES = 13 };
enum { O_RDONLY = 0, O_WRONLY = 1, O_CREAT = 0x40, O_APPEND = 0x400, O_CLOEXEC = 0x80000 };
enum { AT_FDCWD = -100 };
enum { AT_PHDR = 3, AT_PHNUM = 5, AT_BASE = 7, AT_ENTRY = 9, AT_SECURE = 23, AT_EXECFN = 31, AT_SYSINFO_EHDR = 33 };
enum { PT_LOAD = 1, PT_NOTE = 4, PT_PHDR = 6, PT_BINCFI = 0x62434649 };
enum { PAGE = 4096 };

#define FORMAT 4
#define STATE_MAGIC 0x5254494643424eUL /* "NBCFITR" */

/* The binCFI header of a rewritten module (rewrite/emit.py, format 4). */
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
    u8 reserved[12];
    u8 bid_len;
    u8 bid[31];
};
_Static_assert(sizeof(struct hdr) == 128, "binCFI header size");

/* K_ANON: executable memory a program mapped itself (JIT code, libffi closures): not
   instrumented, treated like an original module. */
enum { K_FREE, K_REWRITTEN, K_ORIGINAL, K_VDSO, K_ANON };
/* CLS_IJMP: an indirect jump the analysis could not label (not a tail call, not a jump-table
   dispatch) may reach either class: CALL first, then RET (docs/design.md, "Policy"). Tail
   calls and jump-table dispatches use CLS_CALL. */
enum { CLS_RET = 0, CLS_CALL = 1, CLS_IJMP = 2 };
enum { MODE_WARN = 0, MODE_QUIET = 1, MODE_DENY = 2 };
enum { FOLLOW_ON = 0, FOLLOW_WARN = 1, FOLLOW_OFF = 2 }; /* BINCFI_FOLLOW_EXEC */

/* A GTT entry: absolute [lo, hi), load bias, and the MTTs (module-relative). */
struct mod {
    u64 lo, hi, base;
    u32 kind, mtt_ret, ret_log2, mtt_call, call_log2, pad;
};

#define MAXMODS 512
#define MAXLOADS 12
#define MAXFDS 32
#define MAXPATH 256

struct load { u64 off, vaddr, filesz, memsz; };

/* A file ld.so opened that is an x86-64 ELF module, until ld.so closes it. */
struct fdent {
    i32 fd, kind, registered, nload;
    u64 base;
    struct load load[MAXLOADS];
    struct hdr hdr; /* K_REWRITTEN */
    char path[MAXPATH];
};

struct state {
    u64 magic;
    u32 seq; /* odd while the table is being changed */
    i32 nmods;
    i32 mode, secure, nwarned, pad;
    struct mod mods[MAXMODS]; /* sorted by lo, disjoint */
    struct fdent fds[MAXFDS];
    u32 warned[256]; /* hashes of the paths already warned about */
    char store[512]; /* store root, empty if none */
    char log[512];   /* BINCFI_LOG, absolute; empty for stderr */
    char loader[256]; /* this loader's path, for exec following; empty: not followed */
    char main[256];   /* the program's path when ld.so was run as the program (/proc/self/exe) */
    i32 follow, main_pending, anon_warned, nanon;
};
/* struct state is read-only except during an update; the last page of the area stays
   writable and holds the lock that serialises updates (ld.so's own hooks run under its load
   lock, but since M5 any thread's mmap, mprotect and munmap can update the GTT). */
#define STATE_RO (STATE_SIZE - PAGE)
_Static_assert(sizeof(struct state) <= STATE_RO, "struct state does not fit in STATE_SIZE");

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

static void say(const char *a, const char *b, const char *c) {
    char buf[600];
    u64 n = cat(buf, 0, sizeof buf, "binCFI: ");
    n = cat(buf, n, sizeof buf, a);
    n = cat(buf, n, sizeof buf, b);
    n = cat(buf, n, sizeof buf, c);
    struct state *s = ST();
    if (!s->log[0]) {
        n = cat(buf, n, sizeof buf, "\n");
        sc3(SYS_write, 2, buf, n);
        return;
    }
    /* Opened for each message: a descriptor kept open could be closed or reused by the
       program. The pid tells processes apart in a shared log. */
    char num[24];
    i32 k = sizeof num;
    num[--k] = 0;
    for (u64 pid = (u64)sc0(SYS_getpid); pid || k == sizeof num - 1; pid /= 10) num[--k] = (char)('0' + pid % 10);
    n = cat(buf, n, sizeof buf, " (pid ");
    n = cat(buf, n, sizeof buf, num + k);
    n = cat(buf, n, sizeof buf, ")\n");
    i64 fd = sc4(SYS_openat, AT_FDCWD, s->log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) fd = 2;
    sc3(SYS_write, fd, buf, n);
    if (fd != 2) sc1(SYS_close, fd);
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

static int take_lock(void) {
    u32 me = (u32)sc0(SYS_gettid), *l = update_lock();
    for (u32 n = 1;; n++) {
        u32 cur = 0;
        if (__atomic_compare_exchange_n(l, &cur, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 0;
        if (!(n & 1023) && owner_gone(cur) &&
            __atomic_compare_exchange_n(l, &cur, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return 1;
        __asm__ volatile("pause");
    }
}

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

static int find_mod(struct state *s, u64 a, struct mod *out) {
    for (u32 spins = 0;;) {
        u32 q = __atomic_load_n(&s->seq, __ATOMIC_ACQUIRE);
        if (q & 1) {
            if (!(++spins & 0xfffff) && owner_gone(__atomic_load_n(update_lock(), __ATOMIC_RELAXED))) {
                struct upd u; /* forked mid-update: take over, repair, release */
                begin_update(&u);
                end_update(&u);
            }
            __asm__ volatile("pause");
            continue;
        }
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
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&s->seq, __ATOMIC_RELAXED) == q) return found;
    }
}

static void mod_from_hdr(struct mod *m, u64 base, u64 lo, const struct hdr *h) {
    m->lo = lo;
    m->hi = base + h->span;
    m->base = base;
    m->kind = K_REWRITTEN;
    m->mtt_ret = h->mtt_ret;
    m->ret_log2 = h->ret_log2;
    m->mtt_call = h->mtt_call;
    m->call_log2 = h->call_log2;
    m->pad = 0;
}

/* Write the dispatcher addresses into a rewritten module's link page, then seal it. */
static void fill_link(u64 page) {
    u64 *p = (u64 *)page;
    p[0] = (u64)__bincfi_dispatch_ret;
    p[1] = (u64)__bincfi_dispatch_call;
    p[2] = (u64)__bincfi_dispatch_ijmp;
    p[4] = (u64)__bincfi_sys_generic;
    sc3(SYS_mprotect, page, PAGE, PROT_READ);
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

/* The cross-module lookup: translated target, or 0 for a violation. */
HID u64 rt_dispatch(u64 target, i64 cls) {
    struct mod m;
    if (!find_mod(ST(), target, &m)) return 0; /* not in any module: heap, stack, unmapped */
    if (m.kind == K_ORIGINAL || m.kind == K_ANON) return target; /* not instrumented; reported when mapped */
    if (m.kind == K_VDSO) return cls != CLS_RET ? target : 0;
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
                e->hdr.format == FORMAT)
                e->kind = K_REWRITTEN;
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
    n = cat(path, n, 640, "/f4/");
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
    return 1;
}

/* -- hooks on ld.so's system calls ------------------------------------------------------- */

static struct fdent *find_fd(struct state *s, i64 fd) {
    for (i32 i = 0; i < MAXFDS; i++)
        if (s->fds[i].kind != K_FREE && s->fds[i].fd == fd) return &s->fds[i];
    return 0;
}

HID i64 rt_openat(i64 dirfd, i64 path, i64 flags, i64 mode) {
    i64 fd = sc4(SYS_openat, dirfd, path, flags, mode);
    if (fd < 0) return fd;
    struct state *s = ST();
    struct fdent e;
    u8 bid[32];
    i32 bidlen;
    if (!read_elf(fd, &e, bid, &bidlen)) return fd;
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
        end_update(&u);
    }
    if (e.kind == K_ORIGINAL) swap_in(s, fd, flags, bid, bidlen, &e);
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

static void report_original(struct state *s, const struct fdent *e) {
    if (s->mode == MODE_DENY) {
        say("denied: not instrumented: ", e->path, "");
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
            mod_from_hdr(&m, base, base + (lo & ~(u64)(PAGE - 1)), &e->hdr);
        } else {
            m.lo = base + (lo & ~(u64)(PAGE - 1));
            m.hi = base + hi;
            m.base = base;
            m.kind = K_ORIGINAL;
            m.mtt_ret = m.ret_log2 = m.mtt_call = m.call_log2 = m.pad = 0;
        }
        add_mod(s, &m);
        e->registered = 1;
        e->base = base;
        if (e->kind == K_ORIGINAL) report_original(s, e);
    }
    if (e->kind == K_REWRITTEN && (prot & PROT_WRITE)) {
        u64 link = e->hdr.link; /* module-relative; in the data segment */
        u64 link_off = ~0UL;
        for (i32 i = 0; i < e->nload; i++)
            if (e->load[i].vaddr <= link && link < e->load[i].vaddr + e->load[i].filesz)
                link_off = e->load[i].off + (link - e->load[i].vaddr);
        if (link_off != ~0UL && (u64)off <= link_off && link_off + PAGE <= (u64)off + (u64)len)
            fill_link(base + link);
    }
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
enum { X_PASS, X_LOADER, X_LDSO, X_STATIC, X_MISS, X_SETID, X_NOTELF };

static int system_interp(const char *p) {
    return streq(p, "/lib64/ld-linux-x86-64.so.2") || streq(p, "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2") ||
           streq(p, "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2") || streq(p, "/usr/lib64/ld-linux-x86-64.so.2");
}

/* Classify the file open as fd for exec following. X_LOADER: a dynamically linked program
   that uses the system ld.so (original or rewritten), to be run by this loader; X_LDSO: the
   system ld.so itself (the build this loader was made from); X_STATIC: a static program whose
   store copy is in copy (640 bytes); X_MISS: a static program without one; X_SETID: set-id or
   with file capabilities (running it through the loader would drop its privileges); X_PASS:
   anything else that is ELF (already binCFI, another interpreter). Little stack: this runs in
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
    if (interp) return system_interp(ibuf) ? X_LOADER : X_PASS;
    if (rewritten) return X_PASS;
    const struct hdr *h = (const struct hdr *)__bincfi_header;
    if (bidlen && bidlen == h->bid_len) {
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

/* A child binCFI cannot protect: by the mode, run it as it is (0) or refuse (-EACCES). */
static i64 unprotected_child(const struct state *s, const char *path, const char *why) {
    if (s->mode == MODE_DENY) {
        say("denied: exec of a program binCFI cannot protect: ", path, why);
        return -EACCES;
    }
    if (s->mode != MODE_QUIET) say("WARNING: exec not followed, CFI not enforced: ", path, why);
    return 0;
}

/* execve(path, argv, envp), followed: the child runs protected (docs/design.md, M5). Runs in
   vfork and posix_spawn children, which share the parent's memory: no state is written, and
   the new argument vector is on the stack (glibc gives a spawn child argc pointers of stack
   and a 32 KiB margin). If the redirected exec fails, the original one is made. */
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
    if (cls == X_SETID || cls == X_MISS) {
        i64 r = unprotected_child(s, what, cls == X_SETID ? " (set-id or capabilities)" : " (static, not in the store)");
        return r ? r : sc3(SYS_execve, path, argv, envp);
    }
    if (s->follow == FOLLOW_WARN) {
        if (s->mode != MODE_QUIET) say("WARNING: exec not followed (BINCFI_FOLLOW_EXEC=warn), CFI not enforced: ", what, "");
        return sc3(SYS_execve, path, argv, envp);
    }
    if (!s->loader[0] && cls != X_STATIC) return sc3(SYS_execve, path, argv, envp);
    i64 argc = 0;
    if (argv)
        while (argv[argc]) argc++;
    const char *nv[argc + 8];
    i64 k = 0;
    const char *file;
    if (cls == X_LDSO && !interp) { /* the system ld.so run as a program: this loader instead */
        file = s->loader;
        nv[k++] = argc ? argv[0] : file;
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
    } else if (cls == X_LOADER) { /* loader --argv0 ARGV0 PROGRAM ARGS */
        file = s->loader;
        nv[k++] = s->loader;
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

/* Whether [lo, hi) overlaps a module's own pages (not K_ANON): under the update lock, or ... */
static int overlaps_locked(const struct state *s, u64 lo, u64 hi) {
    for (i32 i = 0; i < s->nmods; i++)
        if (s->mods[i].kind != K_ANON && s->mods[i].lo < hi && lo < s->mods[i].hi) return 1;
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

/* munmap, with the K_ANON entries in the range removed under the same lock: another thread's
   mmap can return the range as soon as it is unmapped, and its registration must come after
   the removal, not before. */
static i64 unmap(struct state *s, u64 lo, u64 len) {
    if (!__atomic_load_n(&s->nanon, __ATOMIC_RELAXED)) return sc2(SYS_munmap, lo, len);
    struct upd u;
    begin_update(&u);
    i64 r = sc2(SYS_munmap, lo, len);
    if (r == 0) {
        u64 hi = lo + len;
        i32 k = 0;
        for (i32 i = 0; i < s->nmods; i++)
            if (!(s->mods[i].kind == K_ANON && s->mods[i].lo < hi && lo < s->mods[i].hi)) s->mods[k++] = s->mods[i];
        s->nanon -= s->nmods - k;
        s->nmods = k;
    }
    end_update(&u);
    return r;
}

/* Executable memory the program makes itself (mmap, mprotect with PROT_EXEC), outside the
   modules: refused in deny mode (-EACCES); otherwise made, registered as K_ANON and
   reported once. A module's own pages (overlapping a GTT entry) are left alone. */
static i64 exec_memory(struct state *s, i64 nr, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5, i64 a6) {
    int fixed = nr != SYS_mmap || (a4 & 0x10 /* MAP_FIXED */);
    if (fixed && overlaps_module(s, (u64)a1, (u64)a1 + (u64)a2)) return sc6(nr, a1, a2, a3, a4, a5, a6);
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

HID i64 rt_syscall(i64 nr, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5, i64 a6) {
    struct state *s = ST();
    switch (nr) {
    case SYS_execve:
        return exec_follow(s, (const char *)a1, (char *const *)a2, (char *const *)a3);
    case SYS_execveat:
        if (a1 == AT_FDCWD && a5 == 0) return exec_follow(s, (const char *)a2, (char *const *)a3, (char *const *)a4);
        if (s->follow == FOLLOW_ON) {
            i64 r = unprotected_child(s, a2 && *(const char *)a2 ? (const char *)a2 : "(a file descriptor)", " (execveat)");
            if (r) return r;
        }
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
    case SYS_mprotect:
    case SYS_pkey_mprotect:
        if (a3 & PROT_EXEC) return exec_memory(s, nr, a1, a2, a3, a4, a5, a6);
        break;
    case SYS_munmap: {
        return unmap(s, (u64)a1, (u64)a2);
    }
    }
    return sc6(nr, a1, a2, a3, a4, a5, a6);
}

/* -- start-up: called by rt.s before ld.so's own entry point runs ------------------------ */

static const char *getenv_(char **envp, const char *name) {
    u64 n = slen(name);
    for (char **e = envp; *e; e++)
        if (prefix(*e, name) && (*e)[n] == '=') return *e + n + 1;
    return 0;
}

/* Register a module the kernel mapped, from its program headers in memory. */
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
        mod_from_hdr(&m, base, base + (lo & ~(u64)(PAGE - 1)), h);
        add_mod(s, &m);
        fill_link(base + h->link);
        return;
    }
    m.lo = base + (lo & ~(u64)(PAGE - 1));
    m.hi = base + hi;
    m.base = base;
    m.kind = kind;
    m.mtt_ret = m.ret_log2 = m.mtt_call = m.call_log2 = m.pad = 0;
    add_mod(s, &m);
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
        say("denied: the binCFI loader is stale (made from another build than ", sys, "): run `sudo bincfi install-loader`");
        sc1(SYS_exit_group, 127);
    }
    say("WARNING: the binCFI loader is stale (made from another build than ", sys, "): run `sudo bincfi install-loader`");
}

HID void rt_init(u64 *sp) {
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
    s->store[0] = 0;
    s->loader[0] = 0;
    s->main[0] = 0;
    s->follow = FOLLOW_ON;
    s->main_pending = s->anon_warned = s->nanon = 0;
    if (!secure) {
        const char *f = getenv_(envp, "BINCFI_FOLLOW_EXEC");
        if (f && prefix(f, "warn")) s->follow = FOLLOW_WARN;
        else if (f && prefix(f, "off")) s->follow = FOLLOW_OFF;
        const char *v = getenv_(envp, "BINCFI_UNINSTRUMENTED");
        if (v && prefix(v, "quiet")) s->mode = MODE_QUIET;
        else if (v && prefix(v, "deny")) s->mode = MODE_DENY;
        const char *log = getenv_(envp, "BINCFI_LOG");
        if (log && *log) {
            u64 n = 0;
            if (*log != '/' && sc2(SYS_getcwd, s->log, sizeof s->log - 1) > 0) {
                n = slen(s->log);
                n = cat(s->log, n, sizeof s->log, "/");
            }
            cat(s->log, n, sizeof s->log, log);
        }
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

    /* ld.so itself. */
    u64 self = (u64)__bincfi_base;
    const struct hdr *h = (const struct hdr *)__bincfi_header;
    struct mod m;
    mod_from_hdr(&m, self, self, h);
    add_mod(s, &m);
    fill_link(self + h->link);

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
            register_mapped(s, mbase, ph, phnum, K_ORIGINAL);
            struct mod mm;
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
    }

    /* The vDSO. */
    if (vdso) {
        const u8 *eh = (const u8 *)vdso;
        register_mapped(s, vdso, (const u8 *)(vdso + rd64(eh + 32)), rd16(eh + 56), K_VDSO);
    }
    *update_lock() = 0;
    sc3(SYS_mprotect, __bincfi_rt_state, STATE_RO, PROT_READ);
}

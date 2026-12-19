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
extern char __bincfi_rt_start[] HID;      /* ld.so's new entry point (rt.s) */
extern char __bincfi_rt_orig_entry[] HID; /* ld.so's original entry point, absolute */

enum {
    SYS_write = 1, SYS_close = 3, SYS_fstat = 5, SYS_mmap = 9, SYS_mprotect = 10, SYS_munmap = 11,
    SYS_rt_sigprocmask = 14, SYS_pread64 = 17, SYS_getuid = 102, SYS_exit_group = 231,
    SYS_openat = 257, SYS_dup3 = 292, SYS_getpid = 39, SYS_getcwd = 79,
};
enum { PROT_READ = 1, PROT_WRITE = 2 };
enum { O_RDONLY = 0, O_WRONLY = 1, O_CREAT = 0x40, O_APPEND = 0x400, O_CLOEXEC = 0x80000 };
enum { AT_FDCWD = -100 };
enum { AT_PHDR = 3, AT_PHNUM = 5, AT_BASE = 7, AT_ENTRY = 9, AT_SECURE = 23, AT_EXECFN = 31, AT_SYSINFO_EHDR = 33 };
enum { PT_LOAD = 1, PT_NOTE = 4, PT_PHDR = 6, PT_BINCFI = 0x62434649 };
enum { PAGE = 4096 };

#define FORMAT 3
#define STATE_MAGIC 0x5254494643424eUL /* "NBCFITR" */

/* The binCFI header of a rewritten module (rewrite/emit.py, format 3). */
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

enum { K_FREE, K_REWRITTEN, K_ORIGINAL, K_VDSO };
/* CLS_IJMP: an indirect jump the analysis could not label (not a tail call, not a jump-table
   dispatch) may reach either class: CALL first, then RET (docs/design.md, "Policy"). Tail
   calls and jump-table dispatches use CLS_CALL. */
enum { CLS_RET = 0, CLS_CALL = 1, CLS_IJMP = 2 };
enum { MODE_WARN = 0, MODE_QUIET = 1, MODE_DENY = 2 };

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
};
_Static_assert(sizeof(struct state) <= STATE_SIZE, "struct state does not fit in STATE_SIZE");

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

static void begin_update(struct upd *u) {
    u64 all = ~0UL;
    sc4(SYS_rt_sigprocmask, 0 /* SIG_BLOCK */, &all, &u->oldmask, 8);
    sc3(SYS_mprotect, __bincfi_rt_state, STATE_SIZE, PROT_READ | PROT_WRITE);
    struct state *s = ST();
    __atomic_store_n(&s->seq, s->seq + 1, __ATOMIC_SEQ_CST);
}

static void end_update(struct upd *u) {
    struct state *s = ST();
    __atomic_store_n(&s->seq, s->seq + 1, __ATOMIC_SEQ_CST);
    sc3(SYS_mprotect, __bincfi_rt_state, STATE_SIZE, PROT_READ);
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

static int find_mod(struct state *s, u64 a, struct mod *out) {
    for (;;) {
        u32 q = __atomic_load_n(&s->seq, __ATOMIC_ACQUIRE);
        if (q & 1) {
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
    if (m.kind == K_ORIGINAL) return target;   /* not instrumented; reported when it was mapped */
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

/* If the store has a rewritten copy of the original open as `fd` (build-id bid), make `fd`
   refer to it and fill e from it. Returns 1 on a swap, 0 on a miss, -1 for a stale or unsafe
   store file (reported). */
static int swap_in(struct state *s, i64 fd, i64 flags, const u8 *bid, i32 bidlen, struct fdent *e) {
    static const char hex[] = "0123456789abcdef";
    if (!s->store[0] || bidlen < 2) return 0;
    char path[640], name[80];
    u64 k = 0;
    for (i32 i = 0; i < bidlen; i++) {
        name[k++] = hex[bid[i] >> 4];
        name[k++] = hex[bid[i] & 15];
        if (i == 0) name[k++] = '/';
    }
    name[k] = 0;
    u64 n = cat(path, 0, sizeof path, s->store);
    n = cat(path, n, sizeof path, "/f3/");
    cat(path, n, sizeof path, name);
    i64 sfd = sc4(SYS_openat, AT_FDCWD, path, O_CLOEXEC, 0);
    if (sfd < 0) return 0;
    u8 st[144];
    u32 uid = (u32)sc1(SYS_getuid, 0);
    struct fdent se;
    u8 sbid[32];
    i32 sbidlen;
    int ok = sc2(SYS_fstat, sfd, st) == 0;
    u32 mode = rd32(st + 24), owner = rd32(st + 28);
    if (!ok || (mode & 0170000) != 0100000 || (owner != uid && owner != 0) || (mode & 022)) {
        say("WARNING: unsafe store file ignored (not a regular file owned by you, or writable by others): ", path, "");
        sc1(SYS_close, sfd);
        return -1;
    }
    if (!read_elf(sfd, &se, sbid, &sbidlen) || se.kind != K_REWRITTEN || sbidlen != bidlen) {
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
    if (!secure) {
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

    /* The main program, unless ld.so was run as the program (`ld.so prog`). */
    if (phdr && phnum) {
        const u8 *ph = (const u8 *)phdr;
        u64 mbase = ~0UL;
        for (u64 i = 0; i < phnum; i++)
            if (rd32(ph + i * 56) == PT_PHDR) mbase = phdr - rd64(ph + i * 56 + 16);
        if (mbase != ~0UL && mbase != self) {
            register_mapped(s, mbase, ph, phnum, K_ORIGINAL);
            struct mod mm;
            if (find_mod(s, phdr, &mm) && mm.kind == K_ORIGINAL) {
                struct fdent fe;
                cat(fe.path, 0, sizeof fe.path, execfn);
                report_original(s, &fe);
            }
        }
    }

    /* The vDSO. */
    if (vdso) {
        const u8 *eh = (const u8 *)vdso;
        register_mapped(s, vdso, (const u8 *)(vdso + rd64(eh + 32)), rd16(eh + 56), K_VDSO);
    }
    sc3(SYS_mprotect, __bincfi_rt_state, STATE_SIZE, PROT_READ);
}

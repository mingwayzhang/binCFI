# binCFI design and plan

> Approved 2026-12-18. This is the reference for design decisions and milestones; update it when a decision changes, and log the reason in PROGRESS.md.


## Context

BinCFI (Zhang & Sekar, USENIX Security 2013) adds control-flow integrity (CFI) checks to stripped binaries by rewriting them statically. The paper rewrites *every* module in the process: "we transform all shared libraries, including glibc and ld.so". It also patches ld.so's source code (about 300 lines) for three things:

1. Keeping the global translation table (GTT) up to date as modules are loaded and unloaded (`dlopen`/`dlclose`).
2. Making up for the changed entry point when ld.so is run directly, as in `ld.so <binary>`.
3. Replacing the `ret` in the lazy-binding resolver with an indirect `jmp` that is checked under the policy for PLT jumps.

The paper's prototype targets **32-bit x86 only** and is built on 2013-era tools. binCFI is a clean implementation from the paper: it does not follow, port or reuse the 2013 code (GPLv2). The prototype relies on:

- Python 2.7 and Perl that parse objdump's text output.
- katana, used to read exception-handling data.
- A patched eglibc 2.13 ld.so.
- A custom LDT and `%gs` segment used for scratch space.
- Global tables at fixed 32-bit addresses.
- `int $0x80` system calls.

**Goal (Phase 1):** a new Python 3 implementation, in this repository, that rewrites **x86-64 ELF** executables (**PIE and non-PIE**), **all their shared libraries, and ld.so**, and enforces the paper's **Bin-CFI policy** on the whole process. It must be **transparent**: original files are never modified, original programs keep working unchanged, and rewritten copies run alongside them. The target system is this machine: Ubuntu 24.04, glibc 2.39, binutils 2.42 and kernel 6.x. No 32-bit support. (M5e extended this to every glibc from 2.28 on, in 29 distribution releases: docs/compat.md.)

**New beyond the paper:**
- The instrumented ld.so **detects and reports modules that aren't instrumented**.
- It can **ask a background service to instrument them on the spot** (`wait` mode).

**Phase 2 (deferred):** the performance problems with C++ code.

## CFI policy (paper, Figure 2, with indirect jumps labelled by what they do)

| Target class | RET | PLT, indirect CALL, tail call, jump-table dispatch | other indirect JMP |
|---|---|---|---|
| Return addresses (RA) | ✓ | | ✓ |
| Exception landing pads (EH) | ✓ | | ✓ |
| Exported symbols (ES) | | ✓ | ✓ |
| Code-pointer constants (CK) | ✓ | ✓ | ✓ |
| Computed code pointers (CC, for example jump tables) | ✓ | ✓ | ✓ |

Each module has two module translation tables (MTTs): the RET table (RA, EH, CK, CC) and the CALL table (ES, CK, CC). Both map an original address to the same translated address; membership is the check. Lookups **keep their class when they cross into another module**. For example, a hijacked `ret` can't reach `system()` in libc unless that address is also a code-pointer constant there.

**Indirect jumps (changed from the paper, agreed 2026-12-19).** The paper gives every indirect jump the RET column, because "returns are sometimes broken up into a pop and jump". Measured on glibc 2.39, almost no indirect jump is a return in disguise: most are jump-table dispatches or tail calls (`return fp(x)` compiled as `jmp *%reg`), and a tail call through a pointer from symbol resolution (`dlsym`, an imported function's address in PIC code, ld.so's own lookups) reaches a function that is only an exported symbol. Under Figure 2 that is a false violation; the first whole-process run hit one at every start (ld.so's `_dl_call_libc_early_init` → `__libc_early_init`, then `_dl_add_to_namespace_list` → `pthread_mutex_unlock`). The analysis therefore labels each indirect jump (`analysis/targets.py`, `label_jumps`):

| Label | Recognised by | Checks |
|---|---|---|
| jump-table dispatch | the jump-table analysis found an indexed table in a real section | CALL table only (its targets are CC) |
| tail call | `.eh_frame` at the jump: CFA = %rsp+8 with the return address at CFA−8 (the frame is gone); no `notrack` prefix; the function never loads %rsp from elsewhere (longjmp, setcontext, swapcontext, an unwinder's context install) | CALL table only |
| other | anything else: pop + jmp, longjmp, context switches, no unwind information | CALL table, then RET table |

Measured against the compiler's own tail-call records (`DW_AT_call_tail_call` in libc6-dbg): every tail call through a pointer in ld.so (13) and libc (86) is labelled, and no other jump is; 2 jumps in ld.so and 29 in libc stay "other". A tail call or a jump-table dispatch can reach no return address or landing pad: in libc it has 4,442 possible targets, against 16,977 under Figure 2's jump column and 19,047 under the interim union (ld.so: 265, 1,727, 1,747). A mislabelled jump would be a loud false violation, never a silent hole; the remedy is an override (below). Returns keep the RET column.

**Site metadata and overrides.** Every indirect call, PLT jump and indirect jump becomes a call to the lookup routine for its policy (`__bincfi_icall`, `__bincfi_plt`, `__bincfi_tail`, `__bincfi_jtab`, `__bincfi_ij`). The three jump routines share one calling protocol, so a jump's policy is the rel32 of one `call`. A non-allocated section, `.bincfi.sites`, records for each site its label, the evidence for it, and where that call is (`rewrite/sites.py`). An override relaxes a jump to `__bincfi_ij`:
- It is recorded per original in the store, `<store>/overrides/<build-id>` (`0x<site> <reason>` lines), so a fresh rewrite (a new binCFI version) applies it again.
- `bincfi override add|remove|list <original> <site>` updates that file and patches the store copy: a new file, renamed over the old one. A store file is never written in place (processes that have it mapped would see the change), and no run-time switch relaxes a site.
- `bincfi sites <rewritten>` lists the sites and their policy; `bincfi rewrite --relax <site>` relaxes outside the store.

## Recommended approach (key decisions)

**Pipeline:** `analyze` → `generate instrumented assembly` → `assemble with GNU as` → `write a new ELF file` (the original plus a new `PT_LOAD` segment). The original file is only ever read.

| Paper's prototype (32-bit) | binCFI (x86-64) |
|---|---|
| objdump text + Perl | **Capstone 5** linear sweep plus the paper's error correction, in Python |
| Python 2.7 + Perl | **Python 3.12** only, **uv**, pytest |
| katana | **pyelftools** for `.eh_frame`, plus a small parser for the C++ landing-pad tables (`.gcc_except_table`) |
| objcopy + byte patching by hand | A small **append-only ELF writer** (`elf/writer.py`) that adds a segment and moves the program header table without moving any original byte; pyelftools to read. *(Changed in M2: LIEF shifts the contents of ET_DYN files when it adds a segment, which would break every original address.)* |
| `%gs:0x40…` scratch through the LDT | Save registers **on the stack, below the 128-byte red zone**; flags kept with `lahf/seto` |
| Absolute 32-bit code pointers | **RIP-relative operands rewritten**; 64-bit pointers found through `RELA`, `RELR` and `IRELATIVE` relocations and, for non-PIE, data scans |
| GTT: a fixed-address page table | GTT: a **sorted table of module address ranges, stored in ld.so's injected segment**, mapping each module to its RET/JMP and CALL/PLT lookup routines. MTTs hold **base-relative offsets**, so no new relocations are needed. |
| ld.so **source** patch (eglibc 2.13) | ld.so **binary** instrumented, plus hooks inserted by our own rewriter (below) |
| Program entry point rewritten | Dynamic executables **keep their original entry point**. The instrumented ld.so's jump to it goes through the lookup. Only ld.so's entry point and, since format 6, static programs' change (to the runtime's entry stub). |
| `int $0x80`, call/pop program-counter thunks | `syscall`, RIP-relative addressing |
| Rewritten copies installed in place | **Content-addressed store; original files never touched** (next section) |

### Deployment: transparent, nothing rewritten in place
- **Store:** `~/.cache/bincfi/store/` (configurable). Each rewritten file is named by its **original's build-id**, under a directory for the header format: `<store>/f11/<first 2 hex digits>/<the rest>` (`store.py`; a new format starts a new directory, so the loader never reads a copy of another format). The M6 service plans a richer layout ("`wait` mode: the `bincfid` service", item 7). Files are written to a temporary name and renamed when complete, so a reader never sees a partial file. Original files are opened read-only and never modified.
- **Original programs:** keep running exactly as before, with the system ld.so and the original libraries.
- **The instrumented loader (decided 2026-12-18): one system-wide copy at `/lib64/ld-bincfi64.so.2`, installed once by root** (`sudo bincfi install-loader`, again after glibc updates). It is shared by all users and finds each user's store at run time (`$XDG_CACHE_HOME/bincfi/store`, else `$HOME/.cache/bincfi/store`); both are ignored for setuid programs (`AT_SECURE`). The path is shorter than `/lib64/ld-linux-x86-64.so.2`, so rewritten executables get it by an in-place edit of the `PT_INTERP` string. A path in a world-writable directory would let another user plant a loader, so it must stay in a root-owned directory.
- **Running a program protected: two launches, the same protection** (direct execution required by the user, 2026-12-19):
  - **Directly, as it is.** A rewritten executable runs with nothing in front of it and no environment variable: `./prog.cfi`. Every rewritten dynamically linked executable has `PT_INTERP` = `/lib64/ld-bincfi64.so.2` (`deploy.interpreter_for`): `bincfi rewrite` output and store copies alike. The kernel maps the program and starts the binCFI loader, which registers the program from `AT_PHDR`, finds the user's store from `$BINCFI_STORE`, `$XDG_CACHE_HOME` or `$HOME`, and swaps in store copies of the libraries as they are opened. `bincfi rewrite prog -o prog.cfi --prewarm` also puts every module the program loads into the store; without `--prewarm`, `rewrite` names the modules the store lacks (deny mode stops at the first; warn mode loads it with a warning, and the process then faults at its first transfer between it and rewritten code: see "No executable original code").
  - **Through the loader.** `bincfi run <prog> [args]` executes `/lib64/ld-bincfi64.so.2 <prog> [args]` (or another instrumented loader given with `--loader`, as the tests do), where `<prog>` is the original (its store copy is swapped in) or an already rewritten file (used as it is: it has `PT_BINCFI`). `<prog>` is started as `execvp` starts it: a `#!` script through its interpreter (`ld-bincfi64.so.2 [--argv0 A] <interpreter> [arg] <script> [args]`, the kernel's argv, nested interpreters followed), a file that is neither ELF nor a script through `/bin/sh` (cases.md DEP-5).
  - **Static programs** have no interpreter: their rewritten copy is self-contained (it carries the loader's runtime, cases.md LDR-7) and runs directly. glibc's loader, given a static program, re-executes it by path (2.34 and later; earlier ones crash on it); the binCFI loader runs the store copy already when ld.so opens the program, on every glibc (without one, deny mode stops it, and warn mode runs it as it is), so `bincfi run` and `ld.so.cfi PROG` handle them like any program. docs/cases.md LDR-4, LDR-15, TGT-7.
  - Both are tested on the same files: `tests/modcheck` (`test_rewritten_program_runs_as_it_is`: a `bincfi rewrite` output directly and through the loader, a store copy directly), the CLI app suite (each scenario through the loader and as its store copy started directly with argv[0] the original path) and `scripts/libstdcxx_check.py --launch both`. Until root installs `/lib64/ld-bincfi64.so.2`, tests give the copies a short `/tmp` symlink to a rewritten loader as interpreter (`--loader PATH` on `rewrite`, `store put` and `prewarm`; at most 27 bytes, the length of the original path).
  - What differs between the launches is what the program sees of itself: run directly, `/proc/self/exe` and `AT_EXECFN` name the rewritten file and `$ORIGIN` in RUNPATH is its directory (keep a `bincfi rewrite` output of an `$ORIGIN` program, such as the LLVM tools, next to the original or where its RUNPATH still resolves; a store copy run directly has the store as `$ORIGIN`); through the loader, `/proc/self/exe` names the program (M5) and `AT_EXECFN` the loader.
- **How libraries are found (open-time swap):** the instrumented ld.so searches for libraries **exactly as normal** (same paths, `ld.so.cache`, RUNPATH, `LD_LIBRARY_PATH`). ld.so's `openat` sites (3 of its 55 `syscall` instructions load that number as a constant) call the loader's `openat` hook.
  1. When ld.so opens an ELF file that doesn't have `PT_BINCFI`, the hook reads its build-id note with `pread`.
  2. If the store has a rewritten copy, the hook swaps in a file descriptor for that copy before ld.so reads or maps anything. This covers `bincfi run`, where ld.so opens the program itself.
  3. ld.so then maps the rewritten copy, so all its internal data is consistent. `l_name` keeps the original path, so `dladdr` and `dl_iterate_phdr` report original names.
  4. No `RPATH` or `LD_LIBRARY_PATH` changes are needed.
- **Known gaps:**
  - `/proc/self/maps` shows the store path.
  - Under `bincfi run`, `AT_EXECFN` names the loader (`/proc/self/exe` is fixed, M5).
  - Children a protected process starts run protected (M5, exec following) when they are ready for CFI (a store copy); set-id programs, programs without a store copy and `execveat` on a descriptor run as they are, in every mode, with a warning unless quiet (user 2026-12-21: best effort, functionality first). Protecting children is a convenience, not a guarantee: binCFI protects the process itself (docs/syscalls.md §8, user 2026-12-19).
  - **Self-protection is incomplete until M7:** an attacker who can call `madvise`, `mprotect`, `open("/proc/self/mem")` and the like with chosen arguments, all policy-compliant calls, can switch the enforcement off (docs/syscalls.md §9; plan in M7, "Self-protection").
  - **Staleness after upgrades (accepted limitation, user 2026-12-19).**
    - *Libraries and store copies* cannot go stale in use: the store is keyed by the build-id read from the file being opened, so an upgraded library is a store miss, handled by the mode (`deny` stops; `quiet`/`warn` load the new original, which faults at its first transfer to or from rewritten code since format 6; `wait` asks bincfid in M6). The build-id identifies the linked code, not the file: edits made after linking (`patchelf --set-rpath`, `objcopy`) keep it, and do not reach the swapped-in copy. Hashing the file at every load was rejected as too costly for what it adds (tens of ms per start for large libraries); `bincfi store verify` or bincfid may check sha256 instead.
    - *The loader is stale after ld.so is upgraded* (decided with the user 2026-12-19). The kernel runs `/lib64/ld-bincfi64.so.2` from `PT_INTERP`, not through the store, and it is a rewrite of one build of ld.so, which shares GLIBC_PRIVATE internals with the libc of the same build. After `apt` upgrades libc6, the old loader would keep running the old ld.so (without the update's fixes; CVE-2023-4911 was an ld.so bug) next to the new libc: usually compatible within a release's point updates, not guaranteed. Two parts keep this short and visible:
      1. **Refresh, as root:** `sudo bincfi install-loader --apt-hook` writes `/etc/apt/apt.conf.d/80bincfi-loader`, a `DPkg::Post-Invoke` hook that runs `bincfi install-loader --if-stale` after every dpkg run (it compares two build-ids and rewrites only when the system ld.so changed). apt runs it as root, so it is refused unless that bincfi installation (the program, its Python environment, the package) is root's and not writable by others: a user's virtualenv in the hook would hand that user root. `dpkg -i` run by hand bypasses apt's hooks: rerun `install-loader` then.
      2. **Detect, at every start:** the loader compares the build-id it was made from (its binCFI header) with `/lib64/ld-linux-x86-64.so.2`'s (one open, a few preads) and reports a mismatch by the mode: `quiet` says nothing, `warn` and `wait` print "binCFI: WARNING: the binCFI loader is stale …" and proceed, `deny` stops (exit 127). This covers the window between dpkg unpacking libc6 and the hook, and systems without the hook. `BINCFI_SYSTEM_LOADER` names another file to compare with (tests; ignored under `AT_SECURE`).
      The hook only follows glibc: a new binCFI version needs `install-loader` by hand to update the loader's runtime.
    - *Rewritten executables written with `bincfi rewrite -o`* are pinned copies: they keep the old program's code after the original is upgraded (like a self-compiled binary); rewrite them again.
  - **Set-id programs (accepted limitation, user 2026-12-19).** `bincfi rewrite` never carries setuid/setgid bits to the copy (nor file capabilities): granting them to a rewritten program is the administrator's decision (chown, chmod u+s). A set-id rewritten program runs with `AT_SECURE`, so the loader ignores the environment and the user's store, and its libraries load uninstrumented (with a warning each). Since format 6 it therefore faults at its first transfer into one of them (a rewritten module's original code is not executable): a set-id copy needs a system store, or root's, to run at all. No system store is planned yet. A set-id *child* of a protected process is not affected: it runs as it is (M5).

### ld.so: instrumented like every other module; loader changes made as binary hooks, not a source patch
- **ld.so gets the same instrumentation as every other module.** Its code runs before it relocates itself, which is fine because our injected code uses only RIP-relative and base-relative addressing.
- **GTT maintenance (revised 2026-12-18): from ld.so's own system calls, not from `_dl_debug_state`.** Measured with gdb on glibc 2.39: at `dlopen`, `RT_CONSISTENT` comes before relocation, but **at startup it comes after relocation**, and libraries' IFUNC resolvers (and their calls back into ld.so) run during relocation. So the GTT is maintained by hooks on ld.so's `syscall` sites (ld.so has 55; the relevant ones load a constant number: openat ×3, mmap ×3, munmap ×2, close ×1):
  - `openat`: open-time swap and module check (below); remembers which fds are ELF modules and their binCFI headers.
  - `mmap` of a remembered fd: registers the module's range in the GTT; when the mapping covers the module's **link page** with write permission, writes the three dispatcher pointers into it and makes the page read-only. This happens before any of the module's code can run, at startup and at `dlopen` alike.
  - `munmap`: removes GTT entries inside the range (`dlclose`). `close`: forgets the fd.
  - The modules the kernel maps (the main program, ld.so itself, the vDSO) are registered by ld.so's new entry stub from the auxiliary vector.
  - No private `link_map` offsets are used. The runtime's state lives in ld.so's data segment and is read-only except while a hook updates it.
- **Link page:** every rewritten module has a one-page read-write segment just above its original image. It holds the dispatchers for RET (offset 0), CALL (8; PLT, indirect calls, tail calls, jump tables) and other indirect jumps (16; CALL, then RET). A lookup whose target is outside the module calls the dispatcher for its class from there. A null pointer means the module was not loaded by the binCFI loader: the target is let through, and the first time a warning is printed (the byte at offset 24 records it; the page is writable in that case). Since format 6 a copy under another loader never gets that far (it faults at its original entry point, which is not executable); the null path remains for a link page reverted at run time (M7). Offset 32 holds the loader's system-call handler for the module's hooked `syscall` sites (M5).
- **Entry-point compensation:** only for ld.so itself. When ld.so is run as a program (`ld.so prog`), it recognises that case by `AT_ENTRY` being its own entry point; the entry stub replaces `AT_ENTRY` = the new entry with the original one. Dynamic executables keep their entry points (ld.so enters them through a checked jump, which goes to the translation); static programs start at the runtime's entry stub, like ld.so (cases.md LDR-7).
- **Lazy-binding `ret`:** not needed on x86-64. glibc 2.39's `_dl_runtime_resolve*` already ends in `jmp *%r11` (6 sites); those jumps are PLT class (CALL table), as the paper's resolver jump was.
- **IFUNC resolvers are ES targets.** ld.so calls them through the CALL class while relocating. (pyelftools names `STT_GNU_IFUNC` "`STT_LOOS`"; until M3 the 63 IFUNC exports of libc were missing from ES, which only mattered once cross-module calls were checked.)
- **Code injected into ld.so:**
  - **Freestanding C** for the hooks (`-ffreestanding -nostdlib -fPIC -fno-stack-protector`, raw system calls, no libc), plus small assembly wrappers that save every register.
  - The lookup routines that run on every jump stay hand-written assembly.
- **Fallback:** if the hooks prove fragile, build a patched glibc 2.39 ld.so from source, as the paper did.

### Modules that aren't instrumented: detect, report, and optionally instrument on demand
**The problem (not covered in the paper).** Instrumentation happens ahead of time. A library that was missed falls back to the original at run time, and **nothing tells you**: CFI is silently gone for it. The usual causes:
- Libraries loaded with `dlopen` that never show up in a static dependency list: NSS and `gconv` modules, GTK and gdk-pixbuf loaders, perl and python extensions, gimp plugins.
- `LD_PRELOAD` and `LD_LIBRARY_PATH`.
- `apt upgrade` making rewritten copies stale.

**The check happens at open time in the instrumented ld.so** (binary hooks only; revised 2026-12-18, replacing a second checkpoint at `RT_CONSISTENT`, which at startup comes only after relocation):
- When ld.so opens an ELF file, the `openat` hook classifies it from its program headers: **instrumented** (has `PT_BINCFI`), **original with a store copy** (swapped in), **original without one** (warned about or denied according to the mode), or **stale** (a store copy whose build-id no longer matches). The vDSO and the kernel-mapped modules are classified by the entry stub.
- This runs before anything of the module is mapped, so `deny` really is a block: ld.so's open fails and the process stops before any of that module's code runs.

**Modes:** `BINCFI_UNINSTRUMENTED=quiet|warn|deny|wait` (default `warn`), plus `BINCFI_LOG=stderr|syslog|<file>` (2026-12-25, cases.md LDR-29).

**Messages must not change what a program does.** A process's fd 2 may be a pipe its parent reads as a protocol (Wireshark's dumpcap child writes its sync pipe there), or a file a test compares. So, by default, a warning or refusal (`say`) is written to fd 2 only if fd 2 is a terminal (`TCGETS` succeeds). Otherwise it goes to syslog as one datagram, `<12>binCFI[pid]: text` (user.warning), on an `AF_UNIX` socket made for it and closed again: a descriptor kept open could be closed or reused by the program. A stream socket gets the message NUL-terminated, and a missing one drops it. Neither send waits (`MSG_DONTWAIT`, a non-blocking stream socket): messages are written in vfork children and under ld.so's load lock, so a syslog daemon that is not reading (a full queue or backlog) costs the message, not a stalled process. A message the process exits after (`say_fatal`: denied, stale loader in deny mode, shadow stack setup) also goes to fd 2, so that whoever started the process can see why it stopped (user.err in syslog). `BINCFI_LOG` picks one channel for all of them; `BINCFI_SYSLOG` names the socket (tests, containers). CFI violations (lookup.s, rt.c `violation`) and debug loaders' reports stay on fd 2. So does the wrong-loader warning, which comes from a module with no runtime behind it, in a process that is failing anyway. Each message is one `writev` or `sendmsg` of pieces in place, so no copy of the text lands on a stack that may be a `posix_spawn` child's or a small signal stack. Exec following warns about an unprotected child only if the process may execute the file and its interpreter (`faccessat(X_OK)`); otherwise the exec fails and no child runs.

| Mode | Store hit | Store miss |
|---|---|---|
| `quiet` | use the rewritten copy | load the original silently (then as `warn`) |
| `warn` | use the rewritten copy | load the original, print **one warning per module** (fd 2 on a terminal, else syslog: see above), for example: `binCFI: WARNING: not instrumented, CFI not enforced: /usr/lib/x86_64-linux-gnu/libnss_files.so.2 (dlopen, pid 1234)`. Since format 6 the process then faults at the module's first transfer to or from rewritten code |
| `deny` | use the rewritten copy | stop the process (`exit_group`) before any code of that module runs |
| **`wait`** | use the rewritten copy | **ask the `bincfid` service to instrument it, block until the reply, then load the rewritten copy.** If the service isn't running, or the request fails or times out, **fall back to `warn`** and say why. |

Also:
- An instrumented program run under the **system** ld.so faults at its entry point (format 6: its original code is not executable). Before format 6 it warned once, from its first cross-module lookup (its link page was empty).
- `bincfi audit <prog>` is a static pre-run check: `DT_NEEDED` dependencies plus a manifest of known `dlopen` targets, compared against the store.

### `wait` mode: the `bincfid` service (design)
**Role.** There is one service per user. It receives "instrument this file" requests from the instrumented ld.so in `wait` mode, and from the CLI (`prewarm`, `run`, `status`). It turns them into rewrite jobs, writes the results into the store, and replies. It never touches original files. While it's running it is the only thing that writes to the store; without it, `bincfi prewarm` writes directly, using the same lock and rename rules.

```
 instrumented ld.so (waitc.c)                      bincfid (Python, one per user)
 ────────────────────────────                      ──────────────────────────────────────────────
 openat → not in store
   connect() ───────────────────────────────────►  listener (SOCK_SEQPACKET) → handler thread
   REQUEST + fd of the original ────────────────►    check SO_PEERCRED → snapshot the original
                                                     (copy via the fd, sha256, build-id) → job manager
   ◄──────────────────── ACCEPTED, PROGRESS (every 2 s)   key = build-id + sha256 + tool version + config
                                                          in-flight dedup, failure cache, dependency prefetch
                                                               │
                                                     priority queue → pool of worker processes
                                                     (analyze → emit → as → write to store/tmp → verify → rename)
   ◄──────────────── OK(store path) + fd of the rewritten file  |  FAIL(reason)
 validate fd → swap it into ld.so's openat result
```

**Components**
1. **Listener:**
   - Binds `$XDG_RUNTIME_DIR/bincfi/bincfid.sock`. On this machine that's `/run/user/1000`, a tmpfs with mode `0700` (checked).
   - Uses `SOCK_SEQPACKET | SOCK_CLOEXEC`. Only one instance runs, enforced with `flock` on `bincfid.lock` in the same directory. A leftover socket file is removed only after taking the lock.
   - Also supports **systemd socket activation** (`LISTEN_FDS`). The development system (WSL2 with `systemd=true` in `/etc/wsl.conf`) runs systemd, so a `bincfid.socket` + `bincfid.service` user-unit pair can start the service on the first request. With activation enabled the service is never "missing"; the fallback to `warn` still covers it being disabled or failing.
2. **Connection handlers:**
   - One thread per connection. Connections are few and short, and the heavy work happens in worker processes.
   - Each handler rejects any peer whose `SO_PEERCRED` uid differs from the service's own. It records the requester's program (`/proc/<pid>/exe`) for the log.
3. **Snapshot:** before queueing, the handler copies the original through the fd it received into `store/tmp/<job>.orig`, and computes its sha256 and build-id. That fixes the exact bytes ld.so opened, even if `apt` replaces the file in the meantime.
4. **Job manager:**
   - The job key is (build-id, or sha256 when there is no build-id; sha256; tool version; config hash). Job states: queued, running, done, failed.
   - A request for a key that's already in progress **joins** that job; nothing is done twice.
   - A store hit, for example a job another process finished a moment ago, gets an immediate reply.
   - Failures go into a **failure cache** (`<key>.fail` with the reason), so a library that can't be rewritten gets an immediate `FAIL` instead of minutes of repeated work in every process. The entry is cleared by a new tool version or by `bincfi store forget`.
5. **Scheduler and dependency prefetch:**
   - Priority queue, from high to low: a process blocked in `wait` mode, an exec being followed (M5), prewarm.
   - When a job is accepted, the service reads that file's `DT_NEEDED` list and resolves the paths the way ld.so would (`ld.so.cache`, RUNPATH, default directories). It queues anything missing at low priority.
   - ld.so asks for libraries **one at a time**, so prefetching lets libm, libstdc++ and others be rewritten **in parallel** while ld.so is still waiting on the first one. A later real request for a prefetched job raises its priority.
6. **Workers:**
   - A pool of separate processes (`ProcessPoolExecutor`), since the pipeline is CPU-bound Python.
   - Default size: min(cores/2, available memory ÷ estimated memory per job), so roughly 4–6 here (20 cores, 15 GB). Configurable.
   - Each job runs in its own temporary directory with a clean environment (no `BINCFI_*`, system ld.so), a memory limit (`RLIMIT_AS`) and a wall-clock timeout; going over either fails the job.
   - Output goes to `store/tmp`. It is **checked before publishing**: re-parsed, `PT_BINCFI` present, build-id matching the original. Then it is `fsync`ed and renamed into place.
   - If a worker crashes, its job fails. A partial store file can never appear.
7. **Store layout** (the shared contract between the service, the CLI and ld.so):
   ```
   ~/.cache/bincfi/store/
     v<tool-version>-<config-hash>/   one tree per tool version + config; the instrumented ld.so knows which is its own
       ab/<build-id>.so               rewritten file (0644, owned by the user)
       ab/<build-id>.json             original path(s), sha256, rewrite time, warnings
       ab/<build-id>.fail             failure-cache entry
     tmp/                             jobs in progress; cleaned when the service starts
   ```
   (Planned with M6. Today the store is `<store>/f<format>/ab/<rest of the build-id>`, with no metadata files: see "Deployment".) ld.so works out the path **from the build-id alone**: no index file, and no request to the service when the file is there. Files without a build-id (rare; every Ubuntu package has one) can only be served through the service, keyed by sha256.
8. **Protocol:**
   - `SOCK_SEQPACKET` keeps message boundaries. There is **one request per connection**, and the connection closes after the reply, so no file descriptor is left open in the user's process.
   - `REQUEST {magic, proto_ver, kind: LIB|MAIN|EXEC|PREFETCH|STATUS, flags, pid, path}`, plus the fd of the original.
   - The service answers `ACCEPTED {job_id, queue_pos}`, then `PROGRESS {stage, pct}` every 2 s, then either `OK {store_path}` plus the fd of the rewritten file, or `FAIL {code, reason}`.
   - A protocol version mismatch gets `FAIL {VERSION}`.
   - ld.so's side: a 30 s heartbeat timeout and an optional overall `BINCFI_WAIT_TIMEOUT`. With `BINCFI_VERBOSE=1` and stderr on a terminal, it prints `binCFI: instrumenting libc.so.6 … 40%`.
9. **Control and logging:**
   - `bincfi daemon start|stop|status|log`; `status` shows the queue, running jobs, store size and hit rate.
   - A JSON-lines log at `~/.cache/bincfi/bincfid.log` with time, requester pid/uid/program, original path, build-id, outcome (hit, miss or joined), duration and result.
   - `bincfi store ls|verify|gc|forget`.
10. **What can go wrong:**

| Situation | What ld.so sees | Result |
|---|---|---|
| Service not running or disabled | `connect` fails with `ENOENT`/`ECONNREFUSED` | `warn`, with "service unavailable" in the message |
| Service crashes or is killed during a job | the connection closes, or heartbeats stop | `warn`; `tmp/` cleaned on restart; the next request runs the job again |
| Rewrite fails (unsupported code, timeout) | `FAIL(reason)` | `warn` with the reason; failure cached |
| Disk full | `FAIL(ENOSPC)` | `warn` |
| Protocol version mismatch | `FAIL(VERSION)` | `warn` |
| Too many requests | heartbeats keep clients waiting; with an optional queue limit, `FAIL(BUSY)` | wait, or `warn` |

11. **Trust:**
   - Both sides accept only the same uid, so a malicious request can at worst affect processes that already run with that user's rights.
   - Workers have resource limits and a clean environment. Hostile ELF input is a robustness problem; the ELF reader gets fuzzed in M7.
   - A system-wide root service for all users would need real sandboxing, and is out of scope for Phase 1.
12. **The loader itself:** the instrumented ld.so can't be requested *through* ld.so. `bincfi run`, and exec-following in M5, first make sure the store's ld.so exists, by asking the service or rewriting it directly.
13. **Keeping the loader current across glibc upgrades.** Done without the service (see "Known gaps", staleness): an apt hook run as root reinstalls the loader when the system ld.so changes, and the loader reports itself stale at start-up. The service is per-user (item 11) and cannot write `/lib64`; its part is the stores: after an upgrade, the new libc and the other upgraded libraries are store misses, which `wait` mode (or a prewarm, or `bincfi watch`) fills.

### No executable original code (header format 6, 2026-12-21)
A copy keeps every original byte unchanged, and the writer clears `PF_X` on the original `PT_LOAD` segments: only the binCFI segment executes. Nothing enters original code natively, so there is nothing to catch there: no stale entry points, no original bytes left to reuse as gadgets, and data inside code is always read as it is in the original.

Every native entry the kernel or code binCFI does not rewrite could make is handled instead:
- **The kernel entering a program:** ld.so's copy and a static program's copy start at the runtime's entry stub (`__bincfi_rt_start`; static programs carry the runtime, cases.md LDR-7). Dynamic executables keep their `e_entry`: ld.so reaches it through a checked jump.
- **The vDSO:** called through 16 loader trampolines, one per exported function, which translate the return address after the call (cases.md LDR-5). Any other vDSO address is a violation.
- **Signals:** `rt_sigaction` gives the kernel the handler's translation (and the program the address it gave); `rt_sigreturn` translates a frame RIP that a handler set to an original address (cases.md LDR-6). `sa_restorer` stays original: the handler's checked `ret` translates it.
  - **Since M5e part 2, every copy carries translated FDEs (M5d's D5, decided 2026-12-23; docs/syscalls.md §0).** The kernel enters a loader trampoline, then the handler's translation; the interrupted RIP stays translated. Each original FDE has a translated one over the translations of its instructions, with the same rows; translated LSDAs keep the original landing pads; binCFI's own code has FDEs; a merged `.eh_frame_hdr` in the new segment is what `PT_GNU_EH_FRAME` names. A system call the generic hook makes appears as made at its site, through a per-module site table (format 8). `rt_sigreturn` translates an original RIP only through the MTTs and the site table; `.bincfi.map` stays an unloaded section, for tools.
  - **Effect:** libgcc unwinds through signal frames, through binCFI's stubs, lookup routines and runtime too: throws from handlers, `backtrace()` (a profiler's), the C++ destructors of cancelled threads. glibc 2.41's cancellation check sees its own addresses (cases.md LDR-17 to LDR-20).
- **libffi closures (python ctypes):** their trampolines are interpreted, never run (cases.md LDR-8). A closure installed as a signal handler is entered by the loader's trampoline with the `%r10` its trampoline would set (M5e part 2, LDR-21).
- **rseq abort handlers (M5e part 2):** each critical section gets a translated descriptor in the link page, naming the section's translation and the translated abort handler, and the program stores its address instead (cases.md LDR-25). A section binCFI cannot translate completely is refused at rewrite time; only RSEQ_SIG may be registered, and it appears in a copy's executable code only before translated abort handlers.
- **Memory the kernel would make executable (M5e part 2):** `personality(READ_IMPLIES_EXEC)` is stripped (LDR-23), and no copy's `PT_GNU_STACK` asks for an executable stack (LDR-24). Syscall user dispatch is refused: binCFI makes system calls from its own code (LDR-22).
- **Checked jumps:** every jump routine returns to the translation of the target it checked with `ret $128` (M5b item 3 had the site run the jump again into the overlay).
- **JIT engines (header format 10; the JIT record since 11):** the one exception. In a JIT engine's copy, the first 5 bytes of each static function its JIT code may call become a jump to a gate, and in processes whose program enables the engine the pages holding them are made executable (see "JIT engines"). Every other module, and every module in every other process, is as above.

**Consequences (user decision, 2026-12-21: fail closed).** A copy needs binCFI's runtime: under a stock loader it faults at its entry point (`--keep-interp` was removed). In warn and quiet mode an uninstrumented module is reported when it is mapped, and its first native entry into a rewritten module (a call, a return, a callback) faults; generated code returning into rewritten code faults too (JIT code is supported only from the engines of "JIT engines", in programs opted in). Deny mode is the configuration binCFI supports. `wait` mode's fallback to `warn` (M6) inherits this: a module the service cannot provide makes the process fault later instead of stopping it; whether the fallback should be `deny` is decided with M6. A static program's dynamically linked children are not followed: they run as they are.

**Before format 6: the overlay** (M2 to M5b). The rewritten copy's original `.text` held a `jmp` to the translation at every valid target (or a `jmp rel8` to an island), with the remaining reachable bytes `int3` (`--original-code int3`) or kept (`keep`). It served signal handlers, `sa_restorer`, vDSO returns and native returns from unrewritten code, and from M5b the re-run of checked jumps. On the app suite's 561 modules it changed 99.27% of the original code; 9.75% was relied on, 9 targets had no room for an entry, and data inside code that the sweep decoded as reachable could be overwritten (cases.md, OVL-1 to OVL-4 and "Known gaps after M5b").

**Transparent calls (as in the paper):** the stack holds the original return address while the callee runs, so unwinding, `dlsym(RTLD_NEXT)` and exception handling keep working with the original `.eh_frame`. Since M5b every call is a real `call` (the return stack buffer holds the translated return address) to a per-site stub that rewrites the return address on the stack to the original one; see M5b.

**Modern features to handle:**
- `-z separate-code`; `.plt`, `.plt.sec` and `.plt.got`; `endbr64`
- `BIND_NOW`/RELRO; `DT_RELR`; IFUNC; TLS and TLS descriptors
- Clearing the **IBT/SHSTK** (Intel CET) bits: the CET shadow stack is not supported. A `call` puts the translated return address on the hardware shadow stack while the normal stack shows the original one, and libgcc's unwinder (`_Unwind_RaiseException` checks every frame against the shadow stack), and glibc's `setcontext`/`swapcontext` expect the two to agree (M5b; before format 6 native returns from code binCFI does not rewrite did too)
- **Compiler forward-edge CFI:** clang `-fsanitize=cfi-icall`/`cfi-vcall` builds are rewritten and keep their checks. **kCFI** (`-fsanitize=kcfi`) builds are detected (the `mov $-hash,%r10d; add -k(%reg),%r10d; je; ud2` check) and refused: their checks read hashes stored in code before each function, which the overlay could overwrite. Format 6 leaves the hashes intact; the refusal is kept (cases.md RW-6)

## Milestones (Phase 1)

| # | Milestone | Exit criteria |
|---|---|---|
| **M0** (done) | Toolchain and test harness | `uv run pytest` works. The corpus builds in a matrix of {gcc, clang} × {PIE, non-PIE} × {-O0, -O2}, for C and C++. |
| **M1** (done) | Analysis: disassembly and target discovery (RA, EH, ES, CK, CC) | On the corpus, coreutils, libc and ld.so: instruction boundaries 100% correct against ground truth, 100% of real targets found, precision reported. |
| **M2** (done) | Rewrite executables (PIE and non-PIE): MTTs and the Figure 2 policy within the module | Rewritten corpus and coreutils behave the same as the originals (with original libraries), and coreutils `make check` passes. Hijack tests abort. **The original files are byte-for-byte unchanged** (checked by hash). |
| **M3** (done) | **ld.so** instrumented: GTT, `_dl_debug_state` hook, store, open-time swap, module check (`quiet`/`warn`/`deny`) | The corpus and coreutils pass under `bincfi run` and with `PT_INTERP`; `ld.so <binary>` works. `dlopen`/`dlclose` tests pass. Every original module gets exactly one warning; `deny` stops before an original module's init code runs; running under the wrong loader and a stale copy are both reported; `bincfi audit` works. |
| **M4** (done) | All shared libraries (libc, libm, libstdc++, libgcc_s, and so on), plus `bincfi prewarm` | The **whole process except the vDSO** is rewritten. Tests pass for C++ exceptions crossing modules, threads, TLS and TLS descriptors, signals, IFUNC and `dlopen`. **The CLI part of the app suite passes in `deny` mode** (nothing missed). |
| **M5** (done) | **Special syscall handling** (`execve`/`execveat`, `mmap`/`mprotect` with execute permission, `munmap`, `/proc/self/exe`; `rt_sigaction` dropped, see the M5 section) | With `BINCFI_FOLLOW_EXEC=follow` (the default), children started by a protected process through `execve`, `system`, `popen`, `posix_spawn`, `vfork`+`exec` or `#!` scripts run protected. Static targets run their store copy; setuid targets and ones without a copy run as they are (since 2026-12-21 in every mode; before, deny refused them). A small JIT (memory made executable, then jumped to) is reported, or blocked in `deny` mode. `/proc/self/exe` gives the original path under `bincfi run`. The CLI app suite passes with `follow` (bash, git, perl and ssh all start child programs). |
| **M5b** (done) | **Paired calls and returns** | Every call and return binCFI executes pairs (the pairing tracer finds no exception but native returns from code binCFI does not rewrite and the direct exits of jumps into another module); the stack shows original return addresses as before; all suites pass. |
| **NX** (done) | **No executable original code** (side plan before M5c) | The overlay is gone and the original code segments are mapped without `PROT_EXEC`. The vDSO, signal handlers, static programs and libffi closures work in deny mode without entering original code; the pairing tracer finds no exception but the `ret $128` exits of checked jumps; all suites pass. |
| **M5c** (done) | **Software shadow stack** (default) | Returns to frames it tracks are checked exactly (a return address overwritten with another valid return target is caught); the table check stays for untracked frames and as a debug mode. Both modes pass the suites. |
| **M5e** (done) | **Every glibc from 2.28 to the current one** (docs/compat.md) | binCFI runs, and its suites pass, inside the official images of RHEL 8–10, Debian 11–13, Ubuntu 20.04–26.04, Amazon Linux 2023, openSUSE Leap 15.6 and Fedora 29–45 (glibc 2.28–2.44, GCC 7–16), with the loader installed there. The suites are the default suite, apps and pairing, coreutils `make check` and libstdc++'s test suite in both launches. Programs built against glibc 2.17 (manylinux2014) and 2.28 pass in every newer root. Every version-specific fix has a cases.md entry and a test. Every way a code address passes between a process and the kernel has a rule and a test (docs/syscalls.md §0). Copies carry translated FDEs, so unwinding through signal frames works (cases.md LDR-17 to LDR-20, moved here from M5d's D5); rseq critical sections run with translated descriptors (LDR-25). CI tests tier 1 weekly. |
| **M5d** (done) | **A software shadow stack that works like CET's** | Returns are strict: every call pushes an entry, returns match them in order, and no return falls back to the RET table. binCFI follows `setjmp`/`longjmp`, contexts, `vfork`, signals and C++ unwinding with its own versions of glibc's, libgcc's and the kernel's CET logic, anchored on exported entry points, public structure layouts and the patterns P1 to P12 (docs/compat.md). A signal-frame token also makes `rt_sigreturn` accept only the translated RIP the kernel saved (SROP). Coroutine switches that load a stack pointer passed to them (boost.context's: PHP's fibers) are followed, a shadow stack region per stack (cases.md SS-14); another stack switch is admitted with a rewrite warning and fails closed; `%gs` writers are refused. Every suite passes on every root with no table-checked return (there is none). Deferred: D6 (inline vDSO checks) and D8 (hardware CET on; copies carry no SHSTK marker, so it is never on in a binCFI process). |
| **JIT** (v1) | **JIT engines: PCRE2 and CPython's perf trampolines** | In a program the deployer opts in (`bincfi jit enable`), PCRE2 and `python3 -X perf` make and run JIT code in deny mode; every other process, and every other module, is strict as before. JIT code enters static code only at enumerated targets of its engine, through 5-byte entries (the only change to original code), and static code enters JIT code only from its engine's modules. HAProxy's regexes, PHP's `preg_*` and `python3 -X perf` work; PCRE2's test data gives the same output with and without binCFI; the engines verify in every root that has them. |
| **M6** | **`bincfid` and `wait` mode** | Starting from an empty store, `BINCFI_UNINSTRUMENTED=wait bincfi run lynx …` instruments everything on demand (including NSS modules loaded with `dlopen`) and passes. With the service stopped, it falls back to `warn` with a clear message. Killing the service mid-rewrite is detected by the heartbeat timeout. Concurrent requests for the same library are done once. Requests from another uid, a tampered store file, a build-id mismatch and a setuid program are all rejected. Exec'd children (M5) also get instrumented on demand. |
| **M7** | Hardening and evaluation | **binCFI's own memory is protected from the process (self-protection, see the M7 section): every attack in `tests/security/test_tamper.py` ends in a tamper report or a violation.** **The full app suite passes, including gimp, lyx, evince and gedit.** Benchmarks: sqlite speedtest1, Lua, Python, nginx with `wrk`. Report of the AIR metric, ROP-gadget reduction, overhead and size. |
| **P2** | *(deferred)* C++ performance | To be planned after M7. |

## Execution plan

### M0: Toolchain and test harness
1. You run, since it needs `sudo`: `sudo apt install build-essential clang lld gdb python3-venv libc6-dbg`. I install `uv` in `~/.local/bin`.
2. `pyproject.toml`: runtime dependencies `capstone>=5`, `pyelftools`, `lief` (LIEF was dropped in M2, see the writer below); a dev group with `pytest`. ROPgadget is not a dependency (see M7). Also a `.gitignore`, and your git identity for this repository.
3. `tests/corpus/`: one program per feature: function pointers, jump tables, tail calls, `setjmp/longjmp`, `ucontext`, signals, `qsort`, varargs, `alloca`, virtual calls and exceptions, threads with TLS, `dlopen`, IFUNC, `-z lazy`. Ground truth from `--emit-relocs` builds.
4. `tests/e2e/` runner: compares stdout and exit code of the original and the rewritten version, and checks the original's hash before and after.

### M1: Analysis (`src/bincfi/{elf,disasm,analysis}/`)
1. `elf/reader.py`: segments, sections, dynamic tags, RELA/RELR, symbols, PLT, GNU properties, build-id.
2. `disasm/sweep.py` + `disasm/fixup.py`: Capstone linear sweep plus the paper's error correction (`dump2asm.pl` as a design guide only).
3. `analysis/targets.py`:
   - **RA:** the instruction after every call.
   - **EH:** landing pads (`analysis/eh.py`).
   - **ES:** `.dynsym`.
   - **CK:** relocations, non-PIE data scans and immediates, RIP-relative `lea`s.
   - **CC:** PIE jump tables with 32-bit relative entries and non-PIE tables with absolute entries, bounded by the `cmp/ja` check.
   - **PLT class:** for the ld.so resolver jumps.
4. `bincfi analyze <elf>` outputs JSON, which tests compare against the ground truth.

### M2: Rewriting executables (`src/bincfi/{rewrite,runtime}/`, `elf/writer.py`)
*As built (M2 done); see PROGRESS.md for results.*
1. `rewrite/emit.py`: one GNU as section, one label per original instruction. Original addresses are written as `__bincfi_base + addr`, with `__bincfi_base` defined relative to the section start, so `as` resolves every reference itself: no linker, no relocations, position independent.
   - Ordinary instructions: original bytes. RIP-relative operands: original bytes with the displacement recomputed.
   - Direct jmp/jcc retargeted (`as` relaxes them); `loop`/`jrcxz` through a nearby `jmp`.
   - Calls are transparent: direct calls push the original return address (`push imm32` in non-PIE code; `call next; subq $delta,(%rsp)` in PIE code), then `jmp`. (M5b replaced this with real calls to per-site stubs.)
   - Branches to non-instructions become `ud2`. Unsupported instructions in unreachable code become `ud2`; in reachable code they are an error.
   - A `.bincfi.map` section lists the (original, translated) pair for every instruction.
2. `runtime/lookup.s` (pasted into every module): range check → MTT probe → translated target, cross-module path, or violation. In M2 the cross-module path lets targets through; M3 replaces it with the GTT. Each site ends in `call __bincfi_<kind>` followed by `.long <site>` (the routine never returns there; the pushed address only locates the record; M5b changed this, the routines now return to their site):
   - **ret / plt / icall:** these are function-boundary transfers, so the memory below `%rsp` is dead and flags need not be preserved. The routines save scratch registers just below `%rsp` and finish with `jmp *-8(%rsp)` once `%rsp` is restored.
   - **ijmp:** this can be a jump table in a leaf function, with live red-zone data and flags. The site first moves below the red zone (`lea -128(%rsp),%rsp`), the routine saves the flags (`lahf`/`seto`), and it finishes with `ret $128`, which pops the target and restores `%rsp` in one instruction.
   - **Signal safety:** all live state stays within 128 bytes below `%rsp`, which the kernel skips when it builds a signal frame.
   - **Violation:** prints `binCFI: CFI violation: <kind> at <site> to <target>` and raises `SIGABRT`.
3. `rewrite/mtt.py`: power-of-two tables of `{u32 original, u32 translated}` with multiplicative hashing and linear probing, at most half full; all offsets are base-relative.
4. `elf/writer.py`: **always writes a new file**. Everything is appended: a new R+X `PT_LOAD` after the last one (program header table, header, runtime, translated code, MTTs). `PT_PHDR` and `e_phoff` move into it, `PT_BINCFI` (0x62434649) points at the header, the section headers are rewritten at the end (`.bincfi.text`, `.bincfi.map`), and the IBT/SHSTK bits are cleared. Only the ELF header and the property note change among the original bytes. The RW page for the GTT slot moves to M3.
5. `rewrite/overlay.py` (removed in format 6, see "No executable original code"): `jmp rel32` at every target, or `jmp rel8` to an island in free bytes nearby, or `int3` when neither fits (reported). The other bytes of reachable instructions become `int3`, as does alignment padding (nop/int3 runs ending at live code). Unreachable "instructions" (often data the sweep decoded), gaps, and bytes read as data are left untouched.
6. `bincfi rewrite <elf> -o <out> [--keep-asm DIR]`; e2e across the corpus matrix and system coreutils; `scripts/coreutils_check.py` (coreutils `make check`); `tests/security/`.

### M3: ld.so, GTT, store, module check
1. Rewrite `ld-linux-x86-64.so.2`; its entry point becomes a stub that saves the initial stack pointer (auxiliary vector, environment, `AT_SECURE`), registers the kernel-mapped modules and fills their link pages, then continues at the translated `_start`.
2. `runtime/ldso/*.c` (freestanding C, compiled with `gcc -S` and assembled into ld.so's code segment; its state is a struct in ld.so's data segment) plus assembly: the syscall hooks above, the GTT (sorted module ranges, binary search), and the two class-preserving dispatchers.
3. `src/bincfi/store.py`: naming by build-id (`<root>/f<header format>/<bid[0:2]>/<rest>`, `f3` since the site metadata; `f11` today), atomic writes. `src/bincfi/deploy.py` and the CLI: `bincfi run [--loader] [--store] prog args`, `bincfi store put|path`, `sudo bincfi install-loader`, `bincfi audit prog` (dependencies from `ld.so --list`), and `bincfi rewrite` setting `PT_INTERP` to `/lib64/ld-bincfi64.so.2` for executables (`--loader PATH`; `--keep-interp` until format 6, when copies came to need binCFI's runtime).
4. `runtime/ldso/rt.c` `rt_openat`: ELF check, `PT_BINCFI` check, build-id, store lookup, owner and mode checks on the store file, build-id check on its binCFI header, fd swap with `dup3`.
5. `rt_mmap`/`report_original`: the module check before anything of an original module is mapped (`deny`) or when it is (`warn`, once per path; `quiet`), `BINCFI_LOG` (opened per message, lines carry the pid; since 2026-12-25 also `stderr` and `syslog`, and syslog by default when fd 2 is not a terminal), and the wrong-loader warning in every module's cross-module path (`lookup.s`, null link pointer).
6. ld.so's lazy-binding jumps: PLT class. gdb (`r_brk`, the SystemTap probes in ld.so) moves to M7 with the rest of gdb support.
7. Tests (`tests/modcheck/`): dlopen/dlclose/reload, an original plugin warned once, `quiet`, `deny` stopping before a library's constructor runs, `BINCFI_LOG`, a hijack into a dlopen'ed module, `LD_PRELOAD`, NSS through `getpwnam`, stale and group/other-writable store files, the wrong loader, a kernel-loaded program through `PT_INTERP`. The corpus runs whole-process under the loader (`tests/e2e/test_rewrite_corpus.py`); cross-module hijacks in `tests/security/`.
8. `scripts/coreutils_check.py` runs `make check` with every process protected whole, under the binCFI loader (its `--loader system` option went with format 6, when copies came to need binCFI's runtime).

### M4: Shared libraries
1. (Done 2026-12-19) Indirect-jump labels, `.bincfi.sites`, overrides (see "CFI policy"); with them two M1 fixes: a jump-table "table" must lie in an allocated section (four libc tail calls were read as one-entry tables at address 0x18, in the ELF header), and the non-PIE data scan skips linking and unwinding metadata (it read `.dynsym`, so every exported function counted as a code-pointer constant). Instead, an executable's canonical PLT entries (undefined `.dynsym` functions with a value) are ES and the personality routines CIEs name directly are CK.
2. (Done 2026-12-19) `bincfi prewarm <prog>... [--manifest FILE|NAME]` (`deploy.prewarm`) rewrites into the store every module the programs need (the loader's trace mode, as ldd: a missing library is reported, not fatal), what glibc itself loads with dlopen (`deploy.default_manifest`: the NSS modules `/etc/nsswitch.conf` names other than files/dns, which are inside libc since 2.34, and libgcc_s for cancellation and `backtrace`), and dlopen manifests: files of paths and globs, or the built-in ones (`src/bincfi/manifests/`: perl and python3 extension modules, binutils' BFD plugins, gconv). Modules the store has are skipped (`--force` redoes them); the rest are rewritten in parallel processes, largest first, at most min(cores/2, available memory / 1.5 GB, 8) at once (a rewrite peaks at 0.45 GB for libc, 0.8 GB for python3.12). 81 modules for 10 programs take 35 s here.
   (2026-12-25, docs/cases.md DEP-8) **Memory.** Each rewrite runs in a forked process of its own (`deploy._put_parallel`; oom_score_adj 1000, so the OOM killer takes it before the user's other processes, and its memory returns when it exits). A module starts when its estimated peak (`rewrite_memory`: 48 MB + the file + 320 bytes per byte of executable segment, above every measurement from 36 MB for a gconv module to 1.7 GB for gdb) fits beside the running ones within 85% of the memory available at the start, largest first; one that fits nowhere runs alone. A killed process fails its module only.
   (2026-12-25, docs/cases.md DEP-7) **Discovery** (`discover.py`; on by default in the CLI, `--no-discover`; off in the `deploy.prewarm` API, so tests and scripts keep their cost). Dependencies and manifests miss what programs load by a computed name or start: the cover runs found curl's SASL plugins, gdb's libthread_db, NSS's softokn, BFD's plugins, tshark's dumpcap and extcap programs, and apt's helpers missing. prewarm predicts them and rewrites every prediction, since a wrong guess costs only rewrite time. From each module it takes, repeating until nothing is new (at most 5,000 modules), it collects:
   - Strings: the NUL-separated printable runs of its allocated non-executable PROGBITS sections, or of its non-executable load segments, that contain `/` or `.so`. These are resolved as a library name (RUNPATH, own directory, `ld.so.conf` directories), as a `%` pattern (conversions become `*`; at least 3 characters of its own name, so OpenSSL's `lib%s.so` matches nothing), as an absolute path, or as a path under one of the module's ancestor directories down to `/usr`.
   - For the programs named on the command line, their private RUNPATH directories, whole. A library's RUNPATH only resolves its names: libLLVM's `$ORIGIN/../lib` is LLVM's library directory, and taking it whole cost 9 minutes for libclang-cpp, libclang and LLVMPolly.
   - For the programs named on the command line, bare-word strings naming programs in their own directory.
   - Each built-in manifest whose `# applies to:` pattern matches a module's name.

   A directory yields its depth-1 loadable files (x86-64 ET_EXEC/ET_DYN with program headers, not `.debug`, not the system ld.so) and `#!` scripts' interpreters. System directories (library path, `/usr/bin`, `/usr/lib`, `/etc`, `/opt`, `/tmp`, home), `/proc`, `/sys`, `/dev` and `/run` trees, and directories over 2,000 entries are never taken whole.

   Every module found carries its reason, and a found module that cannot be rewritten does not fail the command. Measured on the cover misses: curl 310 modules (3 s to predict), gdb 635 (15 s), nm 297 (11 s), and all of the libraries above are found. With an empty store, curl's 335 modules are rewritten in 34 s at `-j 8`.

   `--trace CMD` runs the command once under the system loader with an LD_AUDIT library (`la_objopen`; compiled with gcc into the user's cache) and adds every object its processes open. `--dry-run` and `--exclude GLOB` complete the command.
3. (Done 2026-12-19) Whole process, every module rewritten, deny mode: all 128 corpus programs; C++ exceptions thrown in a library, through a callback in the program, caught across modules; TLS descriptors (`-mtls-dialect=gnu2`); `pthread_cancel` and `backtrace` (libc loads libgcc_s with dlopen) (`tests/e2e/test_whole_process.py`); and the CLI app suite (below). Analysis fixes this needed: the TLS general-dynamic call `data16 data16 rex.W call __tls_get_addr` (operand-size prefixes the linker keeps for relaxation; REX.W overrides them) is an ordinary call; a jump-table bound check on a copy of the index (perl: `mov %ebx,%r8d; cmp $16,%ebx; ja; ... (%rdx,%r8,4)`), including a check a few flag-neutral instructions before its jcc; a table entry spilled to a stack slot and reloaded before the jump (perl); a jump into code at a fixed stride with the index from memory (libffi's return-type dispatch, `base + 16 * index`); and the data-pointer window raised from 16 to 256 instructions (libgcrypt's SHA-512 code loads its constant table's address 115 instructions before using it; as a code pointer the table became reachable "code").
4. Known gaps: libLLVM (115 MB in its executable segment; loaded by nm/ar through BFD's LLVMgold plugin) takes 8 to 13 minutes and 14.3 GB to rewrite (2026-12-25), so prewarm runs it alone (item 2); a smaller footprint is Phase 2.
6. (Done 2026-12-19) Direct execution: store copies of executables carry the binCFI loader as `PT_INTERP` like `bincfi rewrite` output, `bincfi rewrite --prewarm`, the store-coverage note, and both launches in the tests (see "Running a program protected").
5. (Done 2026-12-19) libstdc++ verified. Static: against `.eh_frame` FDE ranges and `.dynsym` sizes (no symbols are published for this build), 0 instruction-boundary differences and 0 missed return addresses over 97.3% of `.text` (the rest is padding and crtstuff); 0 `int3` fallbacks in the overlay; 2 of 3,445 indirect-branch sites unlabelled (crtstuff's tail calls through a GOT slot, outside any FDE). Dynamic: `scripts/libstdcxx_check.py` runs GCC 13.3.0's libstdc++ test suite with our own runner, each test as the original and as a whole process (test program, libstdc++, libm, libgcc_s, libc, ld.so all rewritten, `deny` mode), and compares the results; 5,185 pass in both, every test that fails in both fails in the original for an explained reason, and 3 differ only because `std::stacktrace`'s libbacktrace reads `/proc/self/exe`, which names the loader under `bincfi run` (M5). Two analysis fixes came out of it: FDEs with `DW_CFA_GNU_args_size` (pyelftools cannot decode them; the opcode is dropped first), and the jump-table walk no longer follows direct jumps backward into an entry that callers also reach (a tail caller's check was taken as the bound of `std::format`'s `_M_visit` switch).

### M5: Special system calls (done 2026-12-19; `rewrite/ldso.py`, `runtime/ldso/rt.c` rt_syscall)
The complete list of handled system calls, what each does in every mode, what is not handled and the open items: [syscalls.md](syscalls.md).

1. **Mechanism.** In every rewritten module, `syscall` instructions whose number is in the M5 set, or is not a constant, call the module's `__bincfi_syscall` stub (`runtime/lookup.s`) instead. The set: execve, execveat, readlink, readlinkat, openat, open, mmap, mprotect, pkey_mprotect, munmap; format 6 adds rt_sigaction and rt_sigreturn ("No executable original code"). The number comes from a `mov $n` or `xor` to `%eax` in the same straight-line run (`ldso.syscall_numbers`); every other site is copied unchanged and costs nothing (glibc 2.39's libc: 565 sites; 60 hooked in format 8, 35 of them futex and `syscall()` sites with a number the matcher cannot see). The stub jumps to the loader's handler, whose address is in **link-page slot 32**; with a null slot (not loaded by the binCFI loader) it makes the system call as before. In ld.so, whose loading calls have their own hooks, only execve is added (format 8: execve, execveat and rseq, `ldso.LDSO_FOLLOWED`). The header format became 4 (store directory `f4`): copies from earlier versions are not recognised and must be rewritten (`bincfi prewarm`).
2. **Exec following**, `BINCFI_FOLLOW_EXEC=follow|warn|off`, **default `follow`**, **best effort** (user 2026-12-21, replacing 2026-12-19's "everything a protected process runs is protected"): CFI protects the process itself; a child that is ready for CFI (rewritten, or with a store copy) runs protected, and any other runs as it is, because the program may run anything and functionality comes first. Before `execve`, rt_syscall opens the target and classifies it:
   - a dynamically linked program that is rewritten, or uses the system ld.so and has a store copy: `execve(<loader> --bincfi-store STORE --argv0 ARGV0 PATH ARGS)`, the same launch as `bincfi run`, so the store copy is swapped in, and the mode applies to its libraries; `$ORIGIN` stays right. `<loader>` is the running loader's path: the program's `PT_INTERP`, or `/proc/self/exe` when ld.so is the program;
   - a `#!` script: the same for its interpreter (one level; `#!/usr/bin/env X` works because env itself is followed);
   - the system ld.so run as a program (as `ldd` does): this loader instead;
   - a static program: its store copy, if any;
   - set-id programs, programs with file capabilities, programs without a store copy (static or, since format 6, dynamic), and `execveat` on a descriptor: not redirected (the loader would drop privileges, cannot reopen the file, or would mix an original program with rewritten libraries, which faults since format 6). They run as they are, with a warning unless `quiet`. Until 2026-12-21 `deny` refused them with `EACCES`; the user decided that following is best effort: CFI protects the process itself, the program may run anything, and functionality comes first;
   - anything else (another interpreter, binCFI files): unchanged.
   - Safe in `vfork` and `posix_spawn` children, which share the parent's memory: no state is written and the new argument vector is on the stack (glibc gives a spawn child `argc` pointers and 32 KiB of stack beyond its needs; an `mmap`ed block would leak a page in the parent at every exec). If the redirected exec fails, the original one is made.
   - The child inherits the environment, so the modes carry over. Its store is the one the parent found its copy in, passed to its loader as `--bincfi-store DIR` (taken off the argument vector at start-up), so a child started with a cleared environment (`env -i`) still finds it (cases.md LDR-16; docs/syscalls.md §8).
3. **`/proc/self/exe`** when ld.so runs as the program (`bincfi run`, followed children): the first module ld.so opens is the program, and its path as the kernel names it (`/proc/self/fd/N`, read before a store copy is swapped in) is kept. `readlink(at)` of `/proc/self/exe`, `/proc/thread-self/exe` or `/proc/<pid>/exe` returns it, `open(at)` opens it, and `execve` of it runs it (programs that re-execute themselves). `AT_EXECFN` is not changed.
4. **Executable memory** (user 2026-12-19: in M5): `mmap`/`mprotect`/`pkey_mprotect` with `PROT_EXEC` outside the modules (JIT code) registers the range in the GTT as `K_ANON`, treated like an uninstrumented module: transfers into it are let through, and the registration is reported once per process (`warn`); since format 6 such code faults when it returns into rewritten code (JIT is not supported). `deny` refuses the call with `EACCES`, which breaks JITs (most fall back to an interpreter). libffi closures (python ctypes, GObject introspection) are not executable memory since format 6: a rewritten libffi's memory is mapped without `PROT_EXEC` as `K_FFI`, in every mode, and its trampolines are interpreted (cases.md LDR-8). A module's own pages are left alone; `munmap` removes `K_ANON` and `K_FFI` ranges. Before M5 a call into such memory was a CFI violation.
   - Since any thread can now change the GTT (before M5 only ld.so did, under its load lock), updates take a lock in the state area's last page, which stays writable while the rest is read-only. The lock word holds the owner's tid: a child forked while another thread held it finds the owner is not one of its threads (`tgkill` → `ESRCH`), takes the lock over and repairs the table (sorted, overlaps dropped; an entry being added can be lost, which makes calls into it violations, not escapes). Readers stay lock-free on the sequence count, and a reader spinning on an odd count takes over the same way. `munmap` of executable memory unmaps and removes the entry under the lock, so another thread's `mmap` reusing the range registers after the removal.
5. **Dropped:** the `rt_sigaction` item (a SIGTRAP handler for the overlay's `int3` fallbacks). binCFI installs no signal handler, so a program's own handler conflicts with nothing. Format 6 hooks `rt_sigaction` and `rt_sigreturn` for another reason: handlers are entered at their translation (cases.md LDR-6).
6. **Out of scope** (documented): forged `rt_sigreturn` frames (SROP), `io_uring`, `ptrace`, `mremap` of executable memory, raw `syscall` instructions in code binCFI did not rewrite (JIT code).
7. Tests: `tests/syscalls/` (system, popen, posix_spawn, vfork, execvp; argv0; `#!` and `env` scripts; follow off/warn; static with and without a store copy; setuid; `/proc/self/exe` by readlink, open and re-exec; a JIT in warn and deny, from 8 threads, and with forks during the updates; `ld.so.cfi STATIC`; a directly started parent); the app suite's `children` scenario (pipelines, a script, perl `system`, python `subprocess`, `env`; each chain checks it has the store mapped, so an escaped child changes the output).

### M5b: Paired calls and returns (done; `rewrite/emit.py`, `runtime/lookup.s`)
Before M5b no call binCFI executed had a matching return: direct calls pushed the original return address R with `push`/`subq` and jumped, every return called `__bincfi_ret`, which never returned to its caller, and every lookup ended in one shared `jmp *-8(%rsp)` or a `ret $128`. The return stack buffer never predicted a return, and the shared jumps mispredicted. Returns were the main C++ cost (std::map + std::string 4.3x, throw/catch 4.9x). M5b makes every call and return binCFI executes pair, without changing what the program sees on its stack.

1. **Calls**, direct and indirect: `call .Lk_S` to a per-site stub; the call pushes R', the label right after it, which is R's translation. The stub sets the original return address and transfers to the callee:
   ```
   .Lo_S:  call .Lk_S
   .Lr_S:                              # = .Lo_R (if the original has no instruction at R: jmp R)
   ...
   .Lk_S:  subq $(.Lr_S-R), (%rsp)     # non-PIE with R < 2^31: movq $R, (%rsp), which keeps the flags
           jmp  f'                     # direct call
   .Lk_S:  subq $(.Lr_S-R), (%rsp)     # indirect call `call *OP`
           pushq OP'                   # OP, +8 if %rsp-based
           call __bincfi_icall         # 8(%rsp) := the target's translation
           nopl site(%rax)             # 7 bytes; the displacement is the site, for a report
           lea  8(%rsp), %rsp
           jmp  *-8(%rsp)              # per site: its own branch-target-buffer entry
   ```
   Stubs go after the next instruction that does not fall through (`jmp`, `ret`, `hlt`, `ud2`), never between a call and its continuation. No register is touched (TLS descriptor calls `call *(%rax)` rely on every register but %rax); flags are dead at a call. An operand in the red zone bytes the call overwrites (`call *-8(%rsp)`, which the original reads before pushing) is first copied below them, where the stub reads it (cases.md RW-7).
2. **Returns:** `call __bincfi_ret; nopl site(%rax); ret [$n]`. The routine replaces R on the stack by its translation (the RET table, or the cross-module dispatcher), and the original `ret` pops it, as the return stack buffer predicted. `ret $n` stays as it is.
3. **Indirect jumps:**
   - PLT jumps (always to another function's entry): `pushq OP; call __bincfi_plt; nopl site(%rax); lea 8(%rsp),%rsp; jmp *-8(%rsp)`; the checked value is the one jumped to.
   - **Since format 6** every other indirect jump ends its routine with `ret $128` to the translation of the target it checked: `lea -128(%rsp),%rsp; pushq OP; call __bincfi_{tail,jtab,ij}; nopl site(%rax)`, and the routine, entered by that call (so the return stack buffer stays aligned), restores every register and the flags, writes the translation and returns to it, adding 128 to `%rsp`. One misprediction per jump; phase B of the side plan wins it back for jump tables. The operand is read once. What M5b first did is below.
   - Every other indirect jump (tail calls, jump tables, unlabelled): `lea -128(%rsp),%rsp; pushq OP; call __bincfi_{tail,jtab,ij}; nopl site(%rax); lea 136(%rsp),%rsp; <the original jmp>`. The routine only checks the target and preserves every register and the flags; the original jump then runs again and enters its target through the target's overlay jmp. The routine is entered by `call` because a shared routine entered by `jmp` would have to make the final transfer itself, and inside a function it cannot: an unpaired `ret $128` mispredicts and shifts the return stack buffer for the returns above it, T' kept in memory below the red zone is overwritten by a signal frame once `%rsp` is restored, and no register is free. Returning to the site keeps both the return and the per-site jump predicted. The red zone stays below the site's stack pointer, so a jump labelled a tail call that is in fact a jump inside a leaf function (live red zone) is still safe; the plan had given tail calls through memory the PLT form, which would write into that red zone. The operand is read twice: registers, jump tables and vtables cannot change in between; a pointer in writable memory changed by another thread in that window can only reach an overlay jmp, i.e. a target of some class (accepted, like the write-back window of returns).
   - Running the jump again relies on the target's overlay jmp, which only the target's module guarantees. A target in another module therefore gets `ret $128` to the translation the dispatcher returned (mispredicted; the return stack buffer stays aligned, since the routine was entered by a call): longjmp, exception landing pads and cross-module tail calls through memory (cases.md RW-8). Every target has an overlay jmp in the modules measured (libc, ld.so, libstdc++, libgcc_s, libcrypto, python3.12, perl, bash: 0 trapped, 0 inside preserved bytes). A module where some target has none is assembled with jump routines that always end in `ret $128` (`__bincfi_jump_reexec` = 0; the rewrite summary says so). Overlay chains (targets without room for a jmp, which run their original instructions in place into the next jmp) stop at `syscall`, so a jump never runs a system call without its hook (cases.md OVL-4).
4. **binCFI's own code** pairs too: every routine returns to its site; the dispatchers, the system-call hooks and the loader runtime already did. The violation report reads the site from the nop after the routine's return address.
5. **Code binCFI does not rewrite** (the vDSO, JIT memory, uninstrumented modules) returned natively to R, and the overlay jmp at R entered R'. Since format 6 the vDSO returns into a loader trampoline (cases.md LDR-5), and anything else returning natively faults (see "No executable original code").
6. **Header format 5**, store directory `f5`: copies from earlier versions are not recognised and must be rewritten (`bincfi prewarm`). Format 6 (store directory `f6`) followed with the side plan.
7. **CET shadow stack: not supported**, the SHSTK bit stays cleared (user 2026-12-20). With R' on the hardware shadow stack and R on the normal stack, libgcc 13's unwinder fails every C++ exception (`libgcc_s` 0x22bad: `rdssp; cmp (%rax,%r13,8),%rdx` → `_URC_FATAL_PHASE2_ERROR`), glibc's `setcontext`/`swapcontext` compare the two (libc 0x4aa71, 0x5827d), and native returns from code binCFI does not rewrite fault. A possible later direction: let the hardware stack hold R' and instrument the code that reads it (found through `rdssp`: libc has 15, libgcc_s 6, most of them pointer arithmetic) to translate R' back to R; calls into code binCFI does not rewrite would need the hardware stack fixed before the call (drop R' with `incssp`, call from a per-site trampoline), or WRSS. Executing calls in the original code (overlay call slots, so the hardware pushes R) was considered and dropped: back-to-back calls fight over bytes (a return address's overlay jmp overlaps the next call's slot), which forces relocated return addresses and leaves sites that cannot be placed.
8. **Tests:** shape tests (`tests/unit/test_rewrite_shapes.py`: every call followed by its continuation, a call with nothing after it, `call *(%rax)` keeping every register, a call through the red zone; since format 6, the original code unchanged and not executable); a jump into another module (`tests/e2e/test_whole_process.py`); the pairing tracer (`tests/pairing/`, `--pairing`: `tracer.c` single-steps a process and checks every `ret` goes where its `call` pushed; since format 6 a whole process shows no exception but the `ret $128` exits of checked jumps); `scripts/retbench/run.py` (C++ microbenchmarks and a python loop, original vs whole process, against a revision).
9. **Known gaps** (cases.md, "Known gaps after M5b"): the overlay gaps (targets without an entry, data inside code, the operand read twice) were closed by format 6; open are the unpredicted `ret $128` of checked jumps and the CET shadow stack.

### M5c: Software shadow stack (done 2026-12-22, replaced by M5d 2026-12-23; `rewrite/emit.py`, `runtime/lookup.s`, `runtime/ldso/rt.c` and `rt.s`, `analysis/targets.py`)
The default return check under binCFI's runtime (the loader, or a static program's embedded copy). Each thread keeps the return addresses its calls pushed; a return to a frame it tracks must go back exactly where its call came from, and goes there without a table lookup. Frames it does not track keep the RET-table check of M5b, which is also mode 0. Header format 7, store directory `f7`.

1. **The ring.** One per thread, reached only through the `%gs` base: a header page (top, mask, the top saved around a clone, the mapping and its size, the owner's tid), then 16-byte entries `{R' u64, R'−R u32, slot u32}`, where slot is the low 32 bits of the address of the return-address slot. `top` is a masked byte offset, so the ring wraps and the oldest frames fall back to the table. One entry per 16 bytes of stack (a frame that calls uses at least that), a power of two from 16 KiB to 4 GiB, sized from `RLIMIT_STACK` for every thread (cases.md SS-3); `MAP_NORESERVE`, guard pages, at a random page in [1 TiB, 126 TiB). An entry with slot 0 is empty and means "nothing below is known": popped and dropped entries are zeroed, so a walk down the ring always stops.
2. **Push**, in every call stub (M5b item 1), before the original return address is set (%rsp = F−8, R' at (%rsp)):
   ```
   .Lk_S:  cmpb $1, __bincfi_link_mode(%rip)   # mode 1: the shadow stack
           jne  .Lq_S
           call __bincfi_ss_push               # the shared push (lookup.s)
   .Lq_S:  subq $(.Lr_S-R), (%rsp)             # the stack shows R; the push reads this imm32
           jmp  f'                             # or the icall check
   ```
   `__bincfi_ss_push` spills three registers, drops the entries at or below the new slot (frames that are gone: a callee that left by a jump, or anything a return did not pop), moves `top` first and then writes `{R', R'−R, slot}`: R' from 8(%rsp), R'−R from the `subq`'s immediate, reached through its return address. The stub is 27 bytes. An inline push (126-byte stubs) was measured faster by 5–13% on whole programs and dropped for its size ("M5c performance" below). The non-PIE `movq $R,(%rsp)` form is gone; flags are dead at a call.
3. **Return check** (`__bincfi_ret`), p = the address of the return-address slot:

   | top entry | result |
   |---|---|
   | slot = p, R'−(R'−R) = (p) | pop, write R' to (p), return: the original `ret` pops it |
   | slot = p, R differs | violation: "ret (return address changed; shadow stack)" |
   | slot below p | a frame that is gone: drop it, look again |
   | slot above p, or empty | a frame the ring does not track (a signal handler's return to the restorer, a frame entered without a call): the RET table |
4. **Returns that switch stacks** (`__bincfi_ret_sw`): returns in a function that loads `%rsp` (setcontext, swapcontext, coroutine switches), reached from such a load by falling through or by direct branches (cases.md SS-1), or in code without unwind information (`analysis/targets.py` `switch_returns`; libc 32 of 6,123 returns, libstdc++ 15 of 3,903, ld.so 13 of 476). They drop a mismatching entry instead of reporting it, and a lenient return that matches no entry pushes an empty entry over the ring (cases.md SS-2): after a switch to a frame the ring does not track, no entry is known to belong to the new stack.
5. **Jumps:** `__bincfi_ij` (unlabelled jumps: longjmp, libgcc's `eh_return`, which ends in `mov %rcx,%rsp; pop %rcx; jmp *%rcx`) drops the entries below its F. A same-stack unwind keeps the frames above its landing point tracked.
6. **Threads and processes:** `clone`, `vfork` and `clone3` stay at their sites (`BINCFI_CLONE`): the site classifies the clone in RFLAGS before the system call, and the child, which inherits them, maps a new ring and sets its `%gs` base (a thread), shares its parent's ring above an empty entry (a vfork child; the parent restores its top afterwards) or takes the copied ring over (fork). `exit` unmaps the thread's ring with signals blocked. syscalls.md §5b.
7. **Modes:** one byte per link page, written by `fill_link`: 1 under binCFI's runtime, 0 for a module loaded without it (it also has no dispatchers). `arch_prctl(ARCH_SET_GS)` and loading a module that writes `%gs` (`wrgsbase`, a `%gs` load: header flag `FLAG_GS`, reported by `bincfi rewrite`) switch every module to 0, with a warning unless `quiet`; one way. Static programs carry the runtime (LDR-7), so they run in mode 1 too (the plan left them in mode 0; the shape tests run in mode 1 this way).
8. **Debug options** (internal): a loader rewritten with `bincfi rewrite <ld.so> --debug-options` (header flag `FLAG_DEBUG`) honours `BINCFI_DEBUG_RET=table|shadow` and `BINCFI_DEBUG_RING=<entries>` (small rings, to test wrapping), not under AT_SECURE, and says so on stderr. The production loader ignores both.
9. **Security.** A return address overwritten at a tracked frame is caught even when the new value is a valid return target, which the table check let through (`tests/e2e/test_shadow_stack.py`: after longjmp, siglongjmp, exceptions, vDSO calls, threads, vfork/fork/posix_spawn and deep recursion). Residual:
   - the write-back window between the check and the `ret`, as before;
   - **the ring is ordinary writable memory:** a return whose entry matches goes to the entry's R' without a table lookup, so an attacker who can find the ring and write it can send that return anywhere. Its address is only in the `%gs` base and random, but `/proc/self/maps` shows it (M7, syscalls.md §9 hole 8). A cheap fix: take R'−R from the stub's read-only `subq` (reached from R' through the `call` before it) instead of the entry, which bounds a forged entry to the RET table's targets;
   - a **stack pivot** to memory the ring has no entry for gets the table check: frames are known by address (test_stack_pivot);
   - after a context switch the frames below it are table-checked (item 4); so are frames on an alternate signal stack's other side, and, after a wrap, a thread's deepest frames;
   - slots compare by their low 32 bits: entries from another stack may be dropped or kept by chance (precision only, item 4), and an exact collision with a dead entry would be a false violation, which item 4 closes for switches;
   - `arch_prctl(ARCH_SET_GS)` turns the shadow stack off (by design in M5c; M5d refuses it);
   - tools that rewrite return addresses at run time are violations: uretprobes, gcc's split stacks (`__morestack`).
10. **Performance:** see "M5c performance" below: within about 10% of M5b + NX on whole programs, faster where returns dominate.
11. **Tests:** `tests/e2e/test_shadow_stack.py` and `shadow_stack.cc` (every shape in the three modes: shadow with the production loader, table and small rings with the debug loader; the overwritten return address after each; `ARCH_SET_GS`; a module with `wrgsbase`; the production loader ignoring the debug variables; a stack pivot); `test_rewrite_shapes` (the shape programs carry the runtime, so they all run in mode 1; SS-2's layout-independent shape; RW-7 widened); `test_targets::test_switch_returns` (SS-1). The pairing tracer passes as before.
12. **Changed from the plan** (2026-12-20): thread rings are sized from `RLIMIT_STACK`, not `clone3`'s `stack_size`, which the child cannot read safely (SS-3); switches hide the ring (SS-2); static programs run in mode 1 (item 7); RW-7 parks red-zone pointers at F-48 (the push spills down to F-40); per-thread high-water marks and wrap counts under `BINCFI_LOG` were not built (the small-ring test checks wrapping); table mode runs on every push in `test_shadow_stack`, not as a weekly full-suite run (mode 0 is M5b's table check unchanged, and the debug loader's banner would need filtering in every suite); the push is the shared routine, as the plan expected (an inline push was measured and dropped for its size, below).

**M5c performance** (2026-12-22; `scripts/retbench/run.py --base origin/main --macro --runs 5`, with both push variants while the inline push still existed: median of 5 runs, whole process under the rewritten loader in deny mode, i7-13650HX, WSL2). Times in seconds, ratio to the original in brackets. "M5b + NX" is main before M5c (`ec21db8`); "table" is M5c's code with returns checked by table only (debug loader, `BINCFI_DEBUG_RET=table`).

| workload | original | M5b + NX | shadow, inline push (dropped) | shadow, push routine | table |
|---|---|---|---|---|---|
| direct_calls (140M call/return pairs) | 0.122 | 0.382 (3.1) | 0.455 (3.7) | 0.645 (5.3) | 0.469 (3.8) |
| virtual_calls | 0.019 | 0.061 (3.2) | 0.073 (3.8) | 0.082 (4.2) | 0.063 (3.3) |
| std_function | 0.026 | 0.091 (3.6) | 0.091 (3.6) | 0.105 (4.1) | 0.095 (3.7) |
| ostringstream | 0.090 | 0.394 (4.4) | 0.333 (3.7) | 0.378 (4.2) | 0.401 (4.4) |
| istringstream | 0.062 | 0.264 (4.3) | 0.228 (3.7) | 0.258 (4.2) | 0.278 (4.5) |
| sort_comparator | 0.172 | 0.170 (1.0) | 0.171 (1.0) | 0.170 (1.0) | 0.168 (1.0) |
| map_string | 0.111 | 0.418 (3.8) | 0.260 (2.3) | 0.280 (2.5) | 0.383 (3.5) |
| throw_catch | 0.088 | 0.487 (5.6) | 0.473 (5.4) | 0.480 (5.5) | 0.496 (5.7) |
| vdso_time | 0.003 | 0.108 (33.7) | 0.066 (20.6) | 0.070 (21.9) | 0.110 (34.4) |
| python_loop | 0.142 | 0.742 (5.2) | 0.797 (5.6) | 0.839 (5.9) | 0.739 (5.2) |
| python_mix (json, re, classes) | 0.798 | 3.552 (4.4) | 3.521 (4.4) | 3.725 (4.7) | 3.682 (4.6) |
| perl_mix (hashes, regexes, subs) | 0.232 | 0.706 (3.0) | 0.692 (3.0) | 0.744 (3.2) | 0.744 (3.2) |
| bash_loop | 0.440 | 2.088 (4.7) | 1.673 (3.8) | 1.774 (4.0) | 2.095 (4.8) |
| sqlite (600k inserts, index, aggregates) | 0.425 | 1.935 (4.5) | 1.864 (4.4) | 2.013 (4.7) | 2.012 (4.7) |
| sort, 1M lines | 0.347 | 1.192 (3.4) | 0.872 (2.5) | 1.008 (2.9) | 1.128 (3.3) |
| xz -1 | 0.338 | 0.662 (2.0) | 0.630 (1.9) | 0.636 (1.9) | 0.665 (2.0) |
| gzip -6 | 0.511 | 0.595 (1.2) | 0.628 (1.2) | 0.653 (1.3) | 0.610 (1.2) |
| openssl sha512 | 0.232 | 0.239 (1.0) | 0.235 (1.0) | 0.238 (1.0) | 0.237 (1.0) |

Translated code and tables (bytes; the original code is unchanged and not counted):

| module (call sites) | M5b + NX | inline push (dropped) | push routine |
|---|---|---|---|
| libc (13,974) | 2,556,672 | 4,270,656 (+67%) | 2,767,936 (+8%) |
| libstdc++ (20,046) | 2,415,936 | 4,997,504 (+107%) | 2,731,904 (+13%) |
| python3.12 (54,931) | 5,245,760 | 11,883,648 (+127%) | 6,056,704 (+15%) |

- **On whole programs the shadow stack (push routine) is within about 10% of M5b + NX** (python 4.4x → 4.7x, perl 3.0x → 3.2x, sqlite 4.5x → 4.7x, gzip 1.2x → 1.3x, xz and openssl equal), and faster where returns dominate: bash 4.7x → 4.0x, sort 3.4x → 2.9x, map_string 3.8x → 2.5x, the stream sections 4.4x → 4.2x, `time()` 33.7x → 21.9x (the trampoline's return is now a ring match). A tracked return compares a slot and an address instead of probing the RET table.
- **It costs on the smallest calls:** direct_calls 2.7 → 4.6 ns per call/return pair (original 0.9 ns), virtual calls and the python loop 13–31%, where the RET probe hits in L1 and every call now also runs the push routine.
- **The inline push, dropped:** faster or equal on every workload, 5–13% on the call-heavy whole programs (python 3.73 → 3.52 s, sqlite 2.01 → 1.86 s, sort 1.01 → 0.87 s) and 29% on direct_calls. It inlines the routine's work in every stub, with R' and R'−R as constants instead of loads, but makes the translated code 54–96% larger than the routine (126-byte against 27-byte stubs; libc 4.3 MB against 2.8 MB, python3.12 11.9 MB against 6.1 MB). Not worth it (2026-12-22); M5d's push does less work.
- **Table mode** (M5c's code, no ring) is M5b + NX within noise but on direct_calls (3.8x against 3.1x): the stub's mode test.
- **What is left is mostly indirect transfers and the unwinder:** throw_catch 5.4x, the interpreters 4–5.6x, sqlite 4.4x (indirect calls through the CALL table, `ret $128` exits of checked jumps; phase B of the side plan and the read-only call memo are the next steps).

### M5d: A software shadow stack that works like CET's (done 2026-12-24; `analysis/anchors.py`, `rewrite/emit.py`, `runtime/lookup.s`, `runtime/ldso/rt.c` and `rt.s`)
Replaces M5c's ring. Returns are strict: every call pushes an entry, a return must match the top one, and no return falls back to the RET table. Entries pair by order, as in CET, not by stack slot. What moves frames without returning through them (longjmp, contexts, vfork, signals, C++ unwinding) is followed by binCFI's own versions of glibc's, libgcc's and the kernel's CET logic, attached at the anchors P1 to P12 (docs/compat.md); glibc's own CET code stays in the copies untouched and runs only under hardware CET. Header format 9, store directory `f9`.

1. **Shadow memory, as CET's.** Each thread has a header page at its `%gs` base and a region: 8-byte entries R (the original return addresses), growing down from the region's end, with a twin region at a per-region distance (TWIN, in the header) holding R', the translation the return goes to. The header:

   | offset | field |
   |---|---|
   | 0 | SSP, the top entry |
   | 8 | TWIN, from an entry to its R' |
   | 16 | PEND, the pending switch: a jmp_buf \| 1, a ucontext \| 2 (setcontext) or \| 3 (swapcontext) |
   | 24 | SAVED, the parent's SSP around a clone |
   | 32, 40 | LO, HI: the current region |
   | 48, 56, 64 | the owner's tid; the thread's own mapping and its size |
   | 72 | MASK, the parent's signal mask while it creates a thread (cases.md SS-11) |
   | 80 | makecontext's ucontext, between its entry and its exits |

   A thread's mapping is [guard][shadow S][header][guard][twin S] (four mappings in the kernel's count), a makecontext context's [guard][shadow S][guard][twin S], each at a random page in [1 TiB, 126 TiB), `MAP_NORESERVE`. The region's last slot holds 0, which no return address matches: a return on an empty shadow stack is a violation, not a fault. Sizes, as the kernel sizes CET shadow stacks but at most 2 GiB (with the twin, as much address space as CET's 4 GiB; cases.md SS-13): the main thread's region as `RLIMIT_STACK`; a thread's as its `clone3` `stack_size`, which the parent leaves below the thread's first stack pointer, else (`clone`) as `RLIMIT_STACK`; a context's region as its stack (`uc_stack.ss_size`; glibc's CET makecontext takes 1/32 of it, but a call takes at least 8 bytes of stack and one 8-byte entry, so ours cannot overflow before the stack). An overflow meets a guard page (SIGSEGV), as on CET. A registry (a mapping of its own, its address in the loader's read-only state) lists every region {lo, hi, twin, key}, sorted, for switches between regions; it has its own lock and sequence count (forks mid-update repair it, as the module list).
2. **Push**, in every call stub (18 bytes, against M5c's 27):
   ```
   .Lk_S:  call __bincfi_ss_push          # SSP -= 8 first, then [SSP+TWIN] = R' (from 8(%rsp)), [SSP] = R
           subq $(.Lr_S-R), (%rsp)        # the stack shows R; the push reads R'-R from this imm32
           jmp  f'                        # or the icall check
   ```
   SSP moves first, so a signal during the push writes its own entries below. The link-page mode byte and its test are gone: every module runs under binCFI's runtime (format 6).
3. **Return** (`__bincfi_ret`): if [SSP] = R (at 8(%rsp)), write [SSP+TWIN] into the slot, SSP += 8, and the original `ret` pops R'; otherwise a violation, "ret (return address changed; shadow stack)". Two variants, chosen by `analysis/anchors.py`:
   - `__bincfi_ret_ctx`, glibc's context returns (P5: setcontext's and swapcontext's `push %rcx; … ret`, both the CET and the non-CET path): make the pending switch, then a matched return if the top entry is the pushed RIP (a context swapcontext saved), else a jump checked by the forward policy (a context getcontext saved, whose entry its return popped: glibc's `jmp *%r10`);
   - `__bincfi_ret_jump`, any other `ret` whose return address the same function pushed in the same basic block (`push; ret` used as a jump), and libgcc's `eh_return` exit in its `ret` form: CALL table, then RET table, as an unlabelled jump. Sound: it is a jump. libc 2.39 has none outside setcontext/swapcontext.
4. **Where binCFI follows CET's software** (anchors, `analysis/anchors.py`; each anchor found or reported "not followed" in the rewrite summary):

   | CET (glibc, libgcc, kernel) | binCFI |
   |---|---|
   | setjmp: `rdssp; mov %rax,0x58(%rdi)` (P1) | at every exit of a function with P8's setjmp signature (rdi never written): jmp_buf+0x60 = SSP. Not CET's +0x58: ld.so's and static libc's longjmp run their CET code, unguarded, whenever +0x58 is not 0 (cases.md SS-4); +0x60 is free in a jmp_buf and in a cancellation buffer |
   | longjmp: incssp to the saved SSP, or rstorssp through a restore token (P2) | the exported entries record PEND = jmp_buf \| 1; the final jump of every P8 longjmp (`__longjmp`, `____longjmp_chk`, `__longjmp_cancel`, ld.so's) commits: SSP = saved + 8 inline when it is on the current region above SSP, else rt.c's region switch |
   | getcontext: `__ssp` = {SSP + 8, the shadow stack's base} (P4) | the same, at its entry |
   | setcontext, swapcontext: the switch, then `push; ret` or `jmp *%r10` (P5) | the entry records PEND (swapcontext first saves oucp: `__ssp[0]` = SSP, its own entry kept, which the return into it later pops); the context return commits (item 3) |
   | makecontext: `map_shadow_stack` with a token, `__push___start_context` (P6) | at its exits: a region for the context's stack (reused when the same stack is made a context again, as coroutine pools do), with the entry of the return to `__start_context` (R from the context's stack, R' its translation) and a restore token under it; `__ssp` = {that position, base, size}. A munmap of the stack frees the region |
   | vfork: the child does not pop the shared shadow stack (P7) | the child gets a copy of the top entry, which its return from vfork pops; the parent's SSP is restored after the call (BINCFI_CLONE). A child that returns past the vfork caller fails, as glibc intends |
   | libgcc's unwinder: count the frames, incssp before `eh_return`'s jump (P9) | right after libgcc's `mov REG,%rsp`: pop the entries up to the first whose return address is a call site the LSDA maps to the landing pad at the new %rsp (a per-module landing-pad table, header field 136), signal frames' words included; none: nothing popped, reported, and the landing frame's next return fails |
   | the kernel's signal frame: a token, restored by sigreturn (P11) | the signal trampoline pushes a token (old SSP \| bit 63; its twin keeps the RIP the handler is shown), the pending switch (bit 63; cleared for the handler; its twin keeps SAVED, cases.md SS-12) and the restorer's entry (R the restorer, R' its translation from the RET table; none: "signal restorer" violation). `rt_sigreturn` checks the token, restores SSP, PEND and SAVED |
   | a thread gets a new shadow stack; exit frees it | `BINCFI_CLONE`'s child installs a header and region (cases.md SS-3), taking no signal until then: the parent blocks every signal around `clone`, and the child gets the mask back from the word below its first stack pointer (SS-11); `exit` (60) releases them with signals blocked; a fork child takes the copy over |
   | rstorssp / saveprevssp between shadow stacks | rt.c `ss_switch`: a target on another region (the registry) needs the nearest restore token at or below it, which is consumed; a restore token is left where the old region was left; the header changes with signals blocked. A target on the current region pops up to it. Anything else (no token, no region, below SSP) changes nothing: the returns that follow fail |
   | a coroutine library's own switch with a shadow stack per context (boost.context's `jump_fcontext` built with CET: `rdssp`, `rstorssp`, `saveprevssp`, `incssp` before its `jmp *%r8`) | D7's followed switches (item 7): before the `%rsp` load, rt.c `ss_stack` leaves the region with a restore token and records {the stack pointer left, SSP}; a region that recorded the stack pointer loaded is resumed through its token, any other stack pointer gets an empty region (keyed by it, reused, freed by a munmap of its stack). The resume's jump to the return address on top of the shadow stack pops it (lookup.s `BINCFI_TOP` in `__bincfi_ij`), where CET's `incssp` pops it unchecked |
5. **Signal returns (SROP).** `rt_sigreturn` resumes the RIP the handler was shown (a generic-hook site: its translation); a changed RIP resumes at the translation of a CALL or RET target, and is a violation anywhere else: another original address, a translated address the kernel did not save, an address outside every module's code such as the vDSO's `syscall`s (cases.md LDR-28). A handler that skips an instruction on the translated RIP (`RIP += 2`) is refused (usage.md, limitations).
6. **P3: binCFI's context fields.** CET's `__ssp` exists only in a `ucontext_t` compiled against glibc 2.28 or later headers, which a program does not always show (cases.md SS-10). binCFI keeps its {SSP, base, size} at +0x378, +0x380, +0x388 instead: the last 48 bytes of `__fpregs_mem` (bytes 464–511 of the FXSAVE layout, left to software by the processor, never written by glibc's getcontext and swapcontext, which store `fnstenv` and `mxcsr` only), present in every glibc's `ucontext_t`. In item 4's binCFI column, `__ssp` means these fields.
7. **Stack switches (D7).** A `%rsp` load whose value did not come from `%rsp` in the same function (frame-pointer restores, VLAs and saved slots are recognised) and is no anchor is one of three (cases.md SS-14): one from which the function reaches a restore (a call made on another stack and back, Rust's psm) needs nothing, its calls and returns nest; a coroutine switch, which loads a stack pointer the caller passed (an argument register, or memory through one, unwritten from the function's entry, which it reaches straight-line) and then leaves straight-line without a call (boost.context's `jump_fcontext`, PHP's fibers), is followed (item 4's last row; `stack_switch` in the rewrite summary); any other is reported at rewrite time ("N stack switches binCFI does not follow"), and if it runs, its return is a violation. The shape decides what is hooked, not the restore analysis, which misses restores read through another base (OpenSSL's SHA-512 code) or behind a jump table (libffi's `ffi_call_unix64`), where a hook would break every return. Code outside every FDE and symbol range is searched by stretches between ranges (stripped hand-written assembly). Host libc, ld.so, libgcc_s, libstdc++ and python3.12 have none. `arch_prctl(ARCH_SET_GS)` is refused with `EPERM` and a warning; a module that writes `%gs` (`wrgsbase`, a `%gs` load) is refused at rewrite time.
8. **Debug options** (internal): a loader rewritten with `--debug-options` honours `BINCFI_DEBUG_SS=1` (not under AT_SECURE): it reports every switch it does not follow (a longjmp or context switch to no region or no token, makecontext without a translation, an `eh_return` with no entry for its landing pad). `BINCFI_DEBUG_RET` and `BINCFI_DEBUG_RING` are gone with table mode and the ring.
9. **Security.** Every return is checked against the entry its call pushed; a return address overwritten with any other value, a valid return target included, is a violation in every frame (after longjmp, contexts, signals, exceptions, threads, vfork, a stack pivot). Residual:
   - the shadow stack is ordinary writable memory: its address is only in `%gs` bases and the registry, at random, but `/proc/self/maps` shows it (M7). A forged entry sends its return to the twin's R'; R' is not checked against R (CET's entries cannot be written at all);
   - the check and the `ret` are two steps: another thread can change the return address in between (the write-back window);
   - binCFI's own routines and the vDSO trampolines return natively;
   - tools that rewrite return addresses at run time are violations (uretprobes, gcc's split stacks).
10. **Known limitations** (usage.md): a nested vfork in a vfork child (the inner one saves over the outer's SAVED); a signal to a thread made without a stack of its own (`CLONE_VM` with stack 0, which no working program uses), before its install, runs on the parent's header (SS-11); a thread made by `clone` (glibc before 2.34) whose stack is larger than `RLIMIT_STACK`, or any stack larger than 2 GiB, can overflow its shadow stack first (more than `RLIMIT_STACK`/8, or 256M, nested calls); under `ulimit -s unlimited` each such `clone` thread reserves 4 GiB of address space, as under CET (SS-13); region switches cost two `rt_sigprocmask` calls.
11. **Not done, deferred:** D6 (vDSO checks inline in each module: a performance item, no PMU here to profile it); D8 (hardware CET on: copies carry no SHSTK marker, so glibc never turns hardware CET on in a binCFI process and the software shadow stack is the one in use; coexistence needs a CET machine); nongnu libunwind's resume (D1 notes; admitted and failing closed until a test resumes through it).
12. **Changed from the plan:** binCFI's saved SSP is at jmp_buf+0x60, not CET's +0x58 (SS-4), and P1 hooks setjmp's exits, not its entry; binCFI's context fields are in `__fpregs_mem`'s software bytes, not CET's `__ssp`, so no P3 gate is needed (SS-10); a function that pops its return address and pushes it back (`pop %rdi; ... push %rdi; ret`, glibc 2.28–2.33's vfork) returns, it does not jump (SS-9); P12 is handled by validation (a saved value that is no shadow stack address is no switch), not by hooking names; regions are at most 2 GiB, not CET's 4 GiB, so that with their twins they reserve no more address space than CET's (SS-13), and a thread takes no signal before it has them: its parent blocks every signal around `clone` (SS-11); context regions are sized as their stack, not 1/32 of it; the P9 shape fallback for modules without symbols keys on functions whose FDE saves %rax and %rdx (the exception data registers every `__builtin_eh_return` function saves), not on `mov REG,%rsp; ret` alone, which a coroutine switch also has; `--debug-options` is kept, for `BINCFI_DEBUG_SS`.
13. **Tests:** `tests/e2e/test_shadow_stack.py` and `shadow_stack.cc`: every section (longjmp, siglongjmp, throws, the vDSO, setcontext, swapcontext and a coroutine pool, signals on both stacks, threads, vfork/fork/posix_spawn, deep recursion, a longjmp from a coroutine to the main stack, a coroutine resumed by four threads in turn, P9's shapes (a catch in a recursive function, a `backtrace()` buffer between throw and catch, cleanups), C++ cancellation) as the original with no event under the debug loader, and the overwritten return address a violation after each; a stack pivot; `ARCH_SET_GS`; a `%gs` writer refused; C cancellation with cleanup buffers (P12); a signal to a new thread before it runs (SS-11); a vfork in a handler run at vfork's return (SS-12); 20,000 timer signals whose handler runs on an alternate stack, during short calls (M5c's ring failed it whenever ASLR ranked the alternate stack above the thread stack); 16 threads under `ulimit -s unlimited` and a 7 GiB address-space limit (SS-13); coroutines switched as boost.context switches them, a forged context, one forged on a stack another thread runs on, the mappings 64 suspended coroutines add, and the same under `ulimit -s unlimited` (SS-14). `test_rewrite_shapes::test_unfollowed_stack_switch_fails_closed` (D7), `test_return_address_popped_and_pushed_back_is_a_return` (SS-9); `test_anchors` (SS-7, SS-8, SS-14); `test_kernel_interfaces` (the RIP skip refused, the forged restorer at delivery). Every suite on all 29 roots (docs/compat.md, Results).

**M5d performance** (2026-12-24; `scripts/retbench/run.py --base origin/main --macro --runs 5`: median of 5 runs, whole process under the rewritten loader in deny mode, i7-13650HX, WSL2, the machine otherwise idle). Times in seconds, ratio to the original in brackets. "M5c" is main (`decf00d`, release v0.2.0): the M5c ring with the push routine.

| workload | original | M5c | M5d |
|---|---|---|---|
| direct_calls (140M call/return pairs) | 0.119 | 0.664 (5.6) | 0.558 (4.7) |
| virtual_calls | 0.019 | 0.091 (4.7) | 0.082 (4.2) |
| std_function | 0.025 | 0.119 (4.7) | 0.092 (3.7) |
| ostringstream | 0.089 | 0.391 (4.4) | 0.359 (4.0) |
| istringstream | 0.061 | 0.269 (4.4) | 0.239 (3.9) |
| sort_comparator | 0.169 | 0.169 (1.0) | 0.173 (1.0) |
| map_string | 0.113 | 0.315 (2.8) | 0.292 (2.6) |
| throw_catch | 0.090 | 0.493 (5.5) | 0.477 (5.3) |
| vdso_time | 0.003 | 0.088 (26.5) | 0.075 (22.8) |
| python_loop | 0.157 | 0.848 (5.4) | 0.782 (5.0) |
| python_mix (json, re, classes) | 0.793 | 3.864 (4.9) | 3.518 (4.4) |
| perl_mix (hashes, regexes, subs) | 0.235 | 0.757 (3.2) | 0.684 (2.9) |
| bash_loop | 0.436 | 1.921 (4.4) | 1.756 (4.0) |
| sqlite (600k inserts, index, aggregates) | 0.428 | 2.099 (4.9) | 1.906 (4.5) |
| sort, 1M lines | 0.341 | 1.076 (3.2) | 1.011 (3.0) |
| xz -1 | 0.347 | 0.665 (1.9) | 0.649 (1.9) |
| gzip -6 | 0.511 | 0.655 (1.3) | 0.623 (1.2) |
| openssl sha512 | 0.232 | 0.242 (1.0) | 0.242 (1.0) |

M5d is faster than M5c on every workload that makes calls, by 3–10% on whole programs and 16% on direct calls, though it checks every return exactly where M5c fell back to the RET table. The push no longer scans for dead entries (M5c dropped entries at or below the new slot) and writes two words instead of three; the return compares one entry instead of a slot and a value. The call stub is 18 bytes, against 27. What remains is the same as after M5c: indirect transfers, the unwinder (throw_catch 5.3x) and the vDSO path (D6). This run's absolute times differ from M5c's table above by a few percent (another day, another machine state), so compare within a table.

### JIT engines (v1, 2026-12-24; header format 10, 11 since the code moved into `jit/` on 2026-12-25: `src/bincfi/jit/`, `runtime/jit.s`, `runtime/ldso/jit.c`)
Until now every request for executable memory outside the modules was refused in deny mode (M5): an engine fell back to its interpreter (PHP's `preg_*`, 6–7 times slower) or failed (HAProxy's regexes, `python3 -X perf`). v1 lets two engines make JIT code, in the programs the deployer opts in, and nowhere else. JIT code is native and unchecked; binCFI checks how control enters it and how it leaves. The engines left for later (opcache, V8, HotSpot, LuaJIT, LLVM) have large inherent target sets (VM handlers, builtins) and are decided together.

1. **Which modules are engines.** A name list in `jit/catalog.py` (reviewed code) names libraries by `DT_SONAME` and programs by file name: `libpcre2-(8|16|32).so.0`; `libpython3.1[2-9].so.1.0` and `python3.1[2-9]`, a program only when it does not load that library (Fedora's and RHEL's python3.12 is a launcher; cases.md JIT-5). Sonames, not package names: they come from upstream and are the same on every distribution. The rewriter then verifies the engine's facts on the binary, and a listed module that fails is rewritten strictly, with the reason in its summary:
   - **pcre2:** exports `pcre2_jit_compile_W` and `pcre2_jit_match_W`, whose call into JIT code is an indirect call; the allocation sites are its one `mmap(RWX)` and at most one `mprotect(RWX)` in the same function (10.34 to 10.39, JIT-3); the allowed set A is the module's address-taken functions (the code pointers it materializes itself, by a relocation or an instruction, that start an FDE: sljit embeds only function addresses; not the loader's entry points, JIT-6), 10 in Ubuntu's builds, 22 to 25 in the others.
   - **cpython-perf:** exports `_Py_trampoline_func_start`, `_Py_trampoline_func_end` and `_PyEval_EvalFrameDefault`; the allocation site is the `mprotect(R|X)` in the function that copies the trampoline from `_Py_trampoline_func_start` (JIT-4); A = {`_PyEval_EvalFrameDefault`}, since the trampoline only calls the evaluator it is passed, that constant.

   A JIT can reach only addresses its engine materializes (constants its compiler embeds, pointers it is passed), so A is enumerated statically, with no profile; profiles only validated it (the observed targets are all in A). Every module is also scanned for requests of executable memory (calls to `mmap`, `mmap64`, `mprotect` and `pkey_mprotect` through the PLT or the GOT, raw `syscall`s 9, 10 and 329), for a summary line only. The 29 roots: every PCRE2 (10.32 and later) and every libpython 3.12 to 3.15 verifies, and so do Debian's and Ubuntu's python3.12 to 3.14 programs.
2. **Entries: the only change to original code** (user, 2026-12-24: only in JIT engine modules, in their copies). Over each member T of A the copy gets `jmp G_T` (`e9 rel32`), if T starts an FDE, its first 5 bytes are reachable decoded instructions inside it, nothing lands in T+1..T+4 (no target of any class, no direct branch: JIT-1), no data pointer points there and no instruction reads them (a RIP-relative operand other than a `lea` of T). A target that fails gets no entry, and the engine is unsupported in that module. No other byte changes and nothing is filled with `int3`: data may live in code pages, which a wrong disassembly must never destroy. The gate stub, in the binCFI segment: `G_T: call __bincfi_jit_gate; nopl T; jmp T'`. Header fields (format 11): 144 the engine's id, 148 the program's opt-in word, 152/156 the module's JIT record (jit/emit.py): its flags (bit 0: the engine may map memory writable and executable at once: PCRE2; CPython is W^X), the allocation sites (return addresses) and the entries {T, G_T}. Format 10 had the tables in the header and the flag in its flags (128).
3. **The program's opt-in, set at deploy time** (user, 2026-12-24: no launch parameter, no environment variable). `bincfi jit enable PROGRAM [ENGINE...]` writes a record, `<store>/jit/<program path>`, keyed by path so that an upgrade and the re-prewarm after it keep it, and sets the opt-in word in the header of the program's store copy, by rename. `store put` and `bincfi rewrite -o` apply the record whenever they rewrite the program; `disable` and `status` complete the command. The original ELF never changes. `prewarm` and `audit` print a note for programs known to need an engine (HAProxy, PHP, python3: a table of notes, which never enables anything). Programs that fall back to PCRE2's interpreter (grep -P, git grep -P, GLib) need nothing.
4. **Run time, only in a process whose program enables the engine.** rt.c reads the opt-in word from the main program's header (the store copy `rt_openat` swaps in, or the copy the kernel mapped). Every other process is strict exactly as before, with the same copies.
   - **Pages opened:** when an engine module's last segment, which holds its header and tables, is mapped (JIT-2), the pages holding its entries become R|X, never writable. In other processes they stay non-executable and the entries are inert: libpcre2's copy is also loaded by grep, git and GLib's programs.
   - **Zones:** an `mmap` or `mprotect` with PROT_EXEC creates a zone (a GTT entry of kind `K_JIT` with the engine's id) only if the first shadow-stack entry outside the module that made the system call (libc) is the return address of one of an enabled engine module's allocation sites; PROT_WRITE only with flag 128. The zone is made and registered under the update lock. An engine's zones merge; `munmap` trims or splits them; with the GTT full the request gets `ENOMEM` and a message. Any other request is refused as before, so only an engine's own allocator makes JIT memory, and only in the program it is enabled for.
   - **Static → JIT:** an indirect call or tail call in an engine module goes through a link slot of its own, `__bincfi_link_jcall` (the dispatcher's class `CLS_JCALL`). A target in a zone of the caller's engine comes back marked; the routine writes R' (the top entry's twin) into the frame's return slot, pops the entry and lets the site go to the zone natively. JIT code returns with a plain `ret`, to the translation the return stack buffer predicted. The same transfer from any other module, or into another engine's zone, is a violation as before.
   - **JIT → static:** JIT code calls T, whose entry jumps to G_T. The gate accepts the return address R if it lies in a zone of this module's engine (a per-thread cache at `%gs` 88/96/104, filled by jit.c on a miss) or in the module's translated code (a tail jump from a frame whose slot holds R'). It pushes the entry {R, R}, so T' returns to R through `__bincfi_ret`. Anything else is a violation, "JIT call (return address outside its engine's JIT code)". JIT code that reaches any other original address faults: its page is not executable.
   - **Signals:** an interrupted RIP in JIT code resumes unchanged; a handler that changes it to a zone address is a violation, "rt_sigreturn into JIT code" (no v1 engine does it; V8 and HotSpot will need it).
5. **Security in an opted-in process** (usage.md, limitations). JIT code is native: its own indirect transfers and system calls are unchecked, and a corrupted pointer it loads can reach any translated address, executable by design; the shadow stack catches such a call at its first return. The opened pages are whole pages (4 for PCRE2 on the host, 1 for CPython): JIT code that jumps to an address there other than an entry runs original code natively. The gate's zone cache can outlive an unmapped zone: only JIT code calls an entry (translated code calls T'), so the cache can accept a wrong R only if another engine's zone now lies there, which takes two engines enabled in one process and the address reused (jit.c `jit_gate_miss`). Outside opted-in processes nothing changes.
6. **Measured** (2026-12-24, host, whole process, deny mode). A call from static code into JIT code that calls two static helpers: 5.3 ns natively, 49 ns. PHP `preg_match` 200,000 times: 0.015 s natively with JIT, 0.085 s protected with JIT, 0.28 s protected without (the interpreter PHP fell back to before). `python3.12 -X perf` fib(25): 0.009 s natively, 0.058 s protected (0.034 s without `-X perf`: the trampoline makes every Python call a C call, each with binCFI's costs). A per-thread cache for static → JIT saved 17 ns a call in the first case and nothing measurable in Python; to stay safe after an `munmap` (a library's translated code can be mapped where a zone was) it needs a zone generation that every module can read. Not done.
7. **Not supported:** CPython's `-X perf_jit` and experimental JIT (their R|X requests stay denied); opcache, V8, HotSpot, LuaJIT and LLVM (above): their requests are refused as before. V8 fails even without its JIT (`node --jitless`): its builtins are static code in libnode's text, one blob with no FDE and no symbol, reached at addresses V8 computes, so binCFI finds none of their entry points. `jit/engines/v8.py` finds that blob through V8's exported accessors and reports it in `bincfi analyze` and the rewrite summary (cases.md JIT-7); the rewrite is unchanged.
8. **Tests:** `tests/unit/test_jit.py` (identification on assembled shapes and on the system's PCRE2 and CPython; the copy differs from the original only at the entries; a strict copy at none), `tests/e2e/test_jit.py` (stand-ins of both engines, whole process: nested JIT → static → JIT, longjmp out of JIT code, signals, threads, fork, unmapped zones, the GTT bound, the program started by the kernel and by the loader, a program that is an engine itself; not opted in: no JIT memory; JIT memory from another site of the engine module or from a module of no engine; violations: a direct call into JIT code, a forged return address, `rt_sigreturn` into a zone, a closed page), `tests/e2e/test_jit_system.py` (the system's own engines, opted in and not: PCRE2's 8-, 16- and 32-bit libraries through `jit_pcre2.c`, whose cases reach every member of A that JIT code calls (callouts, `\X`, script runs, `(*SKIP:NAME)`, the JIT stack growing), each matched by the JIT and the interpreter, with threads, signals, fork and code freed; `grep -P`; CPython's trampolines in `python3.1x` and in an embedder of `libpython3.1x.so`, turned on by `-X perf`, `PYTHONPERFSUPPORT` and at run time, also with the program started by the kernel), `test_deploy::test_jit_commands`, `test_jit_notes`; `tests/unit/test_jit_separation.py` (no engine named outside the JIT package); the app suite's `python3 -X perf`. By hand: HAProxy (eval C03) and PHP `preg_*` (C04) opted in; PCRE2 10.42's test data (`pcre2test`, 8-, 16- and 32-bit, with and without `-jit`): the same output with and without binCFI; `python3.13` and `3.14 -X perf` and PCRE2 10.39 inside their roots.
9. **Code layout: JIT code apart from the general code** (user, 2026-12-25: "your special handling code should also be separate with the regular general handling code"). Everything about JIT engines is in the package `src/bincfi/jit/` and in the runtime's `jit.s` and `ldso/jit.c`; the general CFI code holds no engine's name or fact, and `tests/unit/test_jit_separation.py` checks it.
   - `jit/core.py`: the mechanism every engine shares (requests of executable memory, the allowed set's checks, the entries); `jit/catalog.py`: the name list; `jit/engines/<engine>.py`: each engine's facts and special cases, each citing its cases.md entry (pcre2, cpython, v8); `jit/emit.py`: the header's JIT fields, the gate stubs and the JIT record; `jit/optin.py`: the opt-in records and the notes; `jit/cli.py`: `bincfi jit`.
   - The rest of binCFI calls only `jit.plan` and `jit.patch` (rewrite/rewriter.py), `jit.emit` (rewrite/emit.py), `jit.report_json`/`report_lines` (analysis/report.py), `jit.optin` (store.py, cli.py) and `jit.cli.add_parser` (cli.py).
   - Run time: `runtime/jit.s` (the gate, the zone conversion) is assembled into engine modules' copies only, before `lookup.s`, which names its macros only under `.if __bincfi_jit_engine`. rt.c includes `ldso/jit.c` at its end and calls it at six points: an engine module mapped (`jit_open`), a request of executable memory (`jit_exec_request`), a lookup in a zone (`jit_dispatch`), the gate's slow check (`jit_gate_miss`), an unmapped part of a zone (`zone_cut`), a resume into a zone (`jit_sigreturn`).

### JIT engines v2: PHP 8's opcache JIT (2026-12-25; jit/engines/opcache.py, runtime/jit.s, runtime/ldso/jit.c)
The user's goal: PHP 8 with its JIT fully supported, special cases documented. Measured first, on 16 distribution roots (PHP 8.0.30 to 8.6.1, glibc 2.28 to 2.44): every request of executable memory comes from a site binCFI finds statically (a seccomp trap logged every PROT_EXEC request and its caller); every static code address in the code opcache's JIT generated for php-src's whole test suite (7 versions, function and tracing JIT: 5.2 million units, 168 million instructions) is in the allowed set below; no JIT code refers to libc or any module outside PHP; no signal handler moves RIP into JIT code.

1. **One engine, many modules (C1).** The opcache engine (id 3) is the program (php, php-cgi, php-fpm, phpdbg, libphp*.so, with `execute_ex`), opcache.so (up to 8.4; built into the program from 8.5) and every extension module, found by the extension ABI (cases.md JIT-14). They share the engine id: an engine module's indirect transfers may enter the engine's zones, and a gate accepts a return address in any of the engine's zones or in any of its modules' translated code.
2. **Allocation sites:** every request of executable memory in the engine's modules that is a call (JIT-13); RWX allowed (ZTS builds, `opcache.jit_debug`).
3. **The allowed set A:** per module, the functions it takes the address of, its exported functions (any other module of the engine, a third-party extension included, can read their addresses from a GOT slot), and the code-pointer labels inside its functions (the VM's handlers and halt label; user's option (c)). php8.3 on Ubuntu 24.04: 6,559 entries (5,554 functions, 1,005 labels) on 590 of its 821 text pages; opcache.so 244 on 45 pages.
4. **The entry rule, refined (C10; jit/core.py `plan_entries`):** known bytes (code of the FDE, or alignment padding after it: JIT-8), no other entry in T+1..T+4 (direct targets and other classes there do not matter: JIT-9), no relocated pointer or RIP-relative read into the bytes (in PIC, unrelocated words are numbers: JIT-10), forwarding of a 2-byte `jmp` (JIT-11). A label that cannot get an entry is reported and gets none; a function that cannot still makes the module no engine module (JIT-12). Over the 16 roots' 123,163 targets, v1's rule refused 216; this one leaves 6 labels without an entry (openSUSE's date scanner).
5. **Label entries (C4):** the entry over a label L is `jmp L′`: a jump makes no frame, so nothing is checked or pushed. Function entries keep v1's gate.
6. **Jumps into zones (C3):** an engine module's unlabelled indirect jump (`__bincfi_ij`) goes through its own dispatcher class (`CLS_JIJMP`, link page offset 88): a target in a zone of the module's engine is entered natively, on the jumping function's frame, nothing on the stack changed (PHP's `execute_ex` dispatches into JIT code with `jmp *(%r15)`). JIT code runs on that frame and comes back by jumping to handler labels (label entries) or to the halt label, and by calling helpers (gates).
7. **Not opted in (C7):** an engine's own allocation request in a program not opted in is refused as before (deny mode), and the loader says once: "a JIT engine asks for executable memory in a program not opted in to it: `bincfi jit enable PROGRAM`".
8. **Measured under binCFI (deny mode), PHP 8.0 to 8.6 (each in its root: Rocky 9, Ubuntu 22.04, Debian 12, Leap 15.6, Ubuntu 24.04, Debian 13, Ubuntu 26.04, Amazon Linux 2023):** php-src's tests (Zend, tests, ext/opcache, ext/standard; 9,406 tests on 8.3) with the function JIT, the tracing JIT and the JIT off fail only what fails natively, with no violation. Before cases.md SS-14 and JT-19 (both general, not JIT), binCFI also failed 49 to 109 Fiber tests per version from 8.1 (eval C22) and, on six roots, `arginfo_zpp_mismatch` (libonig's matcher).
9. **Tests:** `tests/unit/test_jit_entries.py` (each rule on assembled shapes), `tests/e2e/test_jit_php.py` (a stand-in with PHP's structure: a computed-goto VM with its instruction pointer in %r15, an opcache module whose JIT code calls an extension's function through its table and the program's export through its GOT, then jumps back to a handler label; not opted in), `tests/e2e/test_jit_system.py` (the system's PHP, both JIT modes; CI installs php8.3-cli).

### M6: `bincfid` and `wait` mode
1. `src/bincfi/daemon/`, one module per component of the design above:
   - `protocol.py`: message encoding and fd passing with `socket.send_fds`/`recv_fds`; Python 3.12 supports `SOCK_SEQPACKET` and `SO_PEERCRED` (checked).
   - `listener.py`: lock, socket, `LISTEN_FDS`.
   - `jobs.py`: keys, joining in-flight jobs, failure cache.
   - `scheduler.py`: priorities and dependency prefetch.
   - `worker.py`: rlimits, clean environment, verify-then-rename.
   - `store.py`: shared with the CLI and with the path rule in `runtime/ldso/rt.c`.
   - `cli.py`: `daemon`/`store` subcommands.
   - `packaging/systemd/bincfid.{socket,service}`.
2. `runtime/ldso/waitc.c` (freestanding client):
   - `socket`/`connect`; `ENOENT`/`ECONNREFUSED` means fall back to `warn`.
   - `sendmsg` with the original's fd.
   - A `poll` loop with the heartbeat and overall timeouts, and the optional progress line.
   - Checks on `SO_PEERCRED`, and on the returned fd and its build-id.
   - On success, swap the fd into ld.so's `openat` result.
3. Tests (`tests/wait/`):
   - **Basics:** empty store with the service running (lynx, coreutils).
   - **Failures:** service stopped; service killed during a job; a leftover socket file after a crash; socket activation.
   - **Concurrency:** 8 processes at once asking for the same library (rewritten once); dependency prefetch measurably reducing total wait for a program with many libraries; the failure cache answering immediately.
   - **Consistency:** the original replaced (as `apt` would) during a job, with the snapshot keeping the result consistent.
   - **Safety:** the attacker cases from the M6 exit criteria; setuid (`AT_SECURE`) ignoring everything.
4. Optional: `bincfi watch` (inotify) to refresh stale store entries after `apt upgrade`. It would only queue prewarm jobs into the same service.
5. Upgrades (component 13): re-prewarm the libraries an upgrade replaced (the loader itself is refreshed by the apt hook, done 2026-12-19).

### M7: Hardening and evaluation
1. **Self-protection** (from the M5 review, 2026-12-19; deferred to M7 by the user because it is independent of M5). The current gaps are listed in docs/syscalls.md §9.
   - **Threat model.** The attacker has a memory-write primitive and makes CFI-compliant transfers with chosen arguments. Exported functions (`mprotect`, `madvise`, `open`, `syscall`) are in every CALL table, and call-preceded gadget chains reach them (Göktaş et al., "Out of Control", 2014, against BinCFI). Such an attacker must not be able to change what binCFI's checks rely on. The guarantee is for **deny mode**: in warn mode, uninstrumented modules and executable memory are let-through zones (since format 6, a process that uses them faults at the first transfer back into rewritten code).
   - **What the guards rest on.** A CFI-restricted attacker cannot reach a raw `syscall` with a `%rax` of their choosing. Every unhooked site runs its own `mov $n` (the number matcher stops at every landing site), and every site with an unknown number is hooked. `io_uring` breaks this today; item 7 closes it. The vDSO did too, until format 6 (item 4).
   - **Scope:**
     1. **Protected set P**, kept in the read-only state:
        - the state area, including the lock page;
        - per rewritten module: the original-text pages (mapped without `PROT_EXEC` since format 6: making them executable again must be refused), the link page, and the binCFI segment (header, translated code, MTTs, lookup routines).
        - Armed when ld.so closes the module's fd (loading is then finished, so its own `MAP_FIXED` mappings and hole `mprotect`s stay legal); modules the kernel mapped are armed at start-up.
     2. **The guard** (range against the GTT plus the state area), on every hooked path:
        - `mprotect`/`pkey_mprotect` overlapping P;
        - `mmap(MAP_FIXED)` over P;
        - `munmap` of P (ld.so may still unmap a module at `dlclose`);
        - `mremap` from or to P;
        - `madvise` on P outside a harmless allowlist (WILLNEED, DONTDUMP, DODUMP, HUGEPAGE…);
        - `process_madvise` on self;
        - `shmat` over P.
     3. **More hooked numbers:**
        - in every module: `mremap` 25, `madvise` 28, `shmat` 30, `openat2` 437, `process_madvise` 440, `io_uring_setup` 425, `seccomp` 317 (`prctl` 157 is hooked since M5e part 2, for syscall user dispatch: cases.md LDR-22);
        - in ld.so: `mprotect`, `pkey_mprotect`, `mremap`, `madvise` and unknown-number sites, with a guard-only handler (no executable-memory registration, so ld.so making the stack executable never registers it).
     4. **vDSO** (done in format 6, cases.md LDR-5): transfers are accepted only to its exported entry points, read from its `.dynsym` at start-up, and go through loader trampolines. The vDSO has raw `syscall` instructions.
     5. **`/proc/<pid>/mem` opened for writing** is refused by a check after the open:
        - `fstat`'s `st_dev` must be procfs's, and `readlink /proc/self/fd/N` must match `/proc/<n>/mem` or `/proc/<n>/task/<n>/mem`;
        - this covers `open`/`openat`/`openat2`, dirfd-relative opens and symlinks, with no race on the path string.
     6. **seccomp:** a filter can fake the result of binCFI's own `mprotect`, so installing one first **freezes the GTT**. After that, new modules go by the mode, modules are never unmapped, and executable memory is refused (fail-closed).
     7. **io_uring:** `io_uring_setup` is refused in deny mode (`EPERM`). Its operations run outside every hook.
     8. **Tamper response:** a report ("binCFI: tamper: …") and an abort, like a violation (decision D2).
     9. **Rewrite time:** modules with `DT_TEXTREL` are refused, or allowed only before arming.
   - **Residual risks, documented:**
     - SROP (`__restore_rt` is a valid target; it needs tracking of signal delivery);
     - the lookup routines' stack slot between check and jump (register-only final transfer, Phase 2 lookup redesign);
     - `rt_dispatch`'s stack copy of the GTT entry (it could be rewritten in assembly, registers only);
     - the state area writable for every thread during an update (could be closed by writing through `/proc/self/mem`, or with PKU);
     - ptrace from a child after `PR_SET_PTRACER`;
     - the store writable by the user's uid (M6 design: uid separation).
   - **Open decisions:**
     - D1, when (now M7);
     - D2, tamper response: abort in every mode (recommended) or `EACCES`;
     - D3, executable memory: a separate `BINCFI_EXEC_MEMORY=refuse|allow`, default refuse in every mode (recommended; JIT engines would need `allow`; libffi closures, python ctypes and gjs included, do not since format 6), or keep M5's "warn registers it".
   - **Verification:**
     - `tests/security/test_tamper.py`: a rewritten program makes each attack as a ret-to-libc chain would, including `syscall(SYS_mprotect, …)` through an unknown-number site and an icall to a vDSO `syscall` address. Each must end in a tamper report or a violation.
     - Each attack is first shown to succeed against the M5 loader (docs/cases.md).
     - No false refusals in the full suite, the app suite, coreutils or libstdc++.
2. ~~`.eh_frame` for translated code, made by remapping the original FDEs through the instruction map~~: done in M5e part 2 (translated FDEs and LSDAs, `rewrite/ehframe.py`; cases.md LDR-17). Benchmarks and security metrics via `scripts/eval_*.py`, with results in `docs/eval.md`. ROPgadget goes in an **optional `eval` group** (`uv run --group eval scripts/eval_rop.py`), to compare with the paper's §7.3.2 figure of about 93% of gadgets eliminated. The tool itself never imports it.

## Functionality app suite (`tests/apps/`)

Modelled on the paper's §7.1 / Figure 7 (firefox and acroread left out), with modern Ubuntu 24.04 versions. Each scenario runs both the **original** and the **protected** process (`bincfi run`: program + all libraries + ld.so). It compares stdout, the files produced and the exit code, and checks that the original files are unchanged. GUI apps run under `xvfb-run` or in batch mode.

As built (M4): scenarios are Python data in `tests/apps/test_apps.py` (program, argument lists, input files, output files to compare), not one shell script per app, so every app gets the same comparison and the same deny-mode runtime; opt-in with `uv run pytest --apps tests/apps`. 35 CLI scenarios pass: bash, the children scenario (M5), perl, python3, vim, git, curl, lynx, openssl, ssh, ssh-keygen, pdftotext, pdfinfo, objdump, readelf, nm, as, ld, and 17 C++ programs for libstdc++ under real workloads (gdb, apt-cache, apt-config, troff, grotty, tbl, eqn, pic, preconv, uconv, genrb, derb, sgdisk, pdftoppm, pdftocairo, pdffonts, pdftohtml); sshd, tshark and sqlite3 are not installed yet (`tests/apps/README.md`).

| App | Scripted scenario | Paper equivalent |
|---|---|---|
| coreutils, binutils | `make check`; objdump/readelf/nm/as/ld on the corpus | same |
| **lynx** | `lynx -dump`/`-source` against a local HTTP server, including forms and links | lynx 2.8.8 |
| perl | a large script plus a subset of perl's `t/` tests | perl |
| vim | `vim -es`: open, search, copy/paste, substitute, save | vim |
| ssh / scp | a user-level `sshd` on localhost: log in, run a command, `scp` both ways | ssh 5.8, scp |
| tshark | dissect sample pcap files | wireshark |
| gimp | `gimp -i -b` script-fu: load jpg, crop, blur, sharpen, export | gimp 2.6 |
| mplayer (or mpv) | decode mp3 to wav, compare hash | mplayer |
| evince / poppler | `evince-thumbnailer`, `pdftotext` on a large PDF | evince |
| lyx | `lyx -e pdf` on a large report | lyx 2.0 |
| gedit / gnome-text-editor | scripted open, edit, save under `xvfb-run` (only partly automatic) | gedit |
| python3, sqlite3, git, curl, openssl, bash | test-suite subsets and CLI scenarios | (added) |

Install: `sudo apt install lynx vim openssh-client openssh-server tshark gimp mplayer evince poppler-utils lyx gedit xvfb …` (run by you; full list in `tests/apps/README.md`).

Schedule:
- M2: CLI apps, with only the executable rewritten.
- M3: the same, plus ld.so.
- M4: the CLI suite with everything rewritten, in `deny` mode.
- M5: the same with exec following (the default), so child programs with store copies are protected too; the `children` scenario checks it.
- M6: the CLI suite from an empty store in `wait` mode.
- M7: the GUI and C++-heavy apps.

## Repository layout
```
binCFI/
  pyproject.toml  CLAUDE.md  PROGRESS.md  docs/design.md
  src/bincfi/{cli.py, store.py, deploy.py, elf/, disasm/, analysis/, rewrite/, daemon/ (M6)}
  src/bincfi/runtime/{lookup.s, ldso/{rt.c, rt.s, waitc.c (M6)}}
  tests/{unit/, corpus/, e2e/, security/, modcheck/, syscalls/, wait/, apps/ (test_apps.py, README.md)}
  scripts/
```
`docs/design.md` records these decisions: binary hooks instead of a source patch, the store and open-time swap, the service protocol and its safety checks. After each milestone, update CLAUDE.md and PROGRESS.md.

## Verification
- **Unit tests:** ELF reading, decoding, jump tables, MTT hashing, RIP-relative fixups, GTT; store naming and permission checks; protocol encoding.
- **Analysis accuracy (M1):** against `--emit-relocs` ground truth and `libc6-dbg` symbols.
- **Behaviour:** e2e comparisons; coreutils `make check` at M2, M3 and M4, so a failure narrows to one layer.
- **Transparency:** every e2e and app test hashes the original files before and after, and also runs the original program alongside the protected one.
- **Coverage:** `deny` mode across the app suite from M4 on; child programs followed through exec from M5; `wait` from an empty store at M6.
- **Security:** hijack tests, including ret-to-libc into `system` across modules; the M6 attacker cases; AIR and ROP-gadget numbers.
- **Debugging:** gdb with `.bincfi.map` and the `r_brk` update; `LD_DEBUG`; the service's request log.

## Risks to watch
- **Data inside code** (hand-written assembly): resolved by format 6, which leaves every original byte as it is.
- **Hooks depend on glibc internals:** ld.so's `openat`/`mmap`/`munmap`/`close` syscall sites and how it maps segments (one fd-backed mmap per PT_LOAD). The module check uses only public `<link.h>`, the auxiliary vector and raw system calls. Keep the source-patch fallback.
- **Long waits in `wait` mode:** rewriting a large library takes tens of seconds (libc 18 s, libcrypto 37 s here), and ld.so holds its loader lock while it waits, so other threads calling `dlopen` stall. Mitigation: `bincfi prewarm`, heartbeats, `BINCFI_WAIT_TIMEOUT`.
- **Trusting the store:** ld.so maps what the store or service gives it. Mitigated by the permission, owner and build-id checks and by ignoring everything under `AT_SECURE`.
- **Return sites packed too close for a trampoline:** gone with the overlay (format 6).
- **Cost of transparent calls:** M5b pairs calls and returns; M5c adds the software shadow stack.
- **CET shadow stack** is not supported: the property bits are cleared, so a CET machine runs rewritten processes without it (M5b, item 7).

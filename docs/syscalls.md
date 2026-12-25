# System calls binCFI handles

The complete list of system calls binCFI intercepts, what it does with each, and what it leaves alone. Design background: [design.md](design.md), "Special system calls" (M5); user-facing summary: [usage.md](usage.md).

binCFI changes no system call in the kernel and installs no seccomp filter. It handles a system call only where a rewritten module makes it: the rewriter replaces chosen `syscall` instructions with a call into the binCFI loader's runtime (`runtime/ldso/rt.c`). There are two sets:

| Where | Which | Handler | Since |
|---|---|---|---|
| the loader (ld.so) | `openat`, `mmap`, `munmap`, `close` | `rt_openat`, `rt_mmap`, `rt_munmap`, `rt_close` | M3/M4 |
| every rewritten module (libc, the program, all libraries; ld.so only for `execve`/`execveat` and `rseq`) | `execve`, `execveat`, `readlink`, `readlinkat`, `open`, `openat`, `mmap`, `mprotect`, `pkey_mprotect`, `munmap`; `rt_sigaction`, `rt_sigreturn` (format 6); `exit`, `arch_prctl` (format 7); `prctl`, `personality`, `rseq` (M5e part 2); and any site whose number is not a constant | `rt_syscall` | M5 |
| every rewritten module | `clone`, `vfork`, `clone3` (also with a number that is not a constant) | inline at the site (`lookup.s` `BINCFI_CLONE`), then rt.c `rt_clone_child` in the child | M5c, M5d |

## 0. Code addresses between a process and the kernel

Decided 2026-12-23 (M5e part 2). Every way a code address passes between a rewritten process and the kernel, and what binCFI does with it.

**Rules:**
1. The kernel only ever jumps into binCFI code: a translation or a loader wrapper. Never into original code, which is not executable (format 6).
2. An original code address the program gives the kernel for later use is checked as a code pointer of the right class, against the MTTs, as an indirect transfer to it would be.
3. An address the kernel hands back (captured) is never trusted as a target.
4. What binCFI cannot follow fails closed (refused, or a violation) and is reported. It never runs unchecked, and is never silently wrong.

The two MTTs (RET: RA, EH, CK, CC; CALL: ES, CK, CC) are the only tables any check uses. `.bincfi.map`, the (original, translated) pair of every instruction, is an **unloaded** section: it is in the file for tools (gdb, M7), in no `PT_LOAD`, and never read by the runtime.

### Addresses the program gives the kernel

The kernel enters user code only at signal delivery, signal return, an rseq abort, exec, the instruction after a `syscall` (clone, vfork, restarts), and a RIP set by a tracer. Every case:

| # | Interface | What binCFI does | Status |
|---|---|---|---|
| A1 | `rt_sigaction` handler | The kernel gets the loader trampoline (`__bincfi_sig_tramp`), which enters the handler's translation. The handler must be a CALL-class target. A libffi closure (a ctypes callback) is entered with its `%r10`, kept per signal. `oldact` returns the program's address. | done; libffi closures: M5e part 2 |
| A2 | `sa_restorer` | Passed as it is: the kernel only pushes it as the handler's return address. At delivery the loader's trampoline pushes its shadow-stack entry (R the restorer, R' its translation from the RET table; none: a violation, "signal restorer"), which the handler's `ret` pops (§5a). | done (M5d) |
| A3 | `rt_sigreturn` RIP | The shadow stack's top must be the signal frame binCFI pushed at delivery (its token), else a violation. The RIP the handler was shown resumes (a generic-hook site: its translation, A3a). A changed RIP: an original address must be a CALL or RET target and becomes its translation; any other original address is a violation, and so is a translated address (in a copy's binCFI area or the loader: the kernel did not save it, SROP) and an address outside every module's code (the vDSO's `syscall`s, libffi's trampolines; cases.md LDR-28); code binCFI does not instrument (warn and quiet modes) is left as it is. | done (M5d) |
| A3a | glibc 2.41+ cancellation | glibc cancels a blocked thread only if the interrupted RIP is inside its own `__syscall_cancel_arch`. A call the generic hook makes at `__bincfi_sys_plain` is shown as made at its site, found in a per-module table of generic-hook sites (cases.md LDR-18). | M5e part 2 (the site table) |
| A4 | rseq critical sections | Supported with translated descriptors: the range is translated, and the abort address is the translated abort handler, with the signature before it. See "rseq" below (cases.md LDR-25). | M5e part 2 |
| A5 | `prctl(PR_SET_SYSCALL_USER_DISPATCH)` | Refused (`EINVAL`) with a report, in every mode. binCFI makes system calls from its own addresses, so the program's SIGSYS handler would get binCFI's calls. | M5e part 2 |
| A6 | seccomp filters that read `instruction_pointer` | Not followed: calls run at their translations or in binCFI's code, so a filter that allows a call from one instruction refuses it (fails closed): `SECCOMP_RET_ERRNO` gives its error, `SECCOMP_RET_TRAP` sends the program's handler a SIGSYS whose `si_call_addr` is the translated address (B3). M7's seccomp hook will warn about such filters. | documented, tested |
| A7 | exec: `e_entry`, `PT_INTERP`, `AT_ENTRY` | Static copies and ld.so's copy have a translated `e_entry`; their entry stub gives the program the original entry in `AT_ENTRY` (cases.md LDR-1), a code pointer (CK) like any other. A dynamic program's entry is reached through ld.so's checked jump, which goes to its translation. | done |
| A8 | `clone`, `clone3`, `vfork` | No address: the child resumes after the `syscall`, which stays at its site (§5b), and gets its shadow stack there. glibc calls the thread function through a checked call. | done |
| A9 | ptrace on a rewritten process | A tracer sees translated addresses. Breakpoints written into original code are never hit, and a RIP set to an original address faults. | documented, tested; debugging: M7 |
| A10 | uprobes, USDT, perf probes | Never fire: the process maps the copy, whose original code never runs. | documented, tested (as root); M7 |
| A11 | memory the kernel makes executable | `mmap`/`mprotect`/`pkey_mprotect` with `PROT_EXEC`: §5. `shmat(SHM_EXEC)`, `mremap`, executable stacks: not registered, so a transfer there is a violation (tested). `personality(READ_IMPLIES_EXEC)` is stripped, with a warning unless `quiet` (cases.md LDR-23); a 64-bit exec clears it, and no copy is marked as needing an executable stack, for which kernels before 5.8 would set it at exec (LDR-24). So original code stays non-executable. | `READ_IMPLIES_EXEC`, stack markers: M5e part 2; the rest done |
| A12 | the vDSO | Only its exported functions, through loader trampolines (cases.md LDR-5). `__vdso_sgx_enter_enclave` is left out (it takes a callback): a call to it is a violation, as is one into the vsyscall page. | done, tested |

### Addresses the kernel hands back

| # | Where | What the program sees | Status |
|---|---|---|---|
| B1 | the interrupted RIP in a signal frame | The translated address: translated code, a stub, a lookup routine or the runtime. Each copy carries translated FDEs and LSDAs, and binCFI's own code has FDEs, so libgcc unwinds through signal frames (backtraces, exceptions thrown by handlers, the destructors of a cancelled thread). The only exception is a generic-hook system call, shown at its site (A3a). Return addresses above the interrupted frame are original, as always. | M5e part 2 (replaces LDR-17's per-instruction mapping) |
| B2 | `si_addr` of SIGILL, SIGFPE, SIGTRAP | The translated address of the instruction, like B1. | documented |
| B3 | `si_call_addr` of SIGSYS | A binCFI address, equal to the frame's RIP (A5, A6). | documented, tested |
| B4 | `%rcx` after `syscall` | A binCFI address. The ABI says the register is clobbered. | documented |
| B5 | restarted system calls | The kernel runs the `syscall` instruction again, at RIP−2, with `restart_syscall` (219) for a restart block. Every `syscall` binCFI makes can run again with the site's registers: copied sites, `BINCFI_CLONE`, `__bincfi_sys_plain`, rt.c's own. | done |
| B6 | core dumps, `/proc/PID/stat` and `syscall`, perf samples, ptrace registers | Translated addresses. | documented; tooling: M7 |

`dladdr` and crash reporters name binCFI's code for the interrupted address (B1, B2), and the frames above it correctly.

### rseq

- **How it works:**
  - The program stores a descriptor's address (version, flags, start_ip, post_commit_offset, abort_ip) into its thread's rseq area, with a plain store.
  - When the kernel preempts, migrates or signals the thread, it checks the RIP against [start_ip, start_ip + post_commit_offset). If it is inside, the kernel checks that the 4 bytes before abort_ip are the registered signature, and sets RIP = abort_ip.
  - Under binCFI the RIP is translated, so an original range never contains it. Current kernels (the reworked `rseq_update_user_cs`) then clear the descriptor without any check. A descriptor binCFI missed would make its section silently non-atomic, so missed descriptors are caught at rewrite time.
- **At rewrite time** (`rewrite/rseq.py`; cases.md LDR-25):
  - **Abort handlers:** the code-pointer targets (CK) with RSEQ_SIG (0x53053053, the x86-64 signature of glibc and librseq) in the 4 bytes before them.
  - **Descriptors:** data records that name an abort handler as abort_ip, with version 0, start_ip and start_ip + post_commit_offset at instruction boundaries, and abort_ip outside the range.
  - **Translated descriptors** live in the module's link page, from offset 2048, at their distances from the first descriptor (so the descriptors keep their relative places):
    - start' is the translation of start_ip;
    - post_commit' is the length of the section's translation;
    - abort' is the translation of the abort handler, which the copy precedes with RSEQ_SIG (jumped over).
    
    The rewriter writes them module-relative. The loader adds the load base when it fills the link page, before sealing it (rt.c `fill_link`).
  - **Redirection:** every operand that takes exactly a descriptor's address takes its translation's instead: a rip-relative `lea`, and in position-dependent code an immediate or a `lea` displacement, which may index the descriptors (cases.md LDR-27). Code that reads or writes a descriptor, or addresses a field inside one, is refused. A data word pointing at a descriptor is allowed only in `__rseq_cs_ptr_array`, a list for tools.
  - **Sections translate one for one:** no calls, system calls or indirect branches, and nothing (no call stub) is placed inside a section's translation. So the kernel's range covers exactly the section, and an abort sees the original state.
  - **Completeness:** an abort handler that no descriptor in data names, or whose address code takes, means a descriptor built at run time. The module is refused, with a report, rather than left silently non-atomic.
  - **RSEQ_SIG** appears in the executable segment only before translated abort handlers. A copied `mov $RSEQ_SIG, %reg` (glibc's registration) becomes `mov $(RSEQ_SIG-1), %reg; lea 1(%reg), %reg`, and `ud0`/`ud1` become `ud2` (librseq puts the signature in `ud1`'s operand). rt.c never encodes it. The rewriter reports any other occurrence. So a forged descriptor can send the kernel only to a translated abort handler; the original code is not executable.
- **At run time:** the `rseq` system call (334) is followed in every module and in ld.so (glibc 2.35 and later register the main thread there). Registrations with RSEQ_SIG pass. Another signature gets `ENOSYS`, with a warning unless `quiet`, and the program does without rseq.

## 1. How a site is chosen and called

- **Number.** A site's number is the last `mov $n` to `%eax`/`%rax`, or `xor %eax,%eax` (n = 0), in the same straight-line run before the `syscall` (`ldso.syscall_numbers`). If no constant is found, as in glibc's `syscall()` and its futex wrappers, the site is hooked as "unknown". In glibc 2.39's libc, 60 of 565 sites are hooked, 35 of them with no constant number; the rest are copied unchanged and cost nothing.
- **Call path.** A hooked site becomes `lea -128(%rsp),%rsp; call __bincfi_syscall; lea 128(%rsp),%rsp`, which keeps the red zone intact. Each module has its own `__bincfi_syscall` stub (`lookup.s`). The stub reads **link-page slot 32**:
  - null, because the module was not loaded by the binCFI loader: it makes the plain `syscall` and returns, so behaviour is as before (`rt_sigreturn` first drops the stub's own frame: the kernel reads the signal frame at `%rsp`). Since format 6 a copy under another loader faults before it gets here; the slot can still be emptied at run time (§9, hole 1);
  - otherwise: it jumps to `__bincfi_sys_generic` (`rt.s`). For a number `rt_syscall` handles (`rt_followed`, the table above), it moves the registers into the C calling convention and calls `rt_syscall(nr, a1..a6)`, which handles the call or returns `RT_PASS` to pass it on unchanged. Every other call is made by `rt.s` itself, at one instruction (`__bincfi_sys_plain`), with the site's registers except `%rsp`, `%rcx` and the flags. That covers numbers `rt_syscall` does not handle (glibc 2.41 and later make every cancellable call at one such site, `__syscall_cancel_arch`) and calls it passes on. A signal that interrupts it is shown to its handler as the site's own state (§5a; cases.md LDR-18). The number is taken from `%eax`, as the kernel takes it.
- Register contract: the kernel's own. `%rax` returns the result or `-errno`, and `%rcx`/`%r11` are clobbered, so callers see what a real `syscall` would give them.
- **ld.so's own sites.** `openat`/`mmap`/`munmap`/`close` call `__bincfi_sys_<name>` hooks directly, the M3 mechanism; its `execve`/`execveat` use the generic path.

## 2. The loader's hooks (loading modules)

| Call | What binCFI does |
|---|---|
| `openat` (`rt_openat`) | Real `openat` first. If the file is ELF, it reads the build-id and looks up `<store>/f11/<2hex>/<rest>`. If a copy is found (regular file, owned by the user or root, not group- or other-writable, matching build-id in its binCFI header), it is `dup3`ed over the same fd: ld.so maps the rewritten copy while `l_name` keeps the original path. If not, the fd is recorded as *original*. While ld.so runs as the program, the first ELF it opens is the program, and its `/proc/self/fd/N` name is saved (§4). |
| `mmap` (`rt_mmap`) | A mapping of a recorded fd registers the module in the GTT: a rewritten module with its tables, an original one as `K_ORIGINAL`. Mapping the writable segment also fills the module's link page (lookup routines, slot 32). Originals follow the mode: `deny` exits 127 ("denied: not instrumented") **before** mapping; `warn` warns once per path; `quiet` says nothing. Since format 6 a mapped original faults at its first transfer to or from rewritten code. |
| `munmap` (`rt_munmap`) | Real `munmap`, then the range is removed from the GTT (`dlclose`). |
| `close` (`rt_close`) | The fd's record is dropped. |

## 3. Exec following: `execve`, `execveat`

`BINCFI_FOLLOW_EXEC=follow` (default) | `warn` | `off`.

**`execve(path, argv, envp)`.** If `path` names `/proc/self/exe` (§4), the program's path is used instead. Then:
1. `off`: execve as is.
2. Open `path`. If it can't be opened, execve as is and the kernel reports the error. A `#!` script: parse the interpreter and one optional argument, and classify the **interpreter** instead (one level only).
3. Classify the target (`exec_class`):

| Target | Action |
|---|---|
| not ELF, or ELF with a non-system interpreter (not rewritten) | execve as is |
| set-id file (mode 06000) or file capabilities (`security.capability` xattr) | execve as is, in every mode, with a warning unless `quiet` ("set-id or capabilities"). Running it through the loader would drop its privileges. |
| dynamic, with a system interpreter (`/lib64/ld-linux-x86-64.so.2` and its 3 other spellings) and a store copy, or already rewritten (`PT_BINCFI`, whatever its interpreter) | `execve(loader, [loader, "--bincfi-store", store, "--argv0", argv[0], path, argv[1..]])`, the same launch as `bincfi run`, so the store copy and the mode apply to the child and its libraries; the store is the parent's, whatever the child's environment says (cases.md LDR-16). For a script: `[loader, --bincfi-store, store, --argv0, interp, interp, (arg), path, argv[1..]]`. |
| dynamic, with a system interpreter, without a store copy | execve as is (the system loader and original libraries), in every mode, with a warning unless `quiet` ("not in the store"). Under the binCFI loader it would be an original among rewritten libraries, and its first call into one would fault (format 6). |
| the system ld.so itself (build-id equal to the one this loader was made from), e.g. `ldd` | this loader, argv unchanged but for `--bincfi-store store` after argv[0] |
| static (no `PT_INTERP`) with a store copy | `execve(copy, argv)` |
| static without a store copy | execve as is, as for set-id ("static, not in the store") |

A child that is not ready for CFI runs as it is in every mode, deny included (user decision, 2026-12-21): following is best effort, CFI protects the process itself, and a program may run anything (§8). Before, deny refused set-id and static misses with `EACCES`.

4. `warn` (`FOLLOW_EXEC`): instead of redirecting, warn "exec not followed" and execve as is. Children without a store copy and set-id ones are reported as above.
5. If the redirected execve fails, the original execve is made.

**`execveat(dirfd, path, argv, envp, flags)`:** with `dirfd == AT_FDCWD` and no flags, it is treated as `execve`. Otherwise (fexecve, `AT_EMPTY_PATH`, relative to a directory fd) it is treated as unprotected: made as it is, with a warning unless `quiet`.

**Constraints.** This runs in `vfork` and `posix_spawn` children, which share the parent's memory, so it writes no state, allocates nothing, and builds the new argv on the stack (a VLA; glibc gives a spawn child `argc` pointers plus a 32 KiB margin). The child inherits `envp` unchanged, so `BINCFI_STORE`, `BINCFI_UNINSTRUMENTED` and `BINCFI_FOLLOW_EXEC` carry over.

**Loader path.** The loader path used for redirection is the main program's `PT_INTERP`, or `readlink /proc/self/exe` when ld.so is the program. If it is empty, dynamic children are not redirected.

## 4. `/proc/self/exe`: `readlink`, `readlinkat`, `open`, `openat`, `execve`

Only while ld.so runs as the program (`bincfi run`, followed children, `ld.so.cfi PROG`), when the kernel would name the loader:

| Call | Answer |
|---|---|
| `readlink`/`readlinkat` of `/proc/self/exe`, `/proc/thread-self/exe`, `/proc/<own pid>/exe` | the program's path (saved at its first `openat`, before the store swap), truncated to the buffer, no NUL |
| `open`/`openat` of the same | opens the program's path, with the same flags and mode |
| `execve` of the same | runs the program's path (re-exec of self) |

Matching is on the literal path string: `openat(fd_of_/proc/self, "exe")` and relative spellings are not caught. In a **direct launch** (`./prog.cfi`, kernel `PT_INTERP`), nothing is redirected: the name is the rewritten file (see §8).

## 5. Executable memory: `mmap`, `mprotect`, `pkey_mprotect`, `munmap`

- With `PROT_EXEC` (argument 3 in all three calls) on a range that does not overlap a module's own pages:
  - `deny`: **`-EACCES`**, "denied: executable memory outside any module". This breaks JITs (most fall back to an interpreter); libffi closures are handled below.
  - `warn`/`quiet`: make the call, then register the range in the GTT as `K_ANON`, with one warning per process in `warn` ("executable memory outside any module, CFI not enforced in it"). Transfers into it are let through (CFI cannot check code it never saw). Since format 6 such code faults when it returns into rewritten code (JIT code is supported only from the engines below).
- **JIT engines' zones** (format 10, the JIT record since 11; runtime/ldso/jit.c; design.md, "JIT engines"), in every mode, before the rule above: in a process whose main program's header enables an engine (`bincfi jit enable`), the request makes a **zone**, a GTT entry `K_JIT` holding the engine's id, if the first shadow-stack entry outside the module that made the system call (libc, whose `syscall` site `__bincfi_sys_generic` passes to `rt_syscall` as its last argument) is the return address of one of an enabled engine module's verified allocation sites (the JIT record's `req`), and, with `PROT_WRITE`, only for an engine whose record allows writable code (PCRE2). The memory is made and registered under the update lock; it merges with the engine's zones it touches. With the GTT one entry from full the request fails with `-ENOMEM` and "denied: JIT memory (too many modules and zones)". A zone counts as executable memory outside the modules: `mprotect` with `PROT_EXEC` on it is checked again the same way. Calls into a zone are allowed only from its engine's modules (`rt_dispatch` → jit.c `jit_dispatch`, class `CLS_JCALL`), returns from it go through the engine's gates (runtime/jit.s `__bincfi_jit_gate`; hook op 9, jit.c `jit_gate_miss`, fills a per-thread zone cache).
- **libffi's closure memory** (format 6, cases.md LDR-8): a rewritten libffi's PLT/GOT transfers to `mmap`/`mmap64` set bit `0x1000000` (`MAP_FFI`) in the flags argument. `rt_syscall` strips it; with `PROT_EXEC` the memory is mapped **without** it, in every mode, and registered as `K_FFI` (under the update lock). libffi writes its closure trampolines there; the dispatcher interprets a call into one (template bytes, then one of a rewritten libffi's listed closure entries) and never runs it. The bit is no security boundary: a `K_FFI` region allows only what a direct call to a listed entry allows. `munmap` removes `K_FFI` entries like `K_ANON` ones.
- A module's own pages (MAP_FIXED or mprotect over a GTT module entry): passed through unchanged.
- `munmap` (generic, every module): when any `K_ANON`, `K_FFI` or `K_JIT` entry exists, unmap and remove those entries in the range **under the update lock**; a zone loses only the unmapped pages, the parts on either side stay (with the GTT full, a right part is lost and calls into it are violations).
- Without `PROT_EXEC`: passed through.

## 5a. Signals: `rt_sigaction`, `rt_sigreturn` (format 6)

A rewritten module's original code is not executable, so the kernel must never enter it (cases.md LDR-6). Handlers see the interrupted RIP as the kernel saved it, a translated address, and every copy carries translated FDEs that describe it (§0, B1 and F; cases.md LDR-17).

| Call | What binCFI does |
|---|---|
| `rt_sigaction` | A handler that is a user address must be a CALL-class target. That excludes `SIG_DFL`/`SIG_IGN`, and `SIG_ERR` or any other value with bit 63 set, which is passed through and faults at delivery as in the original. The kernel gets the loader's trampoline (`rt.s` `__bincfi_sig_tramp`). The handler's original address and translation are kept per signal (1–64) in the state, under the update lock, and written before the system call. `oldact` returns the address the program gave. Anything else is a violation ("CFI violation: signal handler to 0x…"): an address that is not a target. A libffi closure (a ctypes callback) is a CALL-class target through the dispatcher, which also gives the `%r10` its trampoline would set: that value is kept per signal too, and the loader's trampoline sets `%r10` before entering the handler (cases.md LDR-21). `sa_restorer` is passed as it is: it is the handler's return address, which the handler's checked `ret` translates. |
| delivery | The trampoline calls `rt_sig_enter` with the kernel's frame, then enters the handler's translation with the frame as the kernel built it. `rt_sig_enter` pushes the kernel's CET signal frame on the shadow stack (M5d): a token (the old SSP, bit 63; its twin keeps the RIP shown to the handler), the pending switch (bit 63; cleared for the handler; its twin keeps the SSP saved around a clone, cases.md SS-12), and the restorer's entry (A2). It changes only a RIP at `__bincfi_sys_plain`'s `syscall` (or after it): it becomes the site's `syscall` (or the next instruction), with the site's `%rsp` and `%rcx`, found through the module's site table by the return address at `%rsp` (§1; cases.md LDR-18). So glibc 2.41's cancellation check holds. Every other RIP stays translated: libgcc unwinds through the signal frame with the copy's translated FDEs (LDR-17). |
| `rt_sigreturn` | Made at the site's own stack pointer, where the kernel reads the signal frame: the generic hook drops its frame, checks the shadow stack's signal frame (M5d: the token, else a violation; SSP, the pending switch and the SSP saved around a clone are restored), translates the frame's RIP, and makes the call. The RIP the handler was shown resumes: a generic-hook site or the instruction after one at its translation (what `rt_sig_enter` showed), a translated address as it is. A RIP the handler changed resumes at its translation if it is a CALL or RET target (a function, a label; §0, A3). A changed RIP inside a JIT zone is a violation, "rt_sigreturn into JIT code" (no supported engine resumes there; an interrupted RIP in JIT code, unchanged, resumes). Anything else is a violation: another original address ("rt_sigreturn to an original address that is no CALL or RET target"), a translated address ("… to a translated address the kernel did not save"), an address outside every module's code, such as the vDSO ("… to an address outside every module's code"; cases.md LDR-28). In warn and quiet modes, an address in code binCFI does not instrument is left as it is. |

Signals arriving while a vfork or posix_spawn child resets its handlers to `SIG_DFL` write nothing (only an address is recorded).

## 5b. The shadow stack: `clone`, `vfork`, `clone3`, `exit`, `munmap`, `arch_prctl` (format 9)

Every thread has a header page at its `%gs` base and a shadow stack region (design.md, M5d). The main thread's is mapped by `rt_init` before any translated code runs, sized from `RLIMIT_STACK` (one 8-byte entry per 8 bytes of stack, at most 2 GiB: with its twin, as much address space as a CET shadow stack, cases.md SS-13), at a random address, with guard pages, `MAP_NORESERVE`, and listed in the registry of regions.

| Call | What binCFI does |
|---|---|
| `clone`, `vfork`, `clone3` | The `syscall` stays at its site, because a thread starts on its new stack at the next instruction: `BINCFI_CLONE` calls `__bincfi_clone_parent`, which saves SSP in the header and classifies the clone in the flags from what the parent can still read (CF: no `CLONE_VM`; ZF: `CLONE_VM` without `CLONE_VFORK`, with a stack of its own; SF: the same with stack 0; neither: `CLONE_VFORK`). For ZF it blocks every signal, keeping the old mask in the header and in the word below the thread's first stack pointer (cases.md SS-11), and puts `clone3`'s `stack_size` (0 for `clone`) in the word below that (SS-13). Then the call is made. The parent (or an error) restores SSP, and for ZF its mask (`__bincfi_clone_unblock`). The child calls `rt_clone_child` with the flags it inherited, and reads nothing else of its parent's (cases.md SS-3): a copy of the memory (`fork`) makes the copied header its own (owner tid); a thread maps a new header and region, sized from that `stack_size`, else from `RLIMIT_STACK`, as the kernel sizes a CET thread's (at most 2 GiB), sets its `%gs` base, and then (ZF) puts the mask back from below its stack pointer; a vfork child (vfork, posix_spawn) shares its parent's, with a copy of the top entry, which its return from vfork pops (the parent's entry survives, as under glibc's CET vfork). Sites with a number that is not a constant go through `__bincfi_syscall`, which does the same for 56, 58 and 435. |
| `exit` (60) | A thread's header and first region are unmapped, with signals blocked and the `%gs` base cleared, by its owner only (a vfork child shares its parent's); the registry forgets the region. `exit_group` needs nothing. |
| `munmap` | makecontext's regions whose stack lies in the range are unmapped and leave the registry. |
| `arch_prctl(ARCH_SET_GS)` | Refused with `EPERM`, with a warning unless `quiet`: `%gs` holds the shadow stack (CET's shadow stack cannot be turned off either). A module that writes `%gs` itself (`wrgsbase`, a `%gs` load) is refused by `bincfi rewrite`. |

Raw `clone` in code binCFI did not rewrite would give a thread its parent's header; such code is not run in deny mode. A new thread takes no signal before `rt_clone_child` has set its `%gs` base: its handler would run on the parent's shadow stack, which the parent may be using at the same time (cases.md SS-11; glibc 2.28 to 2.31's `pthread_create` and every glibc's `clone()` leave signals unblocked). Only a thread made with `CLONE_VM` and stack 0 (SF), which no working program creates, is not covered (design.md M5d, limitations).

## 5c. CET in glibc, libgcc and the kernel: what M5d's shadow stack follows

Inventory for M5d (design.md, M5d), from the binaries on Ubuntu 24.04: glibc 2.39 (`libc.so.6`, `ld-linux-x86-64.so.2`) and libgcc_s from GCC 14. glibc's CET code runs only when the kernel enabled the hardware shadow stack; otherwise its gates skip it, and its INCSSP, RSTORSSP and SAVEPREVSSP would fault (#UD). M5d leaves it unchanged in the copies. binCFI's own version of each block below runs in the copies (design.md M5d item 4), with the same algorithm, on fields of its own: a `jmp_buf`'s +0x60, because ld.so's and static libc's longjmp act on +0x58 without a gate (cases.md SS-4), and a `ucontext_t`'s +0x378 (the end of `__fpregs_mem`), because `__ssp` exists only with glibc 2.28 or later headers (cases.md SS-10).

**Gates and state.** A block runs if `%fs:0x48` (the TCB's `feature_1`) has bit 1 (SHSTK), or, in libgcc and in ld.so's own setjmp, if RDSSP returned nonzero (the register is zeroed first; RDSSP is a NOP when the shadow stack is off). `%fs:0x78` is the current shadow stack's base (`ssp_base`), set lazily to RDSSP. `pthread_create` copies `feature_1` to the new thread (libc 0x9cebe). ld.so enables the shadow stack in `_dl_start_user` (`arch_prctl(ARCH_SHSTK_ENABLE)` inline, then `_dl_cet_setup_features` sets `feature_1`).

**Tokens** (Intel SDM). A restore token at address A holds `(A + 8) | 1`. RSTORSSP A checks it, replaces it with a previous-SSP token (old SSP | 2) and sets SSP = A; SAVEPREVSSP pops that token (SSP = A + 8) and writes a restore token for the old SSP on the old shadow stack, just below it. So a switch away leaves a token that a later switch back can find.

| Block (libc offset) | Fields | What it does under CET |
|---|---|---|
| `__sigsetjmp` (0x44f27); ld.so's copy 0x26043 | `jmp_buf` +0x58 | saves SSP (its caller's return entry on top) |
| `_longjmp` (0x45087), `____longjmp_chk` (0x135afd); ld.so's copy | `jmp_buf` +0x58 | if SSP ≠ saved: scan from the saved SSP down toward SSP for a restore token at −8 (a shadow-stack switch since setjmp); if found, RSTORSSP + SAVEPREVSSP to it; then INCSSP by (saved − SSP)/8 + 1, in steps of 255; then the jump |
| `getcontext` (0x48674) | `uc.__ssp[0]` +0x3a8, `[1]` +0x3b0 | `__ssp[0]` = SSP + 8 (its own return entry left out), `__ssp[1]` = `ssp_base` |
| `setcontext` (0x4a9bf) | `__ssp[0]`, `[1]` | same base: INCSSP down to `__ssp[0]`. Other base: scan from `__ssp[0]` down for a restore token, INCSSP 1 (its own return entry), RSTORSSP + SAVEPREVSSP, `ssp_base` = `__ssp[1]`, then INCSSP to `__ssp[0]`. Last: if the shadow top equals the saved RIP, `push; ret` (a matched return), else `jmp *%r10` |
| `swapcontext` (0x58192) | both contexts | as setcontext for the target. The saved context's `__ssp[0]` is the target's when the base is the same ("we can't undo stack unwinding"), else the current SSP, with its return entry still on top, so a later switch back ends in a matched `push; ret` |
| `makecontext` (0x48d24) | `__ssp[1]` base, `[2]` +0x3b8 size, `[0]` | `__allocate_shadow_stack`: `map_shadow_stack(0, (stack size / 32, rounded up to 8) + 160, SHADOW_STACK_SET_TOKEN)`; `__ssp[0]` = base + size − 8. `__push___start_context` (0x5ef30) switches to it by its token, makes a real `call` that pushes the address of `jmp __start_context` on the context's stack and shadow stack, and switches back (leaving a restore token on the new one). glibc never unmaps it |
| `vfork` (0x110480) | | the child (RDSSP nonzero, eax = 0) leaves by `pop %rdi; jmp *%rdi` without popping: it shares its parent's shadow stack, and a pop followed by a call would overwrite the parent's entry. The parent returns normally |
| libgcc `_Unwind_RaiseException`, `_Unwind_ForcedUnwind`, `_Unwind_Resume`, `_Unwind_Resume_or_Rethrow` (0x23223, 0x23401, 0x235fc, 0x2377c) | the frame count | before the landing jump, INCSSP by the number of frames unwound, in steps of 255 |
| libgcc phase 2 (0x22b9f, 0x22d76) | | for each frame that is not a signal frame: the shadow entry at SSP + 8 × frames must equal the frame's return address, else the unwind fails (`_URC_FATAL_PHASE2_ERROR`) |

**The kernel** (Linux 6.6+, `arch/x86/kernel/shstk.c`). A thread gets its own shadow stack at clone (size: clone3's `stack_size`, else min(RLIMIT_STACK, 4 GiB)); a vfork child shares its parent's; fork copies. Signal delivery pushes a sigframe token (SSP | bit 63) and then the restorer address; `rt_sigreturn` checks the token and restores SSP. There is no alternate shadow stack for sigaltstack. `map_shadow_stack` (453) maps one, with a restore token at the top if asked.

## 6. Concurrency

- Before M5 only ld.so changed the GTT, under its own load lock. Since M5 any thread can.
- Updates: block all signals, take the lock (a word on the state area's last page, which stays writable; it holds the owner's tid), make the rest of the state RW, set the sequence count odd, edit, set it even, make it RO, unlock.
- Readers (`find_mod`, the overlap check) are lock-free: they retry while the sequence is odd or has changed.
- `fork` during an update: the child's lock owner is not one of its threads (`tgkill(getpid, owner, 0)` → `ESRCH`). The next updater, or a reader spinning on an odd sequence, takes the lock over and repairs the table: sorted, overlaps dropped. An entry being added can be lost, and calls into it then fail as violations.
- Tests: `tests/syscalls` (8 JIT threads; fork during updates).

## 7. Not handled (by design or out of scope)

- Calls from code binCFI did not rewrite: uninstrumented libraries in `warn` mode, JIT code making raw `syscall`s. These are not intercepted.
- `fork`, `vfork`, `clone`, `clone3`: only the shadow stack's work at the site (§5b); the GTT needs nothing beyond §6.
- `rt_sigaction`/`rt_sigreturn` translate handler addresses, check the resumed state (§0, A3: the signal frame's token; a changed RIP only to a CALL or RET target), and show a generic-hook system call at its site (§5a). A signal frame forged together with its shadow-stack token, and `ptrace`, are out of scope (§9). `process_vm_writev` respects page protection.
- `io_uring`, writes to `/proc/self/mem`, `madvise`, `mremap`, `shmat`, `seccomp`: not checked yet; planned for M7 (§9).
- Executable memory made by `mremap` or `shmat(SHM_EXEC)`: not registered. This fails closed: transfers into such memory are violations. (`personality(READ_IMPLIES_EXEC)` is stripped: §0, A11.)
- `mprotect` that removes `PROT_EXEC` from a `K_ANON` range: the entry stays until `munmap`. This is harmless, because the CPU faults on executing it anyway.
- The GTT holds 512 entries. A JIT making many separate regions fills it ("too many modules; not tracked"), and calls into the untracked regions are violations.

## 8. Deliberate limits: children and `/proc/self/exe`

binCFI's job is to protect **the process itself**: control flow inside it cannot be hijacked. Exec following (§3) is a convenience that extends protection to children where that is cheap and safe. It is not a guarantee: a process that can call `execve` with arguments of its choosing can start anything, whatever binCFI does with the child. The cases below are therefore limits by design, not bugs, and none is planned to change.

1. **A failed redirect falls back to the original exec**, in every mode (§3 step 5). If the loader or the store copy can't be executed (deleted, `E2BIG`, `ENOEXEC`), the child runs as it is, unprotected, even in `deny`.
2. **An empty loader path skips redirection** without a warning (§3, "Loader path"). Dynamic children then run as they are.
3. **A child started with a cleared environment** (`env -i`, `execle` with a minimal environment) does not inherit `BINCFI_UNINSTRUMENTED` or `BINCFI_FOLLOW_EXEC`: it runs with the defaults, `warn` and `follow`. Its store is the parent's: the parent redirects it because its store has the child's copy, and passes that store to the child's loader (`--bincfi-store DIR`, taken off the argument vector at start-up; cases.md LDR-16), whatever the child's environment says.
4. **Children binCFI cannot protect run as they are, in every mode:** no store copy, static without one, set-id or file capabilities, `execveat` relative to a directory fd and `fexecve` (`AT_EMPTY_PATH`). `warn` and `deny` print one warning each, `quiet` nothing. The warning is written by the process making the exec, with the descriptors it set up for the child. That fd 2 may be a pipe the parent reads (Wireshark's dumpcap), so it goes to fd 2 only on a terminal, otherwise to syslog (cases.md LDR-29).
5. **`/proc/self/exe` in a direct launch** (`./prog.cfi`, kernel `PT_INTERP`) names the rewritten file, because the kernel answers and binCFI doesn't redirect it (§4). Programs that checksum themselves, or read a payload appended to their own file (PyInstaller, makeself archives), see the rewritten copy. Through the loader (`bincfi run`, followed children) the name is the original.

## 9. Self-protection: known gaps (to be closed in M7)

An attacker in a protected process has a memory-write primitive and can make CFI-compliant calls with chosen arguments. Exported functions such as `mprotect`, `madvise` and `open` are in every CALL table, and call-preceded gadget chains reach them. Such an attacker must not be able to switch binCFI's enforcement off. Today they can. These gaps were found in the M5 review; the fixes are planned in [design.md](design.md), M7 ("Self-protection").

**Holes in M5:**

| # | Attack | Effect |
|---|---|---|
| 1 | `madvise(link page, MADV_DONTNEED)` | The link page reverts to its zero file content: cross-module targets are let through ("not loaded by the binCFI loader"), and every syscall hook becomes a raw `syscall` |
| 2 | ~~An icall or jump to a raw `syscall` instruction inside the vDSO~~ | Closed in format 6: a transfer into the vDSO must be one of its exported functions, entered through a loader trampoline (cases.md LDR-5); any other vDSO address is a violation |
| 3 | `mprotect`, `munmap` plus `mmap(MAP_FIXED)`, `mremap` or `shmat(SHM_REMAP)` on the state area, a link page or translated code | Forged GTT or MTT entries, or patched checks. These calls are not checked against binCFI's pages (`mremap`, `madvise` and `shmat` are not hooked at all) |
| 4 | `open("/proc/self/mem", O_RDWR)` plus `pwrite` | Writes read-only pages, the GTT included (the kernel forces the write) |
| 5 | A `seccomp` filter that fakes `mprotect`'s result, then any GTT update | The state area is not made read-only again |
| 6 | `io_uring` (`IORING_OP_MADVISE`, `IORING_OP_OPENAT`) | Holes 1 and 4 from inside the kernel, outside every hook |
| 7 | ld.so's own `mprotect` sites | Not hooked |
| 8 | Writing a thread's shadow stack (M5d) | A return whose original address matches the top entry goes to the entry's twin R' without a table lookup, so a forged entry and twin (with the return address on the stack) send that return anywhere. The regions are at random addresses known only to `%gs` bases and the registry, but `/proc/self/maps` shows them. Fixes: hide them (with the state area), or take R'−R from the stub's read-only `subq` (found from R': the `call` before it) instead of the twin, which bounds a forged entry to the RET table's targets |

**Residual risks the M7 plan does not close:**

- **SROP:** the shadow stack is writable, so a signal frame forged together with its shadow-stack token and the RIP recorded as shown resumes wherever it says. Without them `rt_sigreturn` is a violation, and a handler can change the RIP only to a CALL or RET target (§0, A3; cases.md LDR-28).
- **Races with another thread that has a write primitive:**
  - the lookup routines store the translated target on the stack between the check and the jump;
  - `rt_dispatch` keeps its copy of the GTT entry on the stack;
  - the state area is writable for every thread during an update.
- **ptrace** from a child, after `prctl(PR_SET_PTRACER)`.
- **warn mode:** uninstrumented modules and executable memory are let-through zones, so the guarantees hold only in `deny` (since format 6 such a process also faults at the first transfer between original and rewritten code).
- **`mprotect(PROT_EXEC)` on a rewritten module's own original pages** is passed through (§5): it would make the original code executable again.
- **The store is writable by the user's own uid,** so a forged copy planted there affects later `dlopen`s and later processes. This is for the M6 design to settle.

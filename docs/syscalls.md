# System calls binCFI handles

The complete list of system calls binCFI intercepts, what it does with each, and what it leaves alone. Design background: [design.md](design.md), "Special system calls" (M5); user-facing summary: [usage.md](usage.md).

binCFI changes no system call in the kernel and installs no seccomp filter. It handles a system call only where a rewritten module makes it: the rewriter replaces chosen `syscall` instructions with a call into the binCFI loader's runtime (`runtime/ldso/rt.c`). There are two sets:

| Where | Which | Handler | Since |
|---|---|---|---|
| the loader (ld.so) | `openat`, `mmap`, `munmap`, `close` | `rt_openat`, `rt_mmap`, `rt_munmap`, `rt_close` | M3/M4 |
| every rewritten module (libc, the program, all libraries; ld.so only for `execve`/`execveat`) | `execve`, `execveat`, `readlink`, `readlinkat`, `open`, `openat`, `mmap`, `mprotect`, `pkey_mprotect`, `munmap`; and any site whose number is not a constant | `rt_syscall` | M5 |

## 1. How a site is chosen and called

- **Number.** A site's number is the last `mov $n` to `%eax`/`%rax`, or `xor %eax,%eax` (n = 0), in the same straight-line run before the `syscall` (`ldso.syscall_numbers`). If no constant is found, as in glibc's `syscall()` and its futex wrappers, the site is hooked as "unknown". In libc about 50 of 565 sites are hooked; the rest are copied unchanged and cost nothing.
- **Call path.** A hooked site becomes `lea -128(%rsp),%rsp; call __bincfi_syscall; lea 128(%rsp),%rsp`, which keeps the red zone intact. Each module has its own `__bincfi_syscall` stub (`lookup.s`). The stub reads **link-page slot 32**:
  - null, because the module was not loaded by the binCFI loader: it makes the plain `syscall` and returns, so behaviour is as before;
  - otherwise: it jumps to `__bincfi_sys_generic` (`rt.s`), which moves the registers into the C calling convention and calls `rt_syscall(nr, a1..a6)`.
- Register contract: the kernel's own. `%rax` returns the result or `-errno`, and `%rcx`/`%r11` are clobbered, so callers see what a real `syscall` would give them.
- **ld.so's own sites.** `openat`/`mmap`/`munmap`/`close` call `__bincfi_sys_<name>` hooks directly, the M3 mechanism; its `execve`/`execveat` use the generic path.

## 2. The loader's hooks (loading modules)

| Call | What binCFI does |
|---|---|
| `openat` (`rt_openat`) | Real `openat` first. If the file is ELF, it reads the build-id and looks up `<store>/f5/<2hex>/<rest>`. If a copy is found (regular file, owned by the user or root, not group- or other-writable, matching build-id in its binCFI header), it is `dup3`ed over the same fd: ld.so maps the rewritten copy while `l_name` keeps the original path. If not, the fd is recorded as *original*. While ld.so runs as the program, the first ELF it opens is the program, and its `/proc/self/fd/N` name is saved (§4). |
| `mmap` (`rt_mmap`) | A mapping of a recorded fd registers the module in the GTT: a rewritten module with its tables, an original one as `K_ORIGINAL`. Mapping the writable segment also fills the module's link page (lookup routines, slot 32). Originals follow the mode: `deny` exits 127 ("denied: not instrumented") **before** mapping; `warn` warns once per path; `quiet` says nothing. |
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
| not ELF, or ELF with a non-system interpreter, or already rewritten (`PT_BINCFI`) | execve as is |
| set-id file (mode 06000) or file capabilities (`security.capability` xattr) | by mode: `deny` returns **`-EACCES`** to the caller (the parent continues); `warn` warns and runs it; `quiet` runs it. Running it through the loader would drop its privileges. |
| dynamic, with a system interpreter (`/lib64/ld-linux-x86-64.so.2` and its 3 other spellings) | `execve(loader, [loader, "--argv0", argv[0], path, argv[1..]])`, the same launch as `bincfi run`, so the store copy and the mode apply to the child and its libraries. For a script: `[loader, --argv0, interp, interp, (arg), path, argv[1..]]`. |
| the system ld.so itself (build-id equal to the one this loader was made from), e.g. `ldd` | this loader, argv unchanged |
| static (no `PT_INTERP`) with a store copy | `execve(copy, argv)` |
| static without a store copy | by mode, as for set-id ("static, not in the store") |

4. `warn` (`FOLLOW_EXEC`): instead of redirecting, warn "exec not followed" and execve as is. Set-id and static misses are still reported as above.
5. If the redirected execve fails, the original execve is made.

**`execveat(dirfd, path, argv, envp, flags)`:** with `dirfd == AT_FDCWD` and no flags, it is treated as `execve`. Otherwise (fexecve, `AT_EMPTY_PATH`, relative to a directory fd) it is treated as unprotected, by mode: `deny` returns `-EACCES`.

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
  - `deny`: **`-EACCES`**, "denied: executable memory outside any module". This breaks JITs and libffi closures (for example python ctypes callbacks).
  - `warn`/`quiet`: make the call, then register the range in the GTT as `K_ANON`. Transfers into it are let through (CFI cannot check code it never saw), and the first one is warned about ("CFI not enforced in it").
- A module's own pages (MAP_FIXED or mprotect over a GTT module entry): passed through unchanged.
- `munmap` (generic, every module): when any `K_ANON` exists, unmap and remove the `K_ANON` entries in the range **under the update lock**.
- Without `PROT_EXEC`: passed through.

## 6. Concurrency

- Before M5 only ld.so changed the GTT, under its own load lock. Since M5 any thread can.
- Updates: block all signals, take the lock (a word on the state area's last page, which stays writable; it holds the owner's tid), make the rest of the state RW, set the sequence count odd, edit, set it even, make it RO, unlock.
- Readers (`find_mod`, the overlap check) are lock-free: they retry while the sequence is odd or has changed.
- `fork` during an update: the child's lock owner is not one of its threads (`tgkill(getpid, owner, 0)` → `ESRCH`). The next updater, or a reader spinning on an odd sequence, takes the lock over and repairs the table: sorted, overlaps dropped. An entry being added can be lost, and calls into it then fail as violations.
- Tests: `tests/syscalls` (8 JIT threads; fork during updates).

## 7. Not handled (by design or out of scope)

- Calls from code binCFI did not rewrite: uninstrumented libraries in `warn` mode, JIT code making raw `syscall`s. These are not intercepted.
- `fork`, `vfork`, `clone`, `clone3`: not hooked; they need nothing beyond §6.
- `rt_sigaction`: binCFI installs no signal handler of its own.
- `rt_sigreturn` (SROP: forged signal frames), `ptrace`: out of scope (§9). `process_vm_writev` respects page protection.
- `io_uring`, writes to `/proc/self/mem`, `madvise`, `mremap`, `shmat`, `seccomp`: not checked yet; planned for M7 (§9).
- Executable memory made by `mremap`, `shmat(SHM_EXEC)` or `personality(READ_IMPLIES_EXEC)`: not registered. This fails closed: transfers into such memory are violations.
- `mprotect` that removes `PROT_EXEC` from a `K_ANON` range: the entry stays until `munmap`. This is harmless, because the CPU faults on executing it anyway.
- The GTT holds 512 entries. A JIT making many separate regions fills it ("too many modules; not tracked"), and calls into the untracked regions are violations.

## 8. Deliberate limits: children and `/proc/self/exe`

binCFI's job is to protect **the process itself**: control flow inside it cannot be hijacked. Exec following (§3) is a convenience that extends protection to children where that is cheap and safe. It is not a guarantee: a process that can call `execve` with arguments of its choosing can start anything, whatever binCFI does with the child. The cases below are therefore limits by design, not bugs, and none is planned to change.

1. **A failed redirect falls back to the original exec**, in every mode (§3 step 5). If the loader or the store copy can't be executed (deleted, `E2BIG`, `ENOEXEC`), the child runs as it is, unprotected, even in `deny`.
2. **An empty loader path skips redirection** without a warning (§3, "Loader path"). Dynamic children then run as they are.
3. **A child started with a cleared environment** (`env -i`, `execle` with a minimal environment) does not inherit `BINCFI_UNINSTRUMENTED`, `BINCFI_STORE` or `BINCFI_FOLLOW_EXEC`. It runs with the defaults: `warn`, the default store, `follow`.
4. **`execveat` relative to a directory fd, and `fexecve`** (`AT_EMPTY_PATH`), are treated as children binCFI cannot follow: `deny` refuses them with `EACCES`, and `warn`/`quiet` run them as they are.
5. **`/proc/self/exe` in a direct launch** (`./prog.cfi`, kernel `PT_INTERP`) names the rewritten file, because the kernel answers and binCFI doesn't redirect it (§4). Programs that checksum themselves, or read a payload appended to their own file (PyInstaller, makeself archives), see the rewritten copy. Through the loader (`bincfi run`, followed children) the name is the original.

## 9. Self-protection: known gaps (to be closed in M7)

An attacker in a protected process has a memory-write primitive and can make CFI-compliant calls with chosen arguments. Exported functions such as `mprotect`, `madvise` and `open` are in every CALL table, and call-preceded gadget chains reach them. Such an attacker must not be able to switch binCFI's enforcement off. Today they can. These gaps were found in the M5 review; the fixes are planned in [design.md](design.md), M7 ("Self-protection").

**Holes in M5:**

| # | Attack | Effect |
|---|---|---|
| 1 | `madvise(link page, MADV_DONTNEED)` | The link page reverts to its zero file content: cross-module targets are let through ("not loaded by the binCFI loader"), and every syscall hook becomes a raw `syscall` |
| 2 | An icall or jump to a raw `syscall` instruction inside the vDSO | `K_VDSO` accepts any non-return transfer to any vDSO address; the vDSO has several `syscall` instructions. The result is a raw system call with chosen `%rax` |
| 3 | `mprotect`, `munmap` plus `mmap(MAP_FIXED)`, `mremap` or `shmat(SHM_REMAP)` on the state area, a link page or translated code | Forged GTT or MTT entries, or patched checks. These calls are not checked against binCFI's pages (`mremap`, `madvise` and `shmat` are not hooked at all) |
| 4 | `open("/proc/self/mem", O_RDWR)` plus `pwrite` | Writes read-only pages, the GTT included (the kernel forces the write) |
| 5 | A `seccomp` filter that fakes `mprotect`'s result, then any GTT update | The state area is not made read-only again |
| 6 | `io_uring` (`IORING_OP_MADVISE`, `IORING_OP_OPENAT`) | Holes 1 and 4 from inside the kernel, outside every hook |
| 7 | ld.so's own `mprotect` sites | Not hooked |

**Residual risks the M7 plan does not close:**

- **SROP:** `__restore_rt` is a valid target, and a forged signal frame sets `%rip` and `%rsp` at will.
- **Races with another thread that has a write primitive:**
  - the lookup routines store the translated target on the stack between the check and the jump;
  - `rt_dispatch` keeps its copy of the GTT entry on the stack;
  - the state area is writable for every thread during an update.
- **ptrace** from a child, after `prctl(PR_SET_PTRACER)`.
- **warn mode:** uninstrumented modules and executable memory are let-through zones, so the guarantees hold only in `deny`.
- **The store is writable by the user's own uid,** so a forged copy planted there affects later `dlopen`s and later processes. This is for the M6 design to settle.

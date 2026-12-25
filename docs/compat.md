# Supported systems and compatibility

This page records which Linux systems binCFI supports and how that is tested. It also lists what differs between glibc versions and the glibc and libgcc patterns binCFI relies on. Usage is in [usage.md](usage.md), the design in [design.md](design.md), and each version-specific fix in [cases.md](cases.md) under its ID.

## The floor: glibc 2.28

binCFI supports **x86-64 Linux with glibc 2.28 (August 2018) or later**, up to the current release, 2.44.

- **Why 2.28:** it is the first glibc with CET support: `ucontext_t.__ssp` and glibc's shadow-stack logic for `setjmp`/`longjmp`, contexts and `vfork`. binCFI's shadow stack (M5d) models itself on that logic. binCFI keeps its own context fields where every glibc's `ucontext_t` has room (cases.md SS-10), so programs built against older headers (manylinux2014 wheels, glibc 2.17) are followed too.
- **Coverage:** every mainstream release still in standard support ships 2.28 or later.

| glibc | Releases |
|---|---|
| 2.28 | RHEL 8 and its rebuilds (Rocky, Alma, Oracle) |
| 2.31 | Ubuntu 20.04 (ESM), Debian 11 (LTS ended 2026-08) |
| 2.34 | RHEL 9, Amazon Linux 2023 |
| 2.35 | Ubuntu 22.04 |
| 2.36 | Debian 12 |
| 2.38 | openSUSE Leap 15.6 |
| 2.39 | Ubuntu 24.04, RHEL 10 |
| 2.41 | Debian 13 |
| 2.43 | Ubuntu 26.04 |
| 2.44 (current, released 2026-07-25) | Fedora 45, Ubuntu 26.10 |

- **Left out:** RHEL/CentOS 7 (2.17), Ubuntu 18.04 (2.27), Amazon Linux 2 (2.26, end of life 2026-06-30) and SLES 12 (2.22). None is in standard support.
- **Programs built against older glibc run.** Vendor binaries and manylinux2014 wheels are built against glibc 2.17 headers and run on a supported system. They are tested ("Old-built programs" below).
- **Out of scope:** musl (Alpine), 32-bit programs, other architectures.

## What binCFI itself needs

binCFI runs on the system it protects: it rewrites with that system's tools and compiles its loader runtime there.

| Need | Minimum tested | Notes |
|---|---|---|
| Python | 3.12 | uv provides it on every distribution (`uv python install`). The distribution's own Python is not used. |
| GNU binutils (`as`, `readelf`) | 2.30 (RHEL 8) | binutils 2.34 to 2.47 are also tested. |
| gcc (the loader's runtime, `rt.c`) | 7.5 (openSUSE Leap 15.6) | GCC 7 has no `-fcf-protection` (cases.md TC-1); GCC 16 is handled too (TC-2). |
| Kernel | the test host's (6.18) | The roots below share the host's kernel. Kernels before 5.18 compute `AT_PHDR` differently; the writer's layout works with both (LDR-10). |

**Installing the loader** (`sudo bincfi install-loader`) works on every distribution. The `--apt-hook` option, which reinstalls the loader after glibc upgrades, exists only for apt (Debian, Ubuntu). On dnf and zypper systems, run `sudo bincfi install-loader --if-stale` after a glibc update. Until then, a stale loader warns at every start, and `deny` mode refuses to run anything.

## How it is tested

`scripts/roots.py` pulls each distribution's official container image (stdlib OCI client) into `~/.cache/bincfi/roots`. It installs the toolchain inside and runs binCFI and its tests there:

- the root runs under `unshare` and `chroot`;
- the repository and a portable Python 3.12 environment are bind-mounted;
- the test corpus is built by the root's own compilers.

No container runtime is needed. Tests never use the network.

```bash
python3 -I scripts/roots.py fetch --tier 1          # pull and set up the tier-1 roots (network)
python3 -I scripts/roots.py venv                    # the portable environment
python3 -I scripts/roots.py run NAME -- make -C $PWD/tests/corpus -j4
python3 -I scripts/roots.py pytest NAME [--corpus-from manylinux2014] [PYTEST ARGS]
```

**Tier 1: distributions as users run them.** Each has its own glibc patches, compilers and build flags. glibc, GCC and binutils versions:

| Root | glibc | GCC | binutils | Root | glibc | GCC | binutils |
|---|---|---|---|---|---|---|---|
| rocky8 | 2.28 | 8.5 | 2.30 | leap15.6 | 2.38 | 7.5 | 2.45 |
| ubuntu20.04 | 2.31 | 9.4 | 2.34 | ubuntu24.04 | 2.39 | 13.3 | 2.42 |
| debian11 | 2.31 | 10.2 | 2.35 | rocky10 | 2.39 | 14.4 | 2.41 |
| rocky9 | 2.34 | 11.5 | 2.35 | debian13 | 2.41 | 14.2 | 2.44 |
| al2023 | 2.34 | 11.5 | 2.41 | ubuntu26.04 | 2.43 | 15.2 | 2.46 |
| ubuntu22.04 | 2.35 | 11.4 | 2.38 | fedora45 | 2.44 | 16.2 | 2.47 |
| debian12 | 2.36 | 12.2 | 2.40 | | | | |

**Tier 2: every glibc once.** Fedora 29 to 44 ship glibc 2.28 to 2.43, one version each, with GCC 8.3 to 16.2 and clang 7 to 22.

**Old-built programs.** The corpus is built in a manylinux2014 image (glibc 2.17 headers, GCC 10.2) and in Rocky 8 (glibc 2.28, GCC 8.5). It runs in every newer root (`roots.py pytest NAME --corpus-from manylinux2014|rocky8`). The manylinux2014 programs need only `GLIBC_2.2.5` symbols.

**What runs in each root:**

- `bincfi install-loader`;
- the default suite (unit, corpus end-to-end, ground truth, loader, system calls, hijack tests), the app suite (`--apps`) and the pairing tracer (`--pairing`);
- the old-built corpus;
- coreutils `make check` (`scripts/coreutils_check.py`);
- libstdc++'s test suite in both launches (`scripts/libstdcxx_check.py --launch both`: GCC 13.3's tests, built by the root's g++).

**Static checks per root:**

- `scripts/scan_system.py` over the library and program directories (analysis failures, unlabelled jumps, misaligned candidates);
- `scripts/fde_truth.py` on libc and libstdc++;
- `scripts/anchor_report.py` (the patterns below).

**CI:** the `roots` job of `.github/workflows/extended.yml` runs the default suite and the manylinux2014 corpus in roots on a GitHub runner. It runs tier 1 weekly, and tier 2 on demand.

## Results

**With M5d's shadow stack (2026-12-24): every suite passes on every root, tier 1 and tier 2.** Each root ran `scripts/anchor_report.py`, `bincfi install-loader`, the default suite with `--apps --pairing`, the corpus built against glibc 2.17 (manylinux2014) and 2.28 (rocky8), coreutils `make check` and libstdc++'s test suite in both launches. Every return was checked against the shadow stack, with no table fallback.

| Root | glibc | Missing anchors | pytest passed | Old-built 2.17 / 2.28 | coreutils known / unexpected | libstdc++ pass | libstdc++ known differences |
|---|---|---|---|---|---|---|---|
| rocky8 | 2.28 | 0 | 1036 | 325 / – | 5 / 0 | 4015 | |
| ubuntu20.04 | 2.31 | 0 | 1148 | 325 / 649 | 5 / 0 | 4512 | self-move, 84110 |
| debian11 | 2.31 | 0 | 1148 | 325 / 649 | 5 / 0 | 4756 | |
| rocky9 | 2.34 | 0 | 1037 | 325 / 649 | 6 / 0 | 4909 | |
| al2023 | 2.34 | 0 | 1035 | 325 / 649 | 6 / 0 | 4953 | |
| ubuntu22.04 | 2.35 | 0 | 1150 | 325 / 649 | 5 / 0 | 4975 | |
| debian12 | 2.36 | 0 | 1150 | 325 / 649 | 5 / 0 | 5029 | |
| leap15.6 | 2.38 | 0 | 1031 | 325 / 649 | 5 / 0 | 3996 | self-move |
| rocky10 | 2.39 | 0 | 1038 | 325 / 649 | 6 / 0 | 5125 | |
| ubuntu24.04 | 2.39 | 0 | 1187 | 325 / 649 | 5 / 0 | 5187 | |
| debian13 | 2.41 | 0 | 1184 | 325 / 649 | 5 / 0 | 5172 | |
| ubuntu26.04 | 2.43 | 0 | 1039 | 325 / 649 | 5 / 0 | 5159 | |
| fedora45 | 2.44 | 0 | 1038 | 325 / 649 | 6 / 0 | 5137 | |
| fedora29 | 2.28 | 0 | 1034 | 325 / 649 | 5 / 0 | 3999 | self-move |
| fedora30 | 2.29 | 0 | 1035 | 325 / 649 | 5 / 0 | 4484 | self-move, 84110 |
| fedora31 | 2.30 | 0 | 1035 | 325 / 649 | 5 / 0 | 4484 | 84110 |
| fedora32 | 2.31 | 0 | 1036 | 325 / 649 | 5 / 0 | 4747 | 84110 |
| fedora33 | 2.32 | 0 | 1035 | 325 / 649 | 5 / 0 | 4749 | 84110, poll |
| fedora34 | 2.33 | 0 | 1035 | 325 / 649 | 5 / 0 | 4879 | |
| fedora35 | 2.34 | 0 | 1035 | 325 / 649 | 5 / 0 | 4879 | |
| fedora36 | 2.35 | 0 | 1035 | 325 / 649 | 5 / 0 | 4997 | |
| fedora37 | 2.36 | 0 | 1037 | 325 / 649 | 5 / 0 | 5017 | |
| fedora38 | 2.37 | 0 | 1038 | 325 / 649 | 5 / 0 | 5131 | |
| fedora39 | 2.38 | 0 | 1039 | 325 / 649 | 5 / 0 | 5145 | |
| fedora40 | 2.39 | 0 | 1039 | 325 / 649 | 5 / 0 | 5129 | |
| fedora41 | 2.40 | 0 | 1038 | 325 / 649 | 6 / 0 | 5128 | |
| fedora42 | 2.41 | 0 | 1039 | 325 / 649 | 6 / 0 | 5121 | |
| fedora43 | 2.42 | 0 | 1038 | 325 / 649 | 6 / 0 | 5117 | |
| fedora44 | 2.43 | 0 | 1038 | 325 / 649 | 6 / 0 | 5137 | |

- **Old-built:** rocky8's own build is the 2.28 corpus, so it runs only the 2.17 one.
- **coreutils "known":** tests that also differ on the host: 3 or 4 that build an `LD_PRELOAD` shim (M6; `df/no-mtab-status` runs only where the root has what it needs), and 2 that set gdb breakpoints in `tail` (M7).
- **libstdc++ known differences** (`scripts/libstdcxx_check.py` `KNOWN_ANY`, each varying natively too):
  - "self-move": a use after free in older libstdc++'s self-move assignment (`unordered_set`; on Leap also `list`, which crashed natively 1 run in 40);
  - "84110": an uninitialized read in GCC < 12's regex scanner;
  - "poll": a timing ratio.

  Tests whose output varies, flaky tests and tests that behave as under the system's `ld.so T` (AL2023's and Leap's newer libstdc++ with older headers) are not differences.
- **Found on the way:** earlier runs of the matrix found two bugs, fixed with tests:
  - SS-11, in M5d: a signal to a thread before it had its own shadow stack (glibc 2.28 to 2.31's `pthread_create`);
  - JT-17, an older jump-table bug: the result depended on the hash seed.

  A review then found SS-12, in M5d. cases.md has all three.

**Before M5d (M5e, 2026-12-23): every suite passed on every root, tier 1 and tier 2.** The remaining differences from the original program were the ones the host has too:

- coreutils tests that use `LD_PRELOAD` shims (M6);
- gdb breakpoints in rewritten code (M7).
- libstdc++ tests whose outcome varies natively too: undefined behaviour that depends on the heap's or the stack's layout in older libstdc++, and timing bounds. `scripts/libstdcxx_check.py` lists them with their reasons (`KNOWN_ANY`).

The test counts per root differ with what each distribution ships: 1,030 to 1,190 pytest tests pass (the rest skip), and 4,400 to 5,500 libstdc++ tests run (the rest do not compile with older g++). PROGRESS.md has the run logs' summaries.

**Static sweep, all 29 roots** (M5e; M5d's one analysis change, JT-17, leaves libc, ld.so, libstdc++, python3.12, perl and seven other large modules unchanged):

- no analysis failure;
- 0 boundary differences and 0 missed return addresses against the unwind tables in libc and libstdc++;
- unlabelled jumps and misaligned candidates only of the explained kinds (cases.md, "Open cases and explained residue").

## What differs between versions

Every difference below is handled: the fixes are in cases.md, with a test each.

**The loader (ld.so)**

- glibc before 2.33 has no `ld.so --argv0`: binCFI emulates it (LDR-13).
- Before 2.34, ld.so cannot run a static program (it maps it and crashes). The runtime runs the program's store copy instead, as 2.34 and later re-execute it (LDR-15).
- Before 2.35, a lazy TLS descriptor stub (TGT-9) and `_dl_tlsdesc_resolve_hold`'s address-as-displacement (explained residue) exist.
- RHEL and Fedora keep ld.so's symbol table, so the file is longer than its image (LDR-10). The kernel can place the vDSO in a hole of an image it maps (LDR-9, LDR-11).
- Fedora builds coreutils non-PIE with debug information, so a copy has a hole before its new segments. Both launches reserve it, the kernel's and ld.so's (LDR-26).

**libc's layout**

- Before 2.34, libpthread, libdl, librt and libutil are separate modules, and NSS `files` and `dns` are modules too (DEP-3).
- glibc 2.28's `sigaction` loads its system-call number through `%ecx`: hooked as non-constant, same hook.
- Before 2.34, `pthread_create` uses `clone`, which passes no stack size: a thread's shadow stack is sized from `RLIMIT_STACK`, as the kernel sizes it under CET. From 2.34, `clone3` passes the thread's stack size, and its shadow stack is as large (SS-13). The difference shows only under `ulimit -s unlimited` with an address-space limit.
- glibc 2.28 to 2.35's SSSE3 `memmove` jumps through the register a jump table set (JT-16). This matters on CPUs without AVX, or with AVX turned off by a tunable.
- From 2.35, libgcc 12 and later find unwind tables only through `_dl_find_object`, which answers from ld.so's link maps; rtld's own map ends below the loader copy's new code (LDR-19).
- From 2.41, every cancellable system call is made at one site with the number in a register. Cancelling a blocked thread there depends on the interrupted address (LDR-18).
- glibc 2.44 reads the pointer guard through the GOT.

**Compilers and libraries**

- GCC 7 has no `-fcf-protection` and no `endbr64` (TC-1, TC-4).
- GCC 12 and older reject C23 forms that newer GCC accepts in rt.c under `-std=gnu11` (TC-6).
- GCC 16 calls `memcpy` through the GOT in rt.c (TC-2), and keeps a table base across a TLS descriptor call (JT-15).
- libgcc 8 and 10 reach a jump-table dispatch only through another table (JT-11).
- clang 7 reads a lookup array from index 1 (JT-12).
- GCC 8's noreturn calls end a jump-table walk (JT-13).
- libffi 3.1 places a table right after its jump (JT-14). libffi before 3.3 passes the carry flag (LDR-14). libffi 3.5 has static trampolines (LDR-12).
- openSUSE's libicudata has no code at all (RW-9).

**JIT engines** (design.md, "JIT engines"; every root that has them, checked statically, and by running where noted)

- PCRE2 10.32 to the current one verifies as an engine in every root (8-, 16- and 32-bit libraries). 10.34 to 10.39 (Ubuntu 20.04 and 22.04, Debian 11, Fedora 30–34) make two allocation calls, `mmap` then `mprotect`, both RWX (JIT-3; run in the Ubuntu 22.04 root). The allowed set is 10 functions in Ubuntu's builds, 22 to 25 in the others (JIT-6: a library's `e_entry` is not in it).
- CPython's perf trampolines: libpython 3.12 to 3.15 verifies everywhere, and so do Debian's and Ubuntu's `python3.12` to `python3.14`, which hold the interpreter; Fedora's and RHEL's are launchers linked to libpython (JIT-5). From 3.13 other R|X requests exist (perf_jit's jitdump mapping, the experimental JIT): they stay denied, and the trampoline's own call is told apart by the trampoline it copies, read directly, through the GOT or as an immediate, and in Debian's PGO build from a function's cold part (JIT-4; `-X perf` run in the Debian 13 and Ubuntu 26.04 roots). Python 3.11 and older have no perf trampolines.

**Distribution layouts:** Debian multiarch and lib64 library directories, merged and non-merged /usr, and RPM's ld.so.conf. A plugin found by its soname alone, as RHEL 8's hawkey test module is (DEP-4).

**Explained residue, not differences in behaviour**

- **A function placed after a call to a noreturn function** is in the RET table: glibc 2.41 and 2.44, built without CET padding, put `_exit` right after `_Fork`'s `call __stack_chk_fail`.

## The glibc and libgcc patterns M5d relies on

M5d follows `setjmp`/`longjmp`, contexts, `vfork`, signals and C++ unwinding on its software shadow stack (design.md, M5d; `analysis/anchors.py` finds the anchors, `scripts/anchor_report.py` reports them).

**How it anchors:**

- on exported entry points, public structure layouts and system-call numbers;
- on instruction shapes only where no symbol exists, keyed on source-level constants.

**When an anchor fails:** a build where an anchor does not verify gets that feature "not followed". It is admitted with a rewrite warning and fails closed.

**The patterns** (design.md, M5d):

| # | What binCFI follows | Anchored on |
|---|---|---|
| P1 | `setjmp` saves the shadow-stack pointer | every exit of a function with P8's setjmp signature |
| P2 | `longjmp` unwinds or switches the shadow stack | the exported `longjmp` family records it; the final jump of the internal `__longjmp` (P8) commits it |
| P3 | the fields binCFI keeps beside CET's | in a `ucontext_t`, the last 48 bytes of `__fpregs_mem` (+0x378), in every glibc's layout, not CET's `__ssp` (+0x3a8, only with glibc 2.28 or later headers; cases.md SS-10). In a `jmp_buf`, +0x60, not CET's +0x58, which ld.so's and static libc's longjmp act on unguarded (cases.md SS-4) |
| P4 | `getcontext` saves | its exported entry |
| P5 | `setcontext`, `swapcontext` switch | their entries record; the context return (`push; ret`) commits |
| P6 | `makecontext` builds a new shadow stack | its entry and exits, ABI fields only |
| P7 | `vfork` | system call 58 |
| P8 | glibc's pointer-mangling signature | `rol`/`ror $0x11` with the pointer guard |
| P9 | libgcc drops the frames an exception unwinds | the `eh_return` exit (`mov REG,%rsp`, then `pop %rcx; jmp *%rcx` or `ret`) and the call-site tables |
| P10 | libgcc's phase-2 return-address check | not reproduced: strict returns enforce the same |
| P11 | signals | the kernel's signal frame |
| P12 | pthread cancellation's C cleanup buffers | they reach P2's hooks (`__longjmp_cancel`, or `longjmp`'s alias before 2.34); the saved value is validated (cases.md SS-5) |

**What `scripts/anchor_report.py` found, static, per root:**

| Pattern | 2.28 RHEL 8 | 2.31 Ubuntu 20.04 | 2.31 Debian 11 | 2.34 to 2.43 | 2.44 Fedora 45 |
|---|---|---|---|---|---|
| P1 setjmp, P2 longjmp, P4 getcontext, P6 makecontext, P7 vfork | found | found | found | found | found |
| P5 context return (setcontext, swapcontext) | found | found | found | found | found |
| P8 pointer guard in libc | `%fs:0x30` | `%fs:0x30` | `%fs:0x30` | `%fs:0x30` | through the GOT |
| P9 libgcc's `eh_return` exit | `pop %rcx; jmp *%rcx` | same | `ret` (libgcc 10 without CET) | `pop; jmp` | `pop; jmp` |
| P12 `__libc_siglongjmp` alias at `longjmp` | alias | alias | alias | none | none |

**Tier 2 (Fedora 29 to 44):**

- P1 to P11 are found on every version.
- P12's alias appears on 2.28 to 2.33 only.
- The guard is `%fs:0x30` up to 2.43.
- libgcc exits by `pop %rcx; jmp *%rcx` everywhere (Fedora's libgcc has CET from GCC 8).

**What M5d does with them:**

- **P8:** the guard operand may be `%fs:0x30`, a RIP-relative global (ld.so) or a GOT-loaded pointer; the signature is keyed on `rol`/`ror $0x11` and the jmp_buf offsets only.
- **P9:** both exit forms are handled: after `mov REG,%rsp` binCFI pops the unwound frames; the `ret` form is then checked as a jump.
- **P12:** cancellation's longjmps are treated as any other; the saved value is validated, so no name is needed.
- **P5:** in builds without CET, `setcontext`'s final `ret` lies past its first FDE, so the anchor uses the symbol's size too.
- **P7:** glibc 2.28 to 2.33's `vfork` ends in `push %rdi; ret` after popping its return address into %rdi at entry: an ordinary return (cases.md SS-9).
- **libpthread before 2.34:** its `longjmp` and `_Unwind_Resume` forward to libc's and libgcc's, which carry the anchors (cases.md SS-8).

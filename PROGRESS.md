# 项目进度 / Project Progress

> 这份文件是本项目的持久记忆。每个新对话开工时先读它,收尾时更新它。
> This file is the project's persistent memory. Read it at the start of each session; update it at the end.

_最后更新 / Last updated: 2026-12-18 (M2 done)_

## 已完成 / Done

- 2026-12-18: 初始化项目骨架(CLAUDE.md, PROGRESS.md, git 仓库)/ Project scaffold created (CLAUDE.md, PROGRESS.md, git repo)
- 2026-12-18: Obtained the paper. The 2013 BinCFI code (GPLv2) is not used: binCFI is a clean implementation from the paper (CLAUDE.md, Provenance).
- 2026-12-18: 设计与里程碑计划获批,存为 `docs/design.md` / Design and milestone plan (M0–M7) approved, saved as `docs/design.md`
- 2026-12-18: M0 部分完成 / M0 partly done: uv 0.14 in `~/.local/bin`; `pyproject.toml` (capstone 5, pyelftools 0.33, LIEF 1.0, pytest; ROPgadget only in optional `eval` group); CLI stub; test corpus sources (15 programs + plugin) and matrix Makefile; e2e harness with original-file hashing; 7 unit tests pass (commit `3162a72`)
- 2026-12-18: M0 完成 / M0 done: corpus builds in all 8 configs ({gcc 13, clang 18} x {PIE, non-PIE} x {O0, O2}); 384 baseline tests pass (runs, deterministic, .gt build behaves the same).
- 2026-12-18: M1 完成 / M1 done (exit criterion met):
  - Modules: `elf/reader.py`, `analysis/eh.py`, `disasm/{insn,sweep}.py`, `analysis/{targets,jumptables,module,report}.py`; CLI `bincfi analyze <elf> [-o out.json] [--json]`.
  - Ground truth (`tests/groundtruth.py`, `tests/analysis/test_groundtruth.py`), all on the stripped binaries:
    - Corpus, 136 modules vs `.gt` (symbols + `--emit-relocs`): 0 instruction-boundary differences in 2360 functions; 0 missed return addresses; 0 missed address-taken code; 0 missed jump-table targets (346); no reachable instruction or target inside data.
    - libc (3778 functions) and ld.so (292) vs libc6-dbg symbols: 0 boundary differences, 0 missed RAs (`____longjmp_chk` excluded: its linear decode is wrong, the analysis is right).
    - coreutils (105 binaries) vs Ubuntu debuginfod symbols (`scripts/fetch_debuginfo.py` fills `~/.cache/bincfi/debuginfo/`): all pass.
  - Precision: ~4 extra return addresses per corpus binary (after noreturn calls, and in `.init`, which has no symbol size); libc 923 extra RAs of ~14.6k.
  - Robustness: all 863 system ELF files up to 12 MB analyze without error; only 3 candidate targets are not instruction boundaries (2 from python3.12's non-PIE constant scan, 1 `lea table-8` in libnettle), all data, all excluded.
  - 703 tests pass (`uv run pytest`, ~80 s). Committed as `b2c3291`.
- 2026-12-18: M2 完成 / M2 done (exit criterion met):
  - Modules: `rewrite/{emit,mtt,assemble,overlay,rewriter}.py`, `runtime/lookup.s`, `elf/writer.py`; CLI `bincfi rewrite <elf> -o <out> [--keep-asm DIR] [--original-code int3|keep]`.
  - Corpus: all 128 executables (8 configs x 16) rewritten behave the same as the originals (original libraries), originals unchanged by hash.
  - System coreutils (Ubuntu's CET-enabled -O2 builds): all 104 binaries rewritten; `--version`/`--help` and 42 workloads identical.
  - coreutils 9.4 `make check` (`scripts/coreutils_check.py`, built from source under `~/.cache/bincfi/coreutils`): original 516 pass / 1 fail / 128 skip; rewritten 513 / 1 / 131. The only differences are 3 tests that set a gdb breakpoint inside the program and skip themselves when it is not hit (translated code runs elsewhere); the 1 failure (df/skip-rootfs) fails in both (WSL mounts).
  - python3.12 (non-PIE, 776k instructions): rewritten in ~20 s; a mixed workload (json, re, decimal, sqlite3, zlib, threads, exceptions) gives identical output.
  - Hijack tests (`tests/security/`, gcc PIE/non-PIE x O0/O2): corrupted function pointer into a function body, smashed return address into a function body, indirect call to a return address all end in `binCFI: CFI violation` + SIGABRT. Return into another module (libc `_exit`) is let through in M2 by design: strict xfail until M3.
  - Shape tests (`tests/unit/test_rewrite_shapes.py`): transparent calls, all indirect-call operand forms, jump table in a leaf function with live red zone and flags, `ret imm16`, loop/jrcxz, branch over a lock prefix, violations, and ~2,300 signals delivered during lookups.
  - Overhead (not yet optimised): CPU-bound python loop 0.11 s -> 0.60 s (5.5x); tight call/jump-table/ret loop ~6x.
  - 1322 tests pass, 8 xfail (`uv run pytest`, ~110 s; corpus, coreutils and hijack e2e run in both `--original-code` modes). coreutils `make check` passes in both modes (same 3 known gdb skips).

## 进行中 / In Progress

- Nothing in progress. M2 work is uncommitted (last commit `b2c3291`, M1).

## 下一步 / Next

- M3: rewrite ld.so; GTT + `_dl_debug_state` hook; store + open-time swap; module check (quiet/warn/deny); `bincfi run`/`audit`. The xfail cross-module hijack test must start passing.
- Decide when to work on overhead (5.5x on CPU-bound python). Suspected causes, unmeasured: every return and indirect branch funnels through one shared `jmp *` per lookup routine (one BTB entry for all returns); `ret $128` for indirect jumps unbalances the return stack buffer; every return does a hash lookup (transparent calls). Candidates: per-site lookup stubs with their own final jump, a per-site inline cache, translated jump tables for resolved CC sites.
- Open question (policy, carried from M1; needs the GTT, so M3/M4): measure how often indirect tail calls (`jmp *%rax`, ~190 sites in python3.12) reach another module's exported-only functions; the paper's IJ class excludes ES. Also `jmp rax` after loading a GOT slot (crt's `deregister_tm_clones`) targets another module's function.
- Agreed (2026-12-18): use `endbr64` in IBT-marked modules (a) as a validation check: every CALL-class target starts with endbr64 or is explainable (notrack jump-table targets, signal restorers); run across the system's ELF files to find analysis false positives; (b) as strong disassembly anchors. Not as the target set (coarser than CK, no RA/CC, not universal, never enforced in Linux userspace).
- Precision (optional): noreturn detection would remove most extra RAs, and the overlay's remaining int3 fallbacks (return sites after noreturn calls squeezed against the next function).
- Performance (not urgent): Capstone detail decoding is ~70k insns/s; python3.12 (776k insns) ~13 s, libgtk ~35 s. If it matters (bincfid, prewarm), decode boundaries with `disasm_lite` and add detail lazily.

## 关键决策及原因 / Key Decisions & Rationale

> 记录"为什么"选了某个方案——几个月后你和 Claude 都会忘记当初的理由。
> Record the "why" behind each choice — months later, both you and Claude will have forgotten the reasoning.

| 日期 / Date | 决策 / Decision | 原因 / Rationale |
| --- | --- | --- |
| 2026-12-18 | Python 3.12 + uv; Capstone/pyelftools/LIEF; GNU as for reassembly | User choice; single language instead of Perl + Python 2.7; structured disassembly instead of parsing objdump text |
| 2026-12-18 | Phase 1 rewrites exe + all libs + ld.so | Matches the paper ("we transform all shared libraries, including glibc and ld.so") |
| 2026-12-18 | ld.so changes as binary hooks (`_dl_debug_state`, openat wrapping), not a glibc source patch | Works on the stock distro ld.so and survives glibc updates; source patch kept as fallback |
| 2026-12-18 | Cross-module CFI via GTT in ld.so, class-preserving (Figure 2) | An overlay-only design would allow ret-to-libc across modules |
| 2026-12-18 | Content-addressed store + open-time fd swap; never instrument in place | User requirement: originals and rewritten binaries must both keep working |
| 2026-12-18 | Uninstrumented-module modes quiet/warn/deny/wait; `wait` uses a per-user Unix-socket service (`bincfid`) | Detecting missed libraries at load time inside ld.so; inotify can't see loads or act in time |
| 2026-12-18 | Special syscall handling (execve etc.) is M5, after libraries | Its hooks live in libc's syscall sites and exec redirection needs the store and ld.so |
| 2026-12-18 | Repo-local git identity uses the GitHub noreply address | Keeps the personal email out of commits |
| 2026-12-18 | Signal-frame FDEs (augmentation `S`) anchor at start+1 | glibc's `__restore_rt` FDE starts one byte early, inside the preceding nop, for the unwinder's pc-1 lookup |
| 2026-12-18 | A branch that skips only legacy prefixes (glibc `je 1f; lock; 1: cmpxchg`) splits the instruction into a `.byte` prefix record + the bare instruction | Both entry points are real code; boundaries stay non-overlapping and GNU as can emit it with a label in between. Rewriter must keep the prefix adjacent, or drop it if the instruction is replaced |
| 2026-12-18 | Direct branch to address 0 is not a disassembly error | Static(-PIE) binaries resolve calls to undefined weak functions to 0 (guarded `if (fn) fn()`); the rewriter must make these trap |
| 2026-12-18 | Error correction: gaps never cover anchors; branches from code reachable from strong anchors win over gaps; gap ends also use direct-branch targets from trusted code; undecodable derived anchors are rejected for good | Without these, one correct gap (data table) cascaded into 395 KB of real code in libgcrypt. Each round adds an anchor, rejects one, or adds anchor-free gap bytes, so the loop terminates |
| 2026-12-18 | Jump tables: the paper's backward CFG walk (≤50 insns/path) to `CE2 + *(CE1 + s*Ind)`, freezing the scaled index at the load; bound from `cmp`/`ja` if found, else read until an entry is not an instruction boundary or the next referenced object starts | Pattern matching missed cross-block dispatch (vfprintf computed goto) and code-label bases. Freezing the index keeps `sub $k` normalisation from shifting the table |
| 2026-12-18 | Every instruction inside an .eh_frame range counts as reachable (in addition to reachability from anchors and targets) | One missed jump table in coreutils `od` hid the case blocks behind it, dropping 39 return addresses and a second table. FDEs are compiler metadata for code; no gap byte was ever found inside one |
| 2026-12-18 | A `lea`/`mov $imm` of a code address whose register is only dereferenced (never stored, copied, passed or branched through) is a data pointer, not CK | Otherwise a table placed after a `ret` becomes a target and a reachability root, and the M2 overlay would overwrite data the program reads (corpus `datatext`) |
| 2026-12-18 | Jump-table walker: index frozen wherever a scaled register appears in a load address; `cdqe` makes a 32-bit load signed; registers left at the end of the 50-instruction window are looked up long-range (register-only search, all definitions must agree on one constant) | gcc -O0 scales the index with a separate `lea`; coreutils hoists the table base into a callee-saved register before the getopt loop |
| 2026-12-18 | Ground truth: corpus `.gt` builds; libc/ld.so from libc6-dbg; other packages from Ubuntu debuginfod, cached outside the repo, never fetched by tests | Independent of the analysis; tests stay offline and skip when debug files are missing |
| 2026-12-18 | Policy kept as in the paper: IJ → RA∪EH∪CK∪CC (no ES) | Paper §3. Concern: indirect tail calls are very common in x86-64 -O2 code (190 `pop; jmp rax` sites in python3.12 alone); a tail call to another module's exported-only function would be a false violation. Measure in M2/M4 before deciding |
| 2026-12-18 | ELF output by our own append-only writer, not LIEF (LIEF dropped from dependencies) | LIEF's segment insertion shifts the contents of ET_DYN files (PT_INTERP 0x318 -> 0x1318, code 0x1000 -> 0x2000) without patching RIP-relative code; every original address must stay put. Appending a PT_LOAD and moving the program header table into it is ~150 lines |
| 2026-12-18 | Translated code is one GNU as section; original addresses are `__bincfi_base + addr` with `__bincfi_base` section-relative | `as` resolves everything (no linker, no relocations) and the result is position independent; checked: the object has no relocation sections |
| 2026-12-18 | Lookup protocol: `call __bincfi_<kind>; .long site`; ret/plt/icall keep scratch below %rsp and end in `jmp *-8(%rsp)`; ijmp moves below the red zone and ends in `ret $128` | Function-boundary transfers have a dead red zone and dead flags; indirect jumps may sit in leaf functions with live red-zone data and flags. All live state stays within 128 bytes below %rsp, which signal delivery skips; `ret $128` restores %rsp and jumps atomically |
| 2026-12-18 | Transparent direct calls: `push imm32` (non-PIE) or `call next; subq $delta,(%rsp)` (PIE), then jmp; indirect calls carry the original return offset in the site record | No scratch register needed; the callee and unwinder see original return addresses |
| 2026-12-18 | Overlay writes jmp/int3 only over reachable instructions and nop/int3 padding runs that end at live code; unreachable "instructions" stay as they are | The sweep decodes data after a `ret` as unreachable code (corpus datatext table, which even contains 90/cc bytes); overwriting it broke the program. Only unchecked branches could reach those bytes once the process is fully rewritten |
| 2026-12-18 | A target without room for a jmp runs its original instructions in place and falls through into the next target's jmp (stopping at any control transfer); int3 only when that fails | Ordinary instructions are copied verbatim and RIP-relative ones are correct at their original address, so this is equivalent. Needed in practice: coreutils `id` returns from libc (via `atexit` tail-jumping into `__cxa_atexit`) to a 1-byte `nop` return site right before a jump-table target |
| 2026-12-18 | Entry point, DT_INIT/DT_FINI and init/fini arrays are always CK; lazy-binding GOT initial values (PLT `push n; jmp PLT0` tails) are CK | `_start` usually has an FDE and was dropped from CK, so the kernel's jump to it would hit int3; with lazy binding the first PLT jump goes to the PLT tail through the CALL table |
| 2026-12-18 | `--original-code int3\|keep`: target jumps, islands, chains and int3 fallbacks are written in both modes; `int3` also overwrites the other reachable/padding bytes, `keep` leaves every other byte as it was (header flags bit 1). Islands prefer nop/int3 padding. Default `int3` until M4 | User decision: keeping the original code is safe when CFI is enforced everywhere, since no checked transfer reaches a non-target original address; `keep` preserves all data in code without relying on the analysis (e.g. `ls`: 6,614 bytes changed instead of 85,478; a kCFI program whose hash `int3` destroys runs in `keep`). Default stays `int3` while libraries are original (CFI not yet complete) and to make analysis misses fail loudly |
| 2026-12-18 | Jump tables inside code are always preserved by the overlay (both modes), as are RIP-relative read operands | Design requirement (user). Before, tables survived only because the sweep classified them as gaps or unreachable; a table right after a noreturn call decodes as reachable code from the return address and was overwritten (test_overlay). Compilers put tables in .rodata: none of the 452 tables in libc/libcrypto/libm, nor ls/sort/ld.so, is inside code |
| 2026-12-18 | Compiler forward-edge CFI: clang `cfi-icall`/`cfi-vcall` binaries rewrite and keep their checks (they compare pointer values, which transparent calls keep original); kCFI (`-fsanitize=kcfi`) binaries are **detected and refused** (`analysis/kcfi.py`, `rewrite` exits 2) | kCFI checks read a type hash from the code before the callee through a register; the overlay can overwrite it (seen: a return address after a noreturn call made the preamble reachable, then an island landed on the hash), and the data-pointer heuristic reads the hash load as a data use. User decision: unsupported, keep the design simple. No Ubuntu 24.04 binary uses kCFI (byte scan of 3,170 ELF files); gcc 13 has neither kCFI nor VTV (built with --disable-vtable-verify) |
| 2026-12-18 | Known M2 limitations: gdb breakpoints in rewritten code do not hit (3 coreutils tests skip); cross-module targets are let through (M3); signal-context rip and unwinding from inside translated code see translated addresses (M7 .eh_frame) | Recorded so later milestones pick them up |

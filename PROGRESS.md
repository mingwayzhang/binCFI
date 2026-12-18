# 项目进度 / Project Progress

> 这份文件是本项目的持久记忆。每个新对话开工时先读它,收尾时更新它。
> This file is the project's persistent memory. Read it at the start of each session; update it at the end.

_最后更新 / Last updated: 2026-12-18 (M1 done)_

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
  - 703 tests pass (`uv run pytest`, ~80 s).

## 进行中 / In Progress

- Nothing in progress. M1 work is uncommitted (last commit `3162a72`, M0 scaffold).

## 下一步 / Next

- M2: rewrite executables (emit GNU as with one label per instruction, lookup stubs, MTTs, LIEF writer + `PT_BINCFI`, overlay, `bincfi rewrite`), e2e on the corpus and coreutils.
- Open question for M2 (policy): measure how often indirect tail calls (`jmp *%rax`, ~190 sites in python3.12) reach another module's exported-only functions; the paper's IJ class excludes ES. Also `jmp rax` after loading a GOT slot (crt's `deregister_tm_clones`) targets another module's function.
- Precision (optional): noreturn detection would remove most extra RAs.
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

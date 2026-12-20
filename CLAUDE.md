# CLAUDE.md

> Claude Code 每个新对话会自动读取本文件。把项目的常驻信息(架构、约定、命令)写在这里,不必每次重复。
> Claude Code auto-loads this file at the start of every conversation. Put the project's standing context (architecture, conventions, commands) here so it doesn't need repeating.

## 项目概览 / Project Overview

<!-- 一两段话说明这个项目是做什么的、目标是什么。/ One or two paragraphs: what this project is and its goal. -->
binCFI:用静态二进制重写为 x86-64 ELF(PIE 与非 PIE)加上控制流完整性(CFI),是 BinCFI(USENIX Security 2013)的现代重写版。
binCFI adds control-flow integrity to **x86-64 ELF** executables (PIE and non-PIE), all their shared libraries, and `ld.so`, by static binary rewriting. It is a from-scratch reimplementation of BinCFI (USENIX Security 2013), which only supported 32-bit x86.

- **Design and milestones (M0–M7):** [docs/design.md](docs/design.md) is the approved plan; read the section relevant to the current milestone, not the whole file.
- **Hard rules:** original files are never modified (rewritten copies go to a store); no glibc source patches (ld.so changes are binary hooks); 32-bit is out of scope.

## Provenance: a clean implementation

binCFI is a new implementation, written from the published paper and this repository's own design (docs/design.md). It does not follow, port or reuse the 2013 BinCFI code, which is licensed under GPLv2. Do not consult, copy or adapt that code; work from the paper, the ELF/x86-64 specifications and the behaviour of the binaries themselves. binCFI is licensed BSD-2-Clause, with its embedded runtime under 0BSD (LICENSE).

## 技术栈 / Tech Stack

<!-- 语言、框架、主要依赖、运行环境。/ Languages, frameworks, key dependencies, runtime. -->
- Python 3.12, managed with **uv** (`~/.local/bin/uv`); tests with pytest.
- Capstone 5 (disassembly), pyelftools (ELF/DWARF reading), GNU binutils 2.42 (`as` assembles the translated code; `ld`, `objdump`, `readelf` in tests). ELF output is our own append-only writer (`elf/writer.py`); LIEF was dropped because it moves original bytes.
- Runtime pieces injected into binaries: hand-written x86-64 assembly (lookups) and freestanding C (ld.so hooks, no libc).
- Target system: Ubuntu 24.04 (WSL2), glibc 2.39, kernel 6.x.

## 目录结构 / Project Structure

<!-- 主要目录及其职责。/ Key directories and what lives in each. -->
```
src/bincfi/      the tool: cli.py, store.py, deploy.py, elf/ (reader, writer), disasm/, analysis/, rewrite/ (emit, mtt, assemble, overlay, rewriter, ldso), runtime/ (lookup.s; ldso/rt.c + rt.s: the loader's runtime), daemon/ (later)
tests/unit/      unit tests
tests/e2e/       harness.py (run original vs rewritten, hash originals) and end-to-end tests
tests/analysis/  ground-truth tests (corpus .gt builds, libc6-dbg, debuginfod symbols); helper in tests/groundtruth.py
tests/security/  hijack tests: corrupted pointers must end in a CFI violation (within and across modules)
tests/modcheck/  the instrumented loader: dlopen/dlclose, warn/quiet/deny, store checks, wrong loader, PT_INTERP
tests/syscalls/  M5: exec following (system/popen/posix_spawn/vfork/execvp, scripts, static, setuid), /proc/self/exe, executable memory
tests/apps/      the functionality app suite (opt-in --apps): bash, perl, python3, vim, git, curl, openssl, ssh, poppler, binutils, and C++ programs (gdb, apt, groff, ICU, sgdisk)
scripts/         fetch_debuginfo.py; coreutils_check.py (coreutils `make check` on rewritten programs); libstdcxx_check.py (libstdc++'s test suite, original vs whole-process);
                 analysis studies: target_stats.py (targets per class, CALL/RET table sizes, IFUNC, site labels), fde_truth.py (ground truth from unwind tables),
                 compare_analysis.py (working tree vs a revision), scan_system.py (robustness sweep), endbr_check.py (CALL table vs endbr64)
tests/corpus/    small feature programs (src/) and a Makefile building the gcc/clang x PIE/non-PIE x O0/O2 matrix
docs/design.md   the approved design and milestone plan
docs/usage.md    the user guide, end to end (install, rewrite/prewarm/run, modes, violations, overrides, upgrades, limitations); keep it in step with the CLI
docs/syscalls.md every system call binCFI handles (loader hooks, exec following, /proc/self/exe, executable memory, concurrency), what it does not, open items
docs/cases.md    every exceptional case fixed: transfer type, binary/function, shape, symptom, fix, justification, test, commit
```

## 代码约定 / Conventions

<!-- 命名风格、格式、你偏好的模式、绝对不要改动的东西。/ Naming, formatting, preferred patterns, things never to touch. -->
- binCFI is a clean implementation (see Provenance): never consult, copy or port the 2013 BinCFI code.
- Every source file starts with an SPDX line (after any shebang): `BSD-2-Clause`, except the runtime embedded into rewritten binaries (`src/bincfi/runtime/`: lookup.s, ldso/rt.c, ldso/rt.s), which is `0BSD`. See LICENSE.
- Every e2e test checks that original files are unchanged (`compare_programs(..., watched_files=...)`).
- Corpus programs must be deterministic and exit 0; `tests/e2e/test_corpus_baseline.py` enforces this.
- Unit tests that need specific code shapes assemble them with the `assemble` fixture (`as` + `ld`, no compiler) rather than depending on the corpus. Runnable freestanding programs use kinds `exec` and `static-pie` (see tests/unit/test_rewrite_shapes.py).
- A hijack test must compute its bad target at run time: any address the code takes as a constant (`lea f+4(%rip)`, even folded by the compiler) is a code-pointer target by policy. In a non-PIE program `&libc_function` is the program's own canonical PLT entry (a constant there): look it up with `dlsym`.
- **Every fix made for a specific binary or code shape gets an entry in [docs/cases.md](docs/cases.md)** (next free ID in its area), in the same commit as the fix; cite the ID in the test or code comment.
- Before committing an analysis change, run `scripts/compare_analysis.py --base HEAD` on the modules it was made for and a few large unrelated ones (libc, libstdc++, python3.12, perl): every target a table lost must be explained.
- Rewritten executables must work in both launches: directly (`./prog.cfi`, kernel starts the loader from PT_INTERP) and through the loader (`bincfi run`). Tests that need a direct launch give the copy a short `/tmp` symlink as interpreter (`short_loader_path` fixture in tests/modcheck, `short_loader` in tests/apps) until `/lib64/ld-bincfi64.so.2` is installed.
- Whole-process tests use the `cfi_runtime` fixture (tests/conftest.py): the rewritten loader and a session store with rewritten libc; `cfi_runtime.run([prog, args])`.

## 常用命令 / Common Commands

<!-- build / test / lint / run 怎么跑。/ How to build, test, lint, run. -->
```bash
uv sync                          # install/refresh the virtualenv (.venv)
uv run pytest                    # all tests (corpus tests skip until the corpus is built)
uv run pytest --apps tests/apps  # opt-in app suite: real programs whole-process in deny mode (~1 min after a code change)
make -C tests/corpus -j          # build the test corpus (needs gcc, g++, clang)
make -C tests/corpus CONFIGS=gcc-pie-O2   # one configuration only
uv run bincfi --help             # the CLI
uv run bincfi analyze /usr/bin/ls [-o ls.json]   # M1: disassembly, targets by class, jump tables
uv run bincfi rewrite /usr/bin/ls -o /tmp/ls.cfi [--prewarm] [--keep-asm DIR] [--original-code int3|keep] [--keep-interp | --loader PATH] [--relax SITE]
                                 # executables get PT_INTERP /lib64/ld-bincfi64.so.2 unless --keep-interp: they run as ./ls.cfi
                                 # (--prewarm: also rewrite what it loads into the store; otherwise a note names what is missing)
uv run bincfi rewrite /lib64/ld-linux-x86-64.so.2 -o /tmp/ld.so.cfi   # the instrumented loader (or: sudo .venv/bin/bincfi install-loader)
sudo bincfi install-loader [--if-stale] [--apt-hook]   # install /lib64/ld-bincfi64.so.2; --apt-hook: reinstall after libc6 upgrades (needs a root-owned bincfi)
uv run bincfi store put /lib/x86_64-linux-gnu/libc.so.6 [--store DIR]   # rewritten copy into the store (default ~/.cache/bincfi/store)
BINCFI_STORE=DIR /tmp/ld.so.cfi /usr/bin/ls      # whole process under binCFI (or: bincfi run --loader /tmp/ld.so.cfi ls)
                                 # children are followed (BINCFI_FOLLOW_EXEC=follow|warn|off); BINCFI_UNINSTRUMENTED=warn|quiet|deny
                                 # store copies of executables also run directly: "$(bincfi store path PROG | cut -d' ' -f2)" args
uv run bincfi audit /usr/bin/ls                  # which modules the store has
uv run bincfi prewarm /usr/bin/perl --manifest perl [--store DIR] [-j N]   # rewrite everything a program loads (deps, NSS, libgcc_s, manifests) into the store
uv run bincfi sites FILE [--all] [--site ADDR]   # a rewritten file's indirect-branch sites: label, policy, evidence, relaxed
uv run bincfi override add|remove|list ORIGINAL [SITE...] [--reason TEXT]   # relax a mislabelled jump to CALL-then-RET (store copy patched by rename)
uv run scripts/coreutils_check.py [--original-code keep] [--loader system]   # coreutils make check, whole-process by default; builds coreutils 9.4 under ~/.cache/bincfi
uv run scripts/libstdcxx_check.py [--filter REGEX] [--libs-only] [--launch loader|direct|both]   # libstdc++'s test suite (GCC 13.3.0), each test original vs whole-process deny mode; ~10 min first run, ~3 min after
uv run scripts/fetch_debuginfo.py $(dpkg -L coreutils | grep /usr/bin/)   # debug symbols for ground-truth tests
uv run scripts/target_stats.py FILE... [--json OUT]       # targets by class, table sizes, ES-only share, IFUNC (resolvers outside CALL must be 0), sites by label
uv run scripts/compare_analysis.py --base HEAD FILE...   # analysis diff against a revision; exit 1 if a table lost a target
uv run scripts/fde_truth.py FILE...                      # boundaries/RAs vs FDE+dynsym truth, for modules without debug symbols
uv run scripts/scan_system.py /usr/bin /usr/lib/x86_64-linux-gnu [--limit N]   # analysis failures, unlabelled jumps, misaligned candidates
uv run scripts/endbr_check.py FILE...                    # endbr64 placement vs the CALL table (IBT modules)
```

<!-- 下面的开工流程小节由 init-coding-project skill 生成,请勿删除。
     The workflow section below is generated by the init-coding-project skill; keep it. -->

<!-- ===== init-coding-project: 开工流程 / Start-of-session workflow ===== -->
## 开工流程 / Start-of-session workflow

> 本项目跨越多个独立对话。每个新对话的上下文都是从零开始的,所以在动手写任何代码之前,请先按下面的顺序把上下文加载回来,再开始工作。
> This project spans many separate conversations. Each new conversation starts with an empty context, so before writing any code, reload context in the following order, then begin.

1. **读进度 / Read progress** — 先完整阅读 `PROGRESS.md`,了解当前进度、进行中的工作、下一步计划,以及既往的关键决策。
   Read `PROGRESS.md` in full: current status, work in progress, next steps, and past key decisions.

2. **看 git 近期记录 / Review recent git history** — 运行 `git log --oneline -15`(必要时再 `git diff`),了解最近几次改动,避免与刚发生的变更冲突。
   Run `git log --oneline -15` (and `git diff` if needed) to understand the latest changes and avoid conflicting with recent work.

3. **点名相关文档 / Ask which docs are relevant** — 主动询问用户:这次任务跟哪一份(或几份)设计 / 需求文档最相关?拿到文件名或路径后再去读它们。**不要**把 `docs/` 下所有文件都读进来稀释上下文。
   Ask the user which design/requirement doc(s) are most relevant to this task, then read only those. Do **not** load everything under `docs/` — precision beats breadth.

4. **复述计划待确认 / Restate the plan and confirm** — 读完上下文后,先用一两句话复述你对本次任务的理解和打算怎么做,等用户确认或纠正后,再动手实现。
   After loading context, restate your understanding of the task and your intended approach in a sentence or two, and wait for the user to confirm or correct before implementing.

5. **收尾更新进度 / Update progress at the end** — 任务告一段落(尤其在提交之前)时,把「已完成 / 进行中 / 下一步」更新到 `PROGRESS.md`,并把本次做出的关键技术决策及其原因追加进去,供未来的对话回读。
   When wrapping up (especially before committing), update Done / In Progress / Next in `PROGRESS.md`, and append any key technical decisions made this session, with their rationale, for future conversations to read back.
<!-- ===== init-coding-project: end ===== -->

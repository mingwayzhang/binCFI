# 项目进度 / Project Progress

> 这份文件是本项目的持久记忆。每个新对话开工时先读它,收尾时更新它。
> This file is the project's persistent memory. Read it at the start of each session; update it at the end.

_最后更新 / Last updated: 2026-12-18_

## 已完成 / Done

- 2026-12-18: 初始化项目骨架(CLAUDE.md, PROGRESS.md, git 仓库)/ Project scaffold created (CLAUDE.md, PROGRESS.md, git repo)
- 2026-12-18: Obtained the paper. The 2013 BinCFI code (GPLv2) is not used: binCFI is a clean implementation from the paper (CLAUDE.md, Provenance).
- 2026-12-18: 设计与里程碑计划获批,存为 `docs/design.md` / Design and milestone plan (M0–M7) approved, saved as `docs/design.md`
- 2026-12-18: M0 部分完成 / M0 partly done: uv 0.14 in `~/.local/bin`; `pyproject.toml` (capstone 5, pyelftools 0.33, LIEF 1.0, pytest; ROPgadget only in optional `eval` group); CLI stub; test corpus sources (15 programs + plugin) and matrix Makefile; e2e harness with original-file hashing; 7 unit tests pass

## 进行中 / In Progress

- M0: waiting on system packages (needs sudo): `sudo apt install build-essential clang lld gdb libc6-dbg`. Then build the corpus (`make -C tests/corpus -j`) and make the corpus baseline tests pass.

## 下一步 / Next

- Finish M0: build corpus, fix any corpus programs that fail or are non-deterministic, first commit.
- M1: `elf/reader.py`, Capstone sweep + error correction, target discovery (RA/EH/ES/CK/CC), `bincfi analyze`, ground-truth tests against `.gt` builds.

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

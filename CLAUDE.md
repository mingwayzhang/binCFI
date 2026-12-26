# CLAUDE.md

> Claude Code loads this file at the start of every conversation. It holds the project's standing context (architecture, conventions, commands) so it doesn't need repeating.

## Project Overview

binCFI adds control-flow integrity to **x86-64 ELF** executables (PIE and non-PIE), all their shared libraries, and `ld.so`, by static binary rewriting. It implements the Bin-CFI policy of Zhang and Sekar, "Control Flow Integrity for COTS Binaries" (USENIX Security 2013), whose prototype supported only 32-bit x86.

- **Design and milestones (M0–M7):** [docs/design.md](docs/design.md) is the approved plan; read the section relevant to the current milestone, not the whole file.
- **Hard rules:** original files are never modified (rewritten copies go to a store); no glibc source patches (ld.so changes are binary hooks); 32-bit is out of scope.

## Provenance: a clean implementation

binCFI is a new implementation, written from the published paper and this repository's own design (docs/design.md). It does not follow, port or reuse the 2013 BinCFI code, which is licensed under GPLv2. Do not consult, copy or adapt that code; work from the paper, the ELF/x86-64 specifications and the behaviour of the binaries themselves. binCFI is licensed BSD-2-Clause, with its embedded runtime under 0BSD (LICENSE).

## Tech Stack

- Python 3.12, managed with **uv** (`~/.local/bin/uv`); tests with pytest.
- Capstone 5 (disassembly), pyelftools (ELF/DWARF reading), GNU binutils 2.42 (`as` assembles the translated code; `ld`, `objdump`, `readelf` in tests). ELF output is our own append-only writer (`elf/writer.py`); LIEF was dropped because it moves original bytes.
- Runtime pieces injected into binaries: hand-written x86-64 assembly (lookups) and freestanding C (ld.so hooks, no libc).
- Development system: Ubuntu 24.04 (WSL2), glibc 2.39, kernel 6.x. Supported: glibc 2.28 and later on x86-64 (docs/compat.md), tested in distribution roots (scripts/roots.py).

## Project Structure

```
src/bincfi/      the tool: cli.py, store.py, deploy.py, discover.py (prewarm's predictions), elf/ (reader, writer), disasm/, analysis/ (anchors: M5d shadow stack hooks), rewrite/ (emit, mtt, assemble, rewriter, ldso, libffi, ehframe: translated FDEs and LSDAs, rseq: translated rseq descriptors), runtime/ (lookup.s; ldso/rt.c + rt.s: the loader's runtime), daemon/ (later)
                 jit/: everything about JIT engines, kept apart from the general code (docs/design.md "JIT engines" item 9; tests/unit/test_jit_separation.py):
                 core (requests of executable memory, allowed sets, entries), catalog (the name list), engines/ (pcre2, cpython, v8: each engine's facts and
                 special cases), emit (header fields, gate stubs, the JIT record), optin (`bincfi jit enable` records, notes), cli; runtime/jit.s and runtime/ldso/jit.c
                 (included by rt.c) are its runtime
tests/unit/      unit tests
tests/e2e/       harness.py (run original vs rewritten, hash originals) and end-to-end tests; test_shadow_stack.py + shadow_stack.cc (M5d: longjmp, signals, contexts and coroutines, threads, vfork, exceptions, cancellation; strict returns, the debug loader reports unfollowed switches)
                 test_kernel_interfaces.py: every way a code address passes between a process and the kernel (docs/syscalls.md §0, cases A1–A12 and B1–B6)
                 test_jit.py: JIT engines (stand-ins of PCRE2 and CPython's perf trampolines, whole process: zones, gates, opt-in, violations)
                 test_jit_system.py: the system's JIT engines run their JIT code (PCRE2 8/16/32 through jit_pcre2.c, grep -P;
                 CPython's perf trampolines in python3.1x and an embedder of libpython3.1x.so, running jit_cpython.py), opted in and not
tests/analysis/  ground-truth tests (corpus .gt builds, libc6-dbg, debuginfod symbols); helper in tests/groundtruth.py
tests/security/  hijack tests: corrupted pointers must end in a CFI violation (within and across modules)
tests/modcheck/  the instrumented loader: dlopen/dlclose, warn/quiet/deny, store checks, wrong loader, PT_INTERP
tests/syscalls/  M5: exec following (system/popen/posix_spawn/vfork/execvp, scripts, static, setuid), /proc/self/exe, executable memory
tests/pairing/   the pairing tracer (opt-in --pairing): tracer.c single-steps rewritten programs; every ret must go where its call pushed
tests/apps/      the functionality app suite (opt-in --apps): bash, perl, python3, vim, git, curl, lynx, openssl, ssh, poppler, binutils, and C++ programs (gdb, apt, groff, ICU, sgdisk)
scripts/         fetch_debuginfo.py; coreutils_check.py (coreutils `make check` on rewritten programs); libstdcxx_check.py (libstdc++'s test suite, original vs whole-process);
                 analysis studies: target_stats.py (targets per class, CALL/RET table sizes, IFUNC, site labels), fde_truth.py (ground truth from unwind tables),
                 compare_analysis.py (working tree vs a revision), scan_system.py (robustness sweep), endbr_check.py (CALL table vs endbr64);
                 retbench/ (run.py: C++ microbenchmarks and a python loop, original vs whole process, optionally against a revision);
                 M5e: roots.py (distribution roots: fetch, run binCFI and its tests inside), anchor_report.py (M5d's glibc/libgcc anchors)
tests/corpus/    small feature programs (src/) and a Makefile building the gcc/clang x PIE/non-PIE x O0/O2 matrix
docs/design.md   the approved design and milestone plan
docs/usage.md    the user guide, end to end (install, rewrite/prewarm/run, modes, violations, overrides, upgrades, limitations, uninstall); keep it in step with the CLI
docs/syscalls.md every system call binCFI handles (loader hooks, exec following, /proc/self/exe, executable memory, concurrency), what it does not, open items
docs/cases.md    every exceptional case fixed: transfer type, binary/function, shape, symptom, fix, justification, test, commit
docs/compat.md   supported systems (glibc 2.28 and later), what binCFI itself needs, how the distribution roots test it, version differences, M5d's glibc/libgcc anchors
```

## Conventions

- binCFI is a clean implementation (see Provenance): never consult, copy or port the 2013 BinCFI code.
- Every source file starts with an SPDX line (after any shebang): `BSD-2-Clause`, except the runtime embedded into rewritten binaries (`src/bincfi/runtime/`: lookup.s, jit.s, ldso/rt.c, ldso/rt.s, ldso/jit.c), which is `0BSD`. See LICENSE.
- Every e2e test checks that original files are unchanged (`compare_programs(..., watched_files=...)`).
- Corpus programs must be deterministic and exit 0; `tests/e2e/test_corpus_baseline.py` enforces this.
- Unit tests that need specific code shapes assemble them with the `assemble` fixture (`as` + `ld`, no compiler) rather than depending on the corpus. Runnable freestanding programs use kinds `exec` and `static-pie` (see tests/unit/test_rewrite_shapes.py).
- A hijack test must compute its bad target at run time: any address the code takes as a constant (`lea f+4(%rip)`, even folded by the compiler) is a code-pointer target by policy. In a non-PIE program `&libc_function` is the program's own canonical PLT entry (a constant there): look it up with `dlsym`.
- **Every fix made for a specific binary or code shape gets an entry in [docs/cases.md](docs/cases.md)** (next free ID in its area), in the same commit as the fix; cite the ID in the test or code comment.
- Before committing an analysis change, run `scripts/compare_analysis.py --base HEAD` on the modules it was made for and a few large unrelated ones (libc, libstdc++, python3.12, perl): every target a table lost must be explained.
- Rewritten executables must work in both launches: directly (`./prog.cfi`, kernel starts the loader from PT_INTERP) and through the loader (`bincfi run`). Tests that need a direct launch give the copy a short `/tmp` symlink as interpreter (`cfi_runtime.short_loader`; `short_loader` in tests/apps) until `/lib64/ld-bincfi64.so.2` is installed. No test runs a copy under the system loader: it faults at its entry point.
- Whole-process tests use the `cfi_runtime` fixture (tests/conftest.py): the rewritten loader and a session store with rewritten libc; `cfi_runtime.run([prog, args])`; `cfi_runtime.put_dependencies(prog[, manifest])` puts the rest of what a program loads.

## Common Commands

CI (GitHub Actions, `.github/workflows/`) runs these commands: `ci.yml` on every push to main and every PR (lint; the default suite with the corpus built, libc6-dbg, coreutils debug files and the loader installed; 15 app scenarios selected with `BINCFI_APPS`, 8 of them C++), `extended.yml` weekly and on demand (all 35 app scenarios, `scripts/coreutils_check.py`, `scripts/libstdcxx_check.py --launch both`, the pairing tracer, and the default suite inside the tier-1 distribution roots with the manylinux2014 corpus; tier 2 on demand through the `roots` input). Keep the workflows in step when a command, a test prerequisite or an app scenario's package changes.

```bash
uv sync                          # install/refresh the virtualenv (.venv)
uv run pytest                    # all tests (corpus tests skip until the corpus is built)
uv run pytest --apps tests/apps  # opt-in app suite: real programs whole-process in deny mode (~1 min after a code change)
BINCFI_APPS=bash,gdb uv run pytest --apps tests/apps   # only some scenarios (SCENARIOS in tests/apps/conftest.py)
uv run pytest --pairing tests/pairing   # opt-in: calls and returns pair (single-steps programs, ~1 min)
uv run ruff check                # lint: pyflakes + E4/E7/E9 only ([tool.ruff] in pyproject.toml); the CI lint job also checks SPDX lines
make -C tests/corpus -j          # build the test corpus (needs gcc, g++, clang)
make -C tests/corpus CONFIGS=gcc-pie-O2   # one configuration only
uv run bincfi --help             # the CLI
uv run bincfi analyze /usr/bin/ls [-o ls.json]   # M1: disassembly, targets by class, jump tables
uv run bincfi rewrite /usr/bin/ls -o /tmp/ls.cfi [--prewarm] [--keep-asm DIR] [--loader PATH] [--relax SITE]
                                 # executables get PT_INTERP /lib64/ld-bincfi64.so.2: they run as ./ls.cfi. A copy's original code is
                                 # not executable: it runs only under the binCFI loader, among rewritten modules (format 11; a JIT
                                 # engine's copy has 5-byte entries, opened only in opted-in processes: docs/design.md "JIT engines")
                                 # (--prewarm: also rewrite what it loads into the store; otherwise a note names what is missing)
uv run bincfi rewrite /lib64/ld-linux-x86-64.so.2 -o /tmp/ld.so.cfi   # the instrumented loader (or: sudo .venv/bin/bincfi install-loader)
uv run bincfi rewrite /lib64/ld-linux-x86-64.so.2 -o /tmp/ld.dbg --debug-options   # internal: a loader that honours BINCFI_DEBUG_SS=1:
                                 # reports shadow stack switches it does not follow (not under AT_SECURE; banner on stderr)
sudo bincfi install-loader [--if-stale] [--apt-hook]   # install /lib64/ld-bincfi64.so.2; --apt-hook: reinstall after libc6 upgrades (needs a root-owned bincfi)
uv run bincfi store put /lib/x86_64-linux-gnu/libc.so.6 [--store DIR]   # rewritten copy into the store (default ~/.cache/bincfi/store)
BINCFI_STORE=DIR /tmp/ld.so.cfi /usr/bin/ls      # whole process under binCFI (or: bincfi run --loader /tmp/ld.so.cfi ls; scripts too: bincfi run ./x.sh)
                                 # children are followed (BINCFI_FOLLOW_EXEC=follow|warn|off); BINCFI_UNINSTRUMENTED=warn|quiet|deny
                                 # store copies of executables also run directly: "$(bincfi store path PROG | cut -d' ' -f2)" args
uv run bincfi audit /usr/bin/ls                  # which modules the store has
uv run bincfi prewarm /usr/bin/perl --manifest perl [--store DIR] [-j N]   # rewrite everything a program loads (deps, NSS, libgcc_s, manifests) into the store
                                 # plus what discovery predicts (discover.py: strings, plugin dirs, RUNPATH, siblings; -n shows why;
                                 # --exclude GLOB, --no-discover); --trace -- CMD ARGS: what a real run loads (LD_AUDIT)
uv run bincfi sites FILE [--all] [--site ADDR]   # a rewritten file's indirect-branch sites: label, policy, evidence, relaxed
uv run bincfi override add|remove|list ORIGINAL [SITE...] [--reason TEXT]   # relax a mislabelled jump to CALL-then-RET (store copy patched by rename)
uv run bincfi jit enable|disable|status [PROG] [ENGINE...] [--store DIR]   # opt a program in to its JIT engines (pcre2, cpython-perf):
                                 # a record under <store>/jit/ and a word in its store copy's header; launching is unchanged
uv run scripts/coreutils_check.py   # coreutils make check, whole-process; builds coreutils 9.4 under ~/.cache/bincfi
uv run scripts/libstdcxx_check.py [--filter REGEX] [--libs-only] [--launch loader|direct|both]   # libstdc++'s test suite (GCC 13.3.0), each test original vs whole-process deny mode; ~10 min first run, ~3 min after
uv run scripts/fetch_debuginfo.py $(dpkg -L coreutils | grep /usr/bin/)   # debug symbols for ground-truth tests
uv run scripts/target_stats.py FILE... [--json OUT]       # targets by class, table sizes, ES-only share, IFUNC (resolvers outside CALL must be 0), sites by label
uv run scripts/compare_analysis.py --base HEAD FILE...   # analysis diff against a revision; exit 1 if a table lost a target
uv run scripts/fde_truth.py FILE...                      # boundaries/RAs vs FDE+dynsym truth, for modules without debug symbols
uv run scripts/scan_system.py /usr/bin /usr/lib/x86_64-linux-gnu [--limit N]   # analysis failures, unlabelled jumps, misaligned candidates
uv run scripts/endbr_check.py FILE...                    # endbr64 placement vs the CALL table (IBT modules)
uv run scripts/retbench/run.py [--base HEAD] [--runs 3] [--macro]  # overhead per C++ microbenchmark and a python loop
                                 # (working tree, a revision; --macro: whole programs)
python3 -I scripts/roots.py list [--tier 0|1|2|all] [--json]   # M5e (docs/compat.md): distribution roots (glibc 2.28-2.44) and which are fetched
python3 -I scripts/roots.py fetch NAME [--tier 2]   # pull the official image into ~/.cache/bincfi/roots, install the toolchain (network)
python3 -I scripts/roots.py venv                 # the portable Python 3.12 environment bind-mounted into roots (BINCFI_ROOTS_VENV: elsewhere)
python3 -I scripts/roots.py extras [NAME...] [--tier N]   # the packages the app suite needs inside roots (network)
python3 -I scripts/roots.py run NAME -- CMD...   # a command inside a root (unshare + chroot; the repository is mounted)
python3 -I scripts/roots.py run NAME -- make -C $PWD/tests/corpus -j4   # the corpus, built by the root's compilers
python3 -I scripts/roots.py pytest NAME [PYTEST ARGS]   # the test suite inside a root
python3 -I scripts/roots.py run manylinux2014 -- make -C $PWD/tests/corpus -j4 CONFIGS="gcc-pie-O0 gcc-pie-O2 gcc-nopie-O0 gcc-nopie-O2"
python3 -I scripts/roots.py pytest NAME --corpus-from manylinux2014 tests/e2e/test_rewrite_corpus.py   # programs built against glibc 2.17, run in NAME
uv run scripts/anchor_report.py [--libc F] [--ldso F] [--libgcc F] [--libpthread F] [--json OUT] [FILE...]   # M5d anchors P1-P12, static,
                                 # and what the rewriter hooks (analysis/anchors.py): found, missing, unfollowed switches
```

<!-- The workflow section below is generated by the init-coding-project skill; keep it. -->

<!-- ===== init-coding-project: Start-of-session workflow ===== -->
## Start-of-session workflow

> This project spans many separate conversations. Each new conversation starts with an empty context, so before writing any code, reload context in the following order, then begin.

1. **Read progress:** read `PROGRESS.md` in full: current status, work in progress, next steps, and past key decisions.

2. **Review recent git history:** run `git log --oneline -15` (and `git diff` if needed) to understand the latest changes and avoid conflicting with recent work.

3. **Ask which docs are relevant:** ask the user which design or requirement documents are most relevant to this task, then read only those. Do **not** load everything under `docs/`: precision beats breadth.

4. **Restate the plan and confirm:** after loading context, restate your understanding of the task and your intended approach in a sentence or two, and wait for the user to confirm or correct before implementing.

5. **Update progress at the end:** when wrapping up (especially before committing), update Done / In Progress / Next in `PROGRESS.md`, and append any key technical decisions made this session, with their rationale, for future conversations to read back.
<!-- ===== init-coding-project: end ===== -->

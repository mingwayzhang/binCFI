<p align="center"><img src="docs/assets/logo.svg" width="360" alt="binCFI"></p>

# binCFI

[![CI](https://github.com/mingwayzhang/binCFI/actions/workflows/ci.yml/badge.svg)](https://github.com/mingwayzhang/binCFI/actions/workflows/ci.yml)

Control-flow integrity (CFI) for **x86-64 ELF** binaries, PIE and non-PIE, added by
**static binary rewriting**. No source code or debug information is needed.

This is a clean, from-scratch implementation of BinCFI (Mingwei Zhang and R. Sekar,
"Control Flow Integrity for COTS Binaries", USENIX Security 2013). The original
supported only 32-bit x86. This version targets current x86-64 Linux systems
(glibc 2.28 and later: RHEL 8 to 10, Debian 11 to 13, Ubuntu 20.04 to 26.04, Fedora and
others). It rewrites executables, all their shared
libraries, and the dynamic loader `ld.so`, and checks every indirect branch of the
whole process against the paper's Bin-CFI policy.

Original files are never modified. Rewritten copies live in a separate store, and
the original programs keep working as before.

## Motivation

Compiler and hardware CFI leave a gap in the programs a Linux system actually runs:

- **IBT is marked but not enforced.** Distributions build with `-fcf-protection`, so nearly every binary carries `endbr64`, but Linux does not enable IBT for user space.
- **Finer schemes need a rebuild.** kCFI, Clang CFI and vtable checks require every module to be recompiled with a specific toolchain.
- **One module built without CFI leaves a gap in the whole process:** a vendor library, a plugin or an old build.

binCFI enforces CFI on binaries as they are shipped:

- **No rebuild, no special hardware:** closed-source and old binaries included, on any x86-64 CPU.
- **The whole process:** the executable, every shared library, `ld.so`, plugins loaded with `dlopen`, and the programs it starts (best effort: those rewritten ahead of time).
- **Coverage is checked:** in deny mode, a module binCFI has not rewritten does not run.
- **The policy is independent of the build:** it is applied to the deployed binary and can be tightened without recompiling.

## Status

In development; release 0.2.0 has milestones M0–M5, M5b, M5c and M5e:

- **Whole-process protection:** executables, all their libraries and `ld.so` are rewritten.
- **Two ways to run:** directly (`./prog.cfi`) or through `bincfi run`.
- **Original code is never executed:** a rewritten copy keeps every original byte, but only its translated code runs.
- **Calls and returns pair**, so the CPU's return predictor keeps working.
- **A software shadow stack** checks returns exactly where it tracks the frame (M5c). Elsewhere, returns are checked against the table of valid return targets.
- **Every glibc from 2.28 to 2.44** is tested in 29 distribution releases, with every test suite (M5e, [docs/compat.md](docs/compat.md)).
- **Code addresses passed to and from the kernel follow fixed rules:** signal handlers, signal return, rseq critical sections and the vDSO ([docs/syscalls.md](docs/syscalls.md) §0). Programs can unwind out of signal handlers.
- **Child programs are followed through `exec`** (`system`, `popen`, `posix_spawn`, scripts) when the store has them; others run as they are.
- **`/proc/self/exe`** names the program.
- **Generated code** (JITs) isn't supported (refused in deny mode); libffi closures (python `ctypes`) work.

Next: a software shadow stack that works like CET's, with strict returns and no table fallback (M5d). Then on-demand rewriting through a background service (M6), then hardening and evaluation (M7). Progress and decisions: [PROGRESS.md](PROGRESS.md).

**Security status: a research prototype, not for production use yet.**
- **Coarse-grained:** it enforces the coarse-grained BinCFI policy, as in the paper.
- **Known self-protection gaps:** an exploit that can already make policy-compliant calls with chosen arguments can turn the checks off. These are listed in [docs/syscalls.md](docs/syscalls.md) §9, and the fixes are planned for M7.
- **Reporting a vulnerability:** privately, as described in [SECURITY.md](SECURITY.md).

## Requirements and quick start

- x86-64 Linux with glibc 2.28 or later. Every glibc from 2.28 to 2.44 is tested, in 29
  distribution releases ([docs/compat.md](docs/compat.md)); developed on Ubuntu 24.04.
- Python 3.12 with [uv](https://docs.astral.sh/uv/); gcc and GNU binutils 2.30 or later (`as`, `ld`).

```bash
uv sync                                    # create .venv and install dependencies
uv run bincfi rewrite /usr/bin/ls -o ls.cfi --prewarm
sudo .venv/bin/bincfi install-loader       # once: the binCFI loader at /lib64/ld-bincfi64.so.2
./ls.cfi -l                                # runs protected, libraries and ld.so included
```

The full guide covers protecting installed programs without copies, deny mode, reading a violation, overrides, upgrades, limitations and uninstalling: [docs/usage.md](docs/usage.md).

## Documentation

- [docs/usage.md](docs/usage.md): **how to use binCFI end to end**.
- [docs/design.md](docs/design.md): the design and milestones.
- [docs/syscalls.md](docs/syscalls.md): every system call binCFI handles, what it leaves alone, and the known gaps.
- [docs/cases.md](docs/cases.md): every binary-specific case the analysis and rewriting handle, with the reason.
- [docs/compat.md](docs/compat.md): supported systems (glibc 2.28 and later), how the distribution releases test binCFI, and what differs between versions.

## Development

```bash
uv run pytest                      # the test suite
uv run pytest --apps tests/apps    # the app suite (real programs, whole-process, deny mode)
make -C tests/corpus -j            # the test corpus (needs gcc, g++ and clang)
uv run bincfi --help               # the command-line tool
uv run ruff check                  # lint (pyflakes and syntax errors)
```

GitHub Actions runs the lint, the test suite (corpus built, debug symbols and the binCFI
loader installed) and the app suite on every push and pull request, and coreutils' and
libstdc++'s own test suites under binCFI every week, with the default suite inside the tier-1
distribution releases: [.github/workflows/](.github/workflows/).

binCFI was developed with the help of Claude (Anthropic); commits carry Co-Authored-By lines.

## Citing

Please cite the paper (GitHub's "Cite this repository" uses [CITATION.cff](CITATION.cff)):

```bibtex
@inproceedings{zhang2013bincfi,
  author    = {Mingwei Zhang and R. Sekar},
  title     = {Control Flow Integrity for {COTS} Binaries},
  booktitle = {22nd USENIX Security Symposium (USENIX Security 13)},
  pages     = {337--352},
  year      = {2013},
  address   = {Washington, D.C.},
  publisher = {USENIX Association},
}
```

## License

BSD 2-Clause License, except the runtime that binCFI embeds into every rewritten binary (`src/bincfi/runtime/`), which is under the Zero-Clause BSD license (0BSD). Rewritten binaries therefore carry no notice obligation from binCFI. Files binCFI produces are derived from their inputs and keep their inputs' licenses: a rewritten GPL program is still GPL. See [LICENSE](LICENSE).

binCFI is a clean implementation written from the paper. It does not follow, port or reuse the 2013 BinCFI code, which is licensed under GPLv2.

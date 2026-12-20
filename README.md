# binCFI

Control-flow integrity (CFI) for **x86-64 ELF** binaries, PIE and non-PIE, added by
**static binary rewriting**. No source code or debug information is needed.

This is a clean, from-scratch implementation of BinCFI (Mingwei Zhang and R. Sekar,
"Control Flow Integrity for COTS Binaries", USENIX Security 2013). The original
supported only 32-bit x86. This version targets current x86-64 Linux systems
(developed on Ubuntu 24.04, glibc 2.39). It rewrites executables, all their shared
libraries, and the dynamic loader `ld.so`, and checks every indirect branch of the
whole process against the paper's Bin-CFI policy.

Original files are never modified. Rewritten copies live in a separate store, and
the original programs keep working as before.

## Status

In development; milestones M0–M5 are done:

- **Whole-process protection:** executables, all their libraries and `ld.so` are rewritten.
- **Two ways to run:** directly (`./prog.cfi`) or through `bincfi run`.
- **Child programs are followed through `exec`:** `system`, `popen`, `posix_spawn`, scripts.
- **`/proc/self/exe`** names the program.
- **Generated code** (JITs) is reported, or refused in deny mode.

Next: on-demand rewriting through a background service (M6), then hardening and evaluation (M7). Progress and decisions: [PROGRESS.md](PROGRESS.md).

**Security status: a research prototype, not for production use yet.**
- **Coarse-grained:** it enforces the coarse-grained BinCFI policy, as in the paper.
- **Known self-protection gaps:** an exploit that can already make policy-compliant calls with chosen arguments can turn the checks off. These are listed in [docs/syscalls.md](docs/syscalls.md) §9, and the fixes are planned for M7.
- **Reporting a vulnerability:** privately, as described in [SECURITY.md](SECURITY.md).

## Requirements and quick start

- x86-64 Linux; tested on Ubuntu 24.04 (glibc 2.39, kernel 6.x).
- Python 3.12 with [uv](https://docs.astral.sh/uv/); gcc and GNU binutils (`as`, `ld`).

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

## Development

```bash
uv run pytest                      # the test suite
uv run pytest --apps tests/apps    # the app suite (real programs, whole-process, deny mode)
make -C tests/corpus -j            # the test corpus (needs gcc, g++ and clang)
uv run bincfi --help               # the command-line tool
```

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

# binCFI

Control-flow integrity (CFI) for **x86-64 ELF** binaries, PIE and non-PIE, added by
**static binary rewriting**. No source code or debug information is needed.

This is a from-scratch reimplementation of BinCFI (Mingwei Zhang and R. Sekar,
"Control Flow Integrity for COTS Binaries", USENIX Security 2013). The original
supported only 32-bit x86. This version targets current x86-64 Linux systems
(developed on Ubuntu 24.04, glibc 2.39). It rewrites executables, all their shared
libraries, and the dynamic loader `ld.so`.

Original files are never modified. Rewritten copies live in a separate store, and
the original programs keep working as before.

**Status:** early development (milestone M0). See [docs/design.md](docs/design.md)
for the design and milestones, and [PROGRESS.md](PROGRESS.md) for current status.

## Development

```bash
uv sync                 # create .venv and install dependencies
uv run pytest           # run the tests
uv run bincfi --help    # the command-line tool
make -C tests/corpus    # build the test corpus (needs gcc and clang)
```

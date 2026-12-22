# Functionality app suite

Real programs, each run three times in identical scratch directories: once as the original,
and twice as a whole process with every module rewritten, in `deny` mode (a module missing
from the store stops the process): through the binCFI loader (`bincfi run`), and directly as
the program's store copy, which the kernel starts with the binCFI loader named by its
PT_INTERP (argv[0] stays the original path). The run passes when exit codes, stdout, stderr
and the files written are the same in all three, and no original file changed.

```bash
uv run pytest --apps tests/apps      # opt-in: the first run after a code change rewrites ~560 modules (a few minutes on 8 cores)
BINCFI_APPS=bash,gdb uv run pytest --apps tests/apps   # only these scenarios (the others skip)
uv run python -m tests.apps.list_modules               # how many modules a selection rewrites, the largest first
```

The rewritten loader and store are kept in `~/.cache/bincfi/test-apps/<hash of src/bincfi>/`
and reused until the tool changes. `BINCFI_PREWARM_JOBS=N` sets how many modules are
rewritten at once (default: half the cores, at most 8; CI uses 4 on its 4-core runners). The store is filled with `bincfi prewarm` from the
programs of the selected scenarios (`SCENARIOS` in `conftest.py`: each scenario's programs and
dlopen modules), the default manifest (NSS modules, libgcc_s) and the built-in manifests those
scenarios need: `perl`, `python3`, `binutils`, `gconv` (iconv: gdb, preconv). A selection
(`BINCFI_APPS`) gets a tree of its own, so a module missing from it is not hidden by a full store.

CI (`.github/workflows/ci.yml`) runs 15 scenarios on every push, 8 of them C++: bash,
children, git, curl, openssl, objdump, ld, apt-cache, apt-config, troff, grotty, eqn, uconv,
genrb, sgdisk (141 modules instead of 560). All 35 run weekly (`extended.yml`), with lldb's
Python bindings removed first: the runner image has them, and through the `python3` manifest
they bring libLLVM and libclang-cpp (94 MB of code), which ran the 16 GB runner out of memory. Store
copies of executables name `/tmp/bc<uid>-<hash>/ld` as their interpreter, a symlink to the
suite's loader standing in for `/lib64/ld-bincfi64.so.2` (the directory must be the user's
own, mode 0700).

Programs started by a protected process run protected when the store has them (M5, exec
following; the `children` scenario checks it) and as they are otherwise. Each step still runs
the program under test directly.

## Scenarios (CLI, M4)

| App | Scenario |
|---|---|
| bash | builtins only: arithmetic, associative arrays, regex, mapfile, traps, redirections |
| perl | core plus XS modules (POSIX, List::Util, Storable, Digest::MD5/SHA, Encode, ...) |
| python3 | ~30 modules including extension modules (ssl, ctypes, sqlite3, lzma, bz2, pyexpat), threads |
| vim | `vim -es`: substitute, global delete, sort, copy, write |
| git | init, add, commit, mv, log --stat, cat-file, diff, rev-list (fixed dates and identity) |
| curl | HTTP against a local server, 404 handling |
| lynx | `-dump` of a local page (headings, entities, nested lists, a table, a form, references) and of a page from the local server; `-source`. Over HTTP lynx runs mailcap tests through `sh` (dash), followed protected |
| openssl | SHA-2/SHA-3 digests, AES and ChaCha20 encryption, RSA key dump and signature |
| ssh, ssh-keygen | config resolution, algorithm lists; fingerprint, public key, SSHSIG signature |
| pdftotext, pdfinfo | a generated PDF |
| objdump, readelf, nm, as, ld | disassembly, headers, unwind tables, symbols; assemble and link a program |
| **C++ programs** | libstdc++ under real workloads (STL, iostreams, locales, exceptions) |
| gdb | a non-PIE C++ program of 5.8 MB of code: expressions, two errors (thrown and caught as C++ exceptions), Python, DWARF of a C++ program (ptype, info scope, info line) |
| apt-cache, apt-config | policy, show, depends, stats; configuration dump (libapt-pkg) |
| troff, grotty, tbl, eqn, pic, preconv | groff's stages run one by one on a man page with a table and an equation |
| uconv, genrb, derb | ICU: UTF-16 conversion, transliteration (Any-Latin), substitution callback; compile and dump a resource bundle |
| sgdisk | create a GPT with fixed GUIDs on a 4 MiB image, print it, show a partition |
| pdftoppm, pdftocairo, pdffonts, pdftohtml | poppler rendering through Splash and cairo, fonts, HTML |

`nm` is given `--plugin libdep.so`: by default BFD loads every plugin it finds, including
`/usr/lib/bfd-plugins/LLVMgold-18.so`, which needs libLLVM (57 MB of code). Rewriting that
takes more time and memory than the Python rewriter has (Phase 2).

## Not written yet

The rest of the planned suite (docs/design.md) needs programs that are not installed on the
development machine; their scenarios get written once they are:

```bash
sudo apt install openssh-server tshark sqlite3           # CLI (M4/M5)
sudo apt install gimp mpv evince lyx gedit xvfb          # GUI (M7)
```

# SPDX-License-Identifier: BSD-2-Clause
"""`bincfi jit enable|disable|status [PROGRAM] [ENGINE...]` (cli.py registers it)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from bincfi.jit import optin
from bincfi.jit.catalog import ENGINE_BY_NAME, ENGINES, engine_word


def add_parser(sub) -> None:
    from bincfi.cli import store_root

    p = sub.add_parser(
        "jit",
        help=f"let a program's JIT engines ({', '.join(e.name for e in ENGINES)}) make JIT code, or stop it",
    )
    p.add_argument("action", choices=("enable", "disable", "status"))
    p.add_argument("program", nargs="?", help="a dynamically linked program (path, or name in PATH)")
    p.add_argument("engines", nargs="*", help="engines (default for enable: those the program loads; for disable: all)")
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    p.set_defaults(func=lambda args: cmd_jit(args, store_root(args)))


def _status(root: Path, program: str | None) -> int:
    from bincfi import store
    from bincfi.cli import program_path
    from bincfi.elf import UnsupportedBinary

    records = optin.records(root)
    if program is not None:
        path = os.path.realpath(program_path(program))
        records = {path: records[path]} if path in records else {}
    for prog, engines in records.items():
        copy = None
        try:
            copy = store.lookup(root, prog)
        except (OSError, UnsupportedBinary, ValueError):
            pass
        if copy is None:
            state = "no store copy yet"
        else:
            want = engine_word(engines)
            state = "store copy enabled" if optin.copy_word(copy) & want == want else "store copy out of date"
        print(f"{prog}: {', '.join(engines)} ({state})")
    if not records:
        print(f"{program}: no JIT engine enabled" if program else "no program has JIT engines enabled")
    return 0


def cmd_jit(args: argparse.Namespace, root: Path) -> int:
    from bincfi import store
    from bincfi.cli import program_path
    from bincfi.elf import ElfImage, UnsupportedBinary

    if args.action == "status":
        return _status(root, args.program)
    if args.program is None:
        print("bincfi: name the program", file=sys.stderr)
        return 2
    program = program_path(args.program)
    try:
        image = ElfImage.from_path(program)
        if image.interp is None:
            raise ValueError(f"{program} is not a dynamically linked program")
        bid = store.build_id_of(program)
        engines = optin.read(root, program)
        if args.action == "enable":
            names = args.engines or optin.engines_loaded(program)
            if not names:
                raise ValueError(
                    f"{program} loads no JIT engine binCFI supports; name one ({', '.join(ENGINE_BY_NAME)}) "
                    "if it is loaded with dlopen"
                )
            engines = sorted(set(engines) | set(names))
        else:
            engines = sorted(set(engines) - set(args.engines)) if args.engines else []
        path = optin.write(root, program, engines)
        patched = optin.apply(root, bid)
    except (OSError, UnsupportedBinary, ValueError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    if engines:
        print(f"{os.path.realpath(program)}: JIT engines {', '.join(engines)} enabled ({path})")
        print("  in its processes, those engines' modules may make JIT code; binCFI does not check JIT code (docs/usage.md)")
    else:
        print(f"{os.path.realpath(program)}: no JIT engine enabled")
    print(f"store copy: {patched} updated" if patched else "store copy: none yet (bincfi prewarm applies it)")
    print("  a copy made elsewhere with `bincfi rewrite -o` gets it when it is made again")
    return 0

"""Command-line entry point. Subcommands are added milestone by milestone."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from bincfi import __version__
from bincfi.deploy import LOADER, SYSTEM_LOADER


def cmd_analyze(args: argparse.Namespace) -> int:
    from bincfi.analysis.module import analyze
    from bincfi.analysis.report import summary, to_json
    from bincfi.elf import ElfImage, UnsupportedBinary

    try:
        image = ElfImage.from_path(args.elf)
    except (OSError, UnsupportedBinary) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    result = analyze(image)
    if args.output:
        args.output.write_text(json.dumps(to_json(result), indent=1) + "\n")
    if args.json:
        json.dump(to_json(result), sys.stdout, indent=1)
        print()
    else:
        print(summary(result))
    return 0


def cmd_rewrite(args: argparse.Namespace) -> int:
    from bincfi.elf import ElfImage, UnsupportedBinary
    from bincfi.elf.writer import ElfWriteError
    from bincfi.rewrite.assemble import AssemblyError
    from bincfi.rewrite.emit import RewriteError
    from bincfi.rewrite.rewriter import rewrite

    try:
        image = ElfImage.from_path(args.elf)
        # An executable gets the binCFI loader as its interpreter, unless asked not to.
        interp = None
        if image.kind in ("exec", "pie") and image.interp is not None and not args.keep_interp:
            interp = str(args.loader)
        result = rewrite(args.elf, args.output, keep_asm=args.keep_asm, original_code=args.original_code, interp=interp)
    except (OSError, UnsupportedBinary, RewriteError, AssemblyError, ElfWriteError, ValueError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    if not args.quiet:
        print(result.summary())
        if interp is not None:
            print(f"  interpreter: {interp}")
    if interp is not None and not Path(interp).exists():
        print(f"bincfi: note: {interp} is not installed yet: run `sudo bincfi install-loader`", file=sys.stderr)
    return 0


def _store_root(args: argparse.Namespace) -> Path:
    from bincfi import store

    return args.store if args.store is not None else store.default_root()


def cmd_run(args: argparse.Namespace) -> int:
    import os
    import shutil

    loader = args.loader
    if not loader.exists():
        print(f"bincfi: {loader} is not installed: run `sudo bincfi install-loader`, or pass --loader", file=sys.stderr)
        return 2
    prog = args.program if "/" in args.program else shutil.which(args.program)
    if prog is None:
        print(f"bincfi: {args.program}: not found", file=sys.stderr)
        return 127
    env = dict(os.environ)
    if args.store is not None:
        env["BINCFI_STORE"] = str(args.store.resolve())
    os.execve(loader, [str(loader), prog, *args.args], env)
    return 127  # not reached


def cmd_store(args: argparse.Namespace) -> int:
    from bincfi import store
    from bincfi.elf import UnsupportedBinary
    from bincfi.rewrite.assemble import AssemblyError
    from bincfi.rewrite.emit import RewriteError

    root = _store_root(args)
    status = 0
    for f in args.files:
        try:
            if args.action == "put":
                hit = store.lookup(root, f) if not args.force else None
                path = hit or store.put(root, f, original_code=args.original_code)
                print(f"{f}: {'already in the store' if hit else 'rewritten'}: {path}")
            else:  # path
                hit = store.lookup(root, f)
                print(f"{f}: {hit if hit else 'not in the store'}")
                status |= hit is None
        except (OSError, UnsupportedBinary, RewriteError, AssemblyError, ValueError) as exc:
            print(f"bincfi: {f}: {exc}", file=sys.stderr)
            status = 2
    return status


def cmd_install_loader(args: argparse.Namespace) -> int:
    from bincfi import deploy

    try:
        dest = deploy.install_loader(args.dest, args.source)
    except OSError as exc:
        hint = " (needs root: sudo bincfi install-loader)" if isinstance(exc, PermissionError) else ""
        print(f"bincfi: {exc}{hint}", file=sys.stderr)
        return 2
    print(f"installed {dest} (from {args.source})")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    from bincfi import deploy

    root = _store_root(args)
    entries = deploy.audit(args.program, root)
    width = max(len(e.name) for e in entries)
    for e in entries:
        print(f"{e.name:<{width}}  {e.status:<12}  {e.path or ''}")
    loader_ok = deploy.LOADER.exists()
    print(f"loader {deploy.LOADER}: {'installed' if loader_ok else 'not installed'}; store {root}")
    missing = [e for e in entries if e.status != "instrumented"]
    if missing:
        print(f"{len(missing)} of {len(entries)} modules would run uninstrumented (bincfi store put <file>)")
    return 1 if missing or not loader_ok else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bincfi", description=__doc__)
    parser.add_argument("--version", action="version", version=f"bincfi {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p = sub.add_parser("analyze", help="disassemble a module and report its indirect targets and branches")
    p.add_argument("elf", type=Path, help="x86-64 ELF executable or shared library")
    p.add_argument("-o", "--output", type=Path, help="write the full analysis as JSON to this file")
    p.add_argument("--json", action="store_true", help="print the full JSON instead of a summary")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("rewrite", help="write a CFI-instrumented copy of a module (the original is not modified)")
    p.add_argument("elf", type=Path, help="x86-64 ELF executable")
    p.add_argument("-o", "--output", type=Path, required=True, help="path of the rewritten copy")
    p.add_argument("--keep-asm", type=Path, metavar="DIR", help="keep the generated assembly and object in DIR")
    p.add_argument(
        "--original-code",
        choices=("int3", "keep"),
        default="int3",
        help="besides the jumps at indirect targets, overwrite the original code with int3 (default) or keep it"
        " byte for byte, data inside code included",
    )
    p.add_argument(
        "--loader", type=Path, default=LOADER, help=f"interpreter for a rewritten executable (default {LOADER})"
    )
    p.add_argument("--keep-interp", action="store_true", help="keep the original interpreter (no cross-module checks)")
    p.add_argument("-q", "--quiet", action="store_true", help="print nothing on success")
    p.set_defaults(func=cmd_rewrite)

    p = sub.add_parser("run", help="run a program under the binCFI loader (modules come from the store)")
    p.add_argument("--loader", type=Path, default=LOADER, help=f"the instrumented loader (default {LOADER})")
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    p.add_argument("program")
    p.add_argument("args", nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("store", help="put rewritten modules in the store, or look them up")
    p.add_argument("action", choices=("put", "path"))
    p.add_argument("files", nargs="+", type=Path)
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    p.add_argument("--force", action="store_true", help="rewrite even if the store has a copy")
    p.add_argument("--original-code", choices=("int3", "keep"), default="int3")
    p.set_defaults(func=cmd_store)

    p = sub.add_parser("install-loader", help=f"rewrite the system loader into {LOADER} (needs root)")
    p.add_argument("--dest", type=Path, default=LOADER)
    p.add_argument("--source", type=Path, default=SYSTEM_LOADER)
    p.set_defaults(func=cmd_install_loader)

    p = sub.add_parser("audit", help="list a program's modules and whether the store has them")
    p.add_argument("program", type=Path)
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    p.set_defaults(func=cmd_audit)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 1
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

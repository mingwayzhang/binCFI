"""Command-line entry point. Subcommands are added milestone by milestone."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from bincfi import __version__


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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bincfi", description=__doc__)
    parser.add_argument("--version", action="version", version=f"bincfi {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p = sub.add_parser("analyze", help="disassemble a module and report its indirect targets and branches")
    p.add_argument("elf", type=Path, help="x86-64 ELF executable or shared library")
    p.add_argument("-o", "--output", type=Path, help="write the full analysis as JSON to this file")
    p.add_argument("--json", action="store_true", help="print the full JSON instead of a summary")
    p.set_defaults(func=cmd_analyze)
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

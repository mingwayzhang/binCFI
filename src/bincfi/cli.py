# SPDX-License-Identifier: BSD-2-Clause
"""Command-line entry point. Subcommands are added milestone by milestone."""

from __future__ import annotations

import argparse
import json
import os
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
    from bincfi import deploy, store
    from bincfi.elf import ElfImage, UnsupportedBinary
    from bincfi.elf.writer import ElfWriteError
    from bincfi.rewrite.assemble import AssemblyError
    from bincfi.rewrite.emit import RewriteError
    from bincfi.rewrite.rewriter import rewrite

    try:
        image = ElfImage.from_path(args.elf)
        # An executable gets the binCFI loader as its interpreter (it then runs as ./prog):
        # a copy needs binCFI's runtime, its original code is not executable.
        interp = deploy.interpreter_for(image, args.loader)
        manifest = _manifest(args) if args.prewarm else []
        result = rewrite(
            args.elf,
            args.output,
            keep_asm=args.keep_asm,
            interp=interp,
            relax=set(args.relax or ()),
            debug_options=args.debug_options,
        )
    except (OSError, UnsupportedBinary, RewriteError, AssemblyError, ElfWriteError, ValueError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    root = _store_root(args)
    # A program opted in to JIT engines (`bincfi jit enable`, a record keyed by its path)
    # carries the opt-in in every copy made of it, this one as the store's.
    word = store.jit_word(root, image.build_id) if interp is not None and image.build_id else 0
    if word:
        out = Path(args.output)
        out.write_bytes(store.with_jit_word(bytearray(out.read_bytes()), word, str(out)))
    if not args.quiet:
        print(result.summary())
        if word:
            print(f"  JIT engines enabled (bincfi jit status {args.elf})")
        if interp is not None:
            print(f"  interpreter: {interp}")
    if interp is not None and not Path(interp).exists():
        print(f"bincfi: note: {interp} is not installed yet: run `sudo bincfi install-loader`", file=sys.stderr)
    if Path(args.elf).stat().st_mode & 0o6000:
        print(
            "bincfi: note: the original is setuid/setgid, the copy is not: an administrator grants that"
            " (chown, chmod u+s); a set-id copy ignores the user's store, so its libraries load uninstrumented",
            file=sys.stderr,
        )
    if args.prewarm:
        entries = deploy.prewarm(
            [args.elf], root, manifest=manifest, jobs=args.jobs, exclude=[args.elf],
            discover=not args.no_discover, loader=args.loader,
        )
        failed = [e for e in entries if not e.ok and not e.found]
        for e in failed:
            print(f"bincfi: {e.status}: {e.path or e.name} {e.error}".rstrip(), file=sys.stderr)
        if not args.quiet:
            done = sum(e.status == "rewritten" for e in entries)
            print(f"  store: {len(entries)} modules ({done} rewritten), {root}")
        return 1 if failed else 0
    if interp is None:
        return 0
    # Modules the program needs that the store does not have would load uninstrumented, and
    # the copy fails at its first transfer through one (or stops in deny mode): say so now
    # rather than at run time.
    try:
        missing = [e for e in deploy.audit(Path(args.elf), root)[1:] if e.status != "instrumented"]
    except (OSError, ValueError):
        missing = []
    if missing:
        names = ", ".join(e.name for e in missing[:6]) + (", ..." if len(missing) > 6 else "")
        print(
            f"bincfi: note: not in the store {root}: {names}; the copy runs only among rewritten"
            f" modules (rewrite with --prewarm, or run `bincfi prewarm {args.elf}`)",
            file=sys.stderr,
        )
    return 0


def _manifest(args: argparse.Namespace) -> list[Path]:
    """The default dlopen manifest unless --no-default-manifest, plus each --manifest."""
    from bincfi import deploy

    manifest = [] if args.no_default_manifest else deploy.default_manifest()
    for m in args.manifest or ():
        manifest += deploy.read_manifest(m)
    return manifest


def _store_root(args: argparse.Namespace) -> Path:
    from bincfi import store

    return args.store if args.store is not None else store.default_root()


def cmd_run(args: argparse.Namespace) -> int:
    import os
    import shutil

    from bincfi import deploy

    loader = args.loader
    prog = args.program if "/" in args.program else shutil.which(args.program)
    if prog is None:
        print(f"bincfi: {args.program}: not found", file=sys.stderr)
        return 127
    env = dict(os.environ)
    if args.store is not None:
        env["BINCFI_STORE"] = str(args.store.resolve())
    # Started as execvp would: argv[0] as typed, a script through its interpreter (DEP-5).
    try:
        file, argv = deploy.launch(prog, args.args, loader, _store_root(args), argv0=args.program)
    except OSError as exc:
        import errno

        name = exc.filename if exc.filename and exc.filename.isprintable() else repr(exc.filename)  # "/bin/sh\r"
        what = f"{name}: " if exc.filename and exc.filename != prog else ""
        print(f"bincfi: {args.program}: {what}{exc.strerror}", file=sys.stderr)
        return 127 if exc.errno == errno.ENOENT else 126
    if not loader.exists():
        print(f"bincfi: {loader} is not installed: run `sudo bincfi install-loader`, or pass --loader", file=sys.stderr)
        return 2
    os.execve(file, argv, env)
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
                path = hit or store.put(root, f, loader=args.loader)
                print(f"{f}: {'already in the store' if hit else 'rewritten'}: {path}")
            else:  # path
                hit = store.lookup(root, f)
                print(f"{f}: {hit if hit else 'not in the store'}")
                status |= hit is None
        except (OSError, UnsupportedBinary, RewriteError, AssemblyError, ValueError) as exc:
            print(f"bincfi: {f}: {exc}", file=sys.stderr)
            status = 2
    return status


def cmd_sites(args: argparse.Namespace) -> int:
    from collections import Counter

    from bincfi.rewrite.sites import RELAXABLE, RewrittenModule, SiteError, describe

    try:
        module = RewrittenModule.from_path(args.file)
    except (OSError, SiteError, ValueError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    counts = Counter(s.kind.value for s in module.sites)
    print(
        f"{args.file}: {len(module.sites)} indirect branch sites ("
        + ", ".join(f"{k} {n}" for k, n in sorted(counts.items()))
        + f"), {module.relaxed_count} relaxed"
    )
    for s in module.sites:
        if (args.all or s.kind in RELAXABLE) and (args.site is None or s.site == args.site):
            print("  " + describe(s))
    return 0


def cmd_override(args: argparse.Namespace) -> int:
    from bincfi import store
    from bincfi.elf import ElfImage, UnsupportedBinary
    from bincfi.rewrite.sites import RELAXABLE, RewrittenModule, SiteError

    root = _store_root(args)
    try:
        bid = store.build_id_of(args.original)
        entries = store.read_overrides(root, bid)
        if args.action == "list":
            for site, reason in sorted(entries.items()):
                print(f"{site:#x} {reason}".rstrip())
            if not entries:
                print(f"{args.original}: no overrides")
            return 0
        if not args.sites:
            print("bincfi: name at least one site (original address, e.g. 0x5828f)", file=sys.stderr)
            return 2
        if args.action == "add":
            for site in args.sites:
                entries[site] = args.reason or ""
        else:
            missing = [s for s in args.sites if s not in entries]
            if missing:
                print(f"bincfi: not overridden: {', '.join(hex(s) for s in missing)}", file=sys.stderr)
                return 2
            for site in args.sites:
                del entries[site]
        # Check the sites before recording anything: against the store copy if there is
        # one, otherwise against a fresh analysis of the original.
        copy = store.path_for(root, bid)
        if copy.is_file():
            RewrittenModule.from_path(copy).with_relaxed(set(entries))
        elif args.action == "add":
            from bincfi.analysis.module import analyze

            branches = analyze(ElfImage.from_path(args.original)).branches
            for site in args.sites:
                if branches.get(site) not in RELAXABLE:
                    raise SiteError(f"{site:#x} is not an indirect jump of {args.original}")
        path = store.write_overrides(root, bid, entries)
        patched = store.relax(root, bid)
    except (OSError, UnsupportedBinary, SiteError, ValueError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    print(f"overrides: {path} ({len(entries)} relaxed)")
    print(f"store copy: {patched} updated" if patched else "store copy: none yet (bincfi store put applies the overrides)")
    return 0


def cmd_install_loader(args: argparse.Namespace) -> int:
    from bincfi import deploy

    try:
        if args.if_stale and deploy.loader_is_current(args.dest, args.source):
            print(f"{args.dest} is current (made from {args.source})")
        else:
            dest = deploy.install_loader(args.dest, args.source)
            print(f"installed {dest} (from {args.source})")
        if args.apt_hook:
            bincfi = Path(sys.prefix) / "bin" / "bincfi"
            hook = deploy.install_apt_hook(bincfi, args.apt_hook_file or deploy.APT_HOOK)
            print(f"apt hook: {hook} (after each dpkg run: {bincfi} install-loader --if-stale)")
    except OSError as exc:
        hint = " (needs root: sudo bincfi install-loader)" if type(exc) is PermissionError and exc.errno else ""
        print(f"bincfi: {exc}{hint}", file=sys.stderr)
        return 2
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    from bincfi import deploy

    root = _store_root(args)
    program = _program(args.program)
    if not program.exists():
        print(f"bincfi: {args.program}: no such file, nor a program in PATH", file=sys.stderr)
        return 2
    runs = deploy.script_programs(program)
    if runs:
        print(f"{program}: a script, run by {' and '.join(map(str, runs))}")
    entries = [e for prog in runs or [program] for e in deploy.audit(prog, root)]
    width = max(len(e.name) for e in entries)
    for e in entries:
        print(f"{e.name:<{width}}  {e.status:<12}  {e.path or ''}")
    loader_ok = deploy.LOADER.exists()
    print(f"loader {deploy.LOADER}: {'installed' if loader_ok else 'not installed'}; store {root}")
    missing = [e for e in entries if e.status != "instrumented"]
    if missing:
        print(f"{len(missing)} of {len(entries)} modules would run uninstrumented (bincfi store put <file>)")
    from bincfi import store

    engines = store.read_jit(root, program)  # the record is keyed by the program's real path
    if engines:
        print(f"JIT engines enabled: {', '.join(engines)} (bincfi jit status {args.program})")
    for note in deploy.jit_notes(runs or [program], root):
        print(note)
    return 1 if missing or not loader_ok else 0


def cmd_prewarm(args: argparse.Namespace) -> int:
    from bincfi import deploy, discover

    root = _store_root(args)
    try:
        manifest = _manifest(args)
    except (OSError, ValueError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    programs = [_program(p) for p in args.programs]
    extra: list[tuple[Path, str]] = []
    if args.trace:  # PROGRAMS is one command line: run it, prewarm what its processes loaded
        programs = [_program(args.programs[0])]
        try:
            rc, seen = discover.trace(list(args.programs))
        except (OSError, RuntimeError) as exc:
            print(f"bincfi: --trace: {exc}", file=sys.stderr)
            return 2
        print(f"  traced      {' '.join(args.programs)}: exit status {rc}, {len(seen)} programs and libraries", flush=True)
        extra = [(p, f"traced: {args.programs[0]}") for p in seen]

    def show(e) -> None:
        if args.quiet and e.ok:
            return
        where = e.path or e.name
        detail = f"  ({e.seconds:.1f} s)" if e.status == "rewritten" else (f"  {e.error}" if e.error and not e.found else "")
        why = f"  [{e.found}]" if e.found else ""
        print(f"  {e.status:<11s} {where}{detail}{why}", flush=True)

    for prog in programs:
        if runs := deploy.script_programs(prog):
            print(f"  script      {prog}: run by {' and '.join(map(str, runs))}")
    entries = deploy.prewarm(
        programs,
        root,
        manifest=manifest,
        jobs=args.jobs,
        force=args.force,
        progress=show,
        discover=not args.no_discover,
        extra=extra,
        skip=args.exclude or (),
        dry_run=args.dry_run,
        loader=args.loader,
    )
    statuses = ("to rewrite", "rewritten", "cached", "failed", "no build-id", "not found")
    counts = {s: sum(1 for e in entries if e.status == s) for s in statuses}
    found = [e for e in entries if e.found]
    print(
        f"{len(entries)} modules: "
        + ", ".join(f"{n} {s}" for s, n in counts.items() if n)
        + (f" ({len(found)} found by discovery)" if found else "")
        + f"; store {root}"
    )
    if bad := [e for e in found if not e.ok]:
        print(f"note: {len(bad)} modules discovery found could not be rewritten (listed above): the programs"
              " fail only if they load them")
    if not deploy.LOADER.exists():
        print(f"note: the binCFI loader {deploy.LOADER} is not installed (sudo bincfi install-loader)")
    for note in deploy.jit_notes([r for p in programs for r in deploy.script_programs(p) or [p]], root):
        print(note)
    return 0 if all(e.ok or e.found for e in entries) else 1


def _program(text: str) -> Path:
    """A program named on the command line: a path, or a name looked up in PATH."""
    import shutil

    if "/" not in text and not Path(text).exists():
        found = shutil.which(text)
        if found:
            return Path(found)
    return Path(text)


def cmd_jit(args: argparse.Namespace) -> int:
    from bincfi import deploy, store
    from bincfi.elf import ElfImage, UnsupportedBinary
    from bincfi.rewrite import jit

    root = _store_root(args)
    if args.action == "status":
        records = store.jit_records(root)
        if args.program is not None:
            path = os.path.realpath(_program(args.program))
            records = {path: records[path]} if path in records else {}
        for program, engines in records.items():
            copy = None
            try:
                copy = store.lookup(root, program)
            except (OSError, UnsupportedBinary, ValueError):
                pass
            if copy is None:
                state = "no store copy yet"
            else:
                from bincfi.rewrite.emit import HEADER_JIT_ENGINES
                from bincfi.rewrite.sites import RewrittenModule

                word = RewrittenModule.from_path(copy).header_u32(HEADER_JIT_ENGINES)
                state = "store copy enabled" if word & jit.engine_word(engines) == jit.engine_word(engines) else "store copy out of date"
            print(f"{program}: {', '.join(engines)} ({state})")
        if not records:
            print(f"{args.program}: no JIT engine enabled" if args.program else "no program has JIT engines enabled")
        return 0
    if args.program is None:
        print("bincfi: name the program", file=sys.stderr)
        return 2
    program = _program(args.program)
    try:
        image = ElfImage.from_path(program)
        if image.interp is None:
            raise ValueError(f"{program} is not a dynamically linked program")
        bid = store.build_id_of(program)
        engines = store.read_jit(root, program)
        if args.action == "enable":
            names = args.engines or deploy.jit_engines_loaded(program)
            if not names:
                raise ValueError(
                    f"{program} loads no JIT engine binCFI supports; name one ({', '.join(jit.ENGINE_BY_NAME)}) "
                    "if it is loaded with dlopen"
                )
            engines = sorted(set(engines) | set(names))
        else:
            engines = sorted(set(engines) - set(args.engines)) if args.engines else []
        path = store.write_jit(root, program, engines)
        patched = store.apply_jit(root, bid)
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


def _add_manifest_options(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--manifest",
        action="append",
        metavar="FILE|NAME",
        help="more modules loaded with dlopen: a file with one path or glob per line, or a built-in "
        "manifest (perl, python3, binutils, gconv); repeatable",
    )
    p.add_argument(
        "--no-default-manifest",
        action="store_true",
        help="leave out what glibc loads with dlopen (NSS modules from /etc/nsswitch.conf, libgcc_s)",
    )
    p.add_argument("-j", "--jobs", type=int, help="rewrites at once (default: by cores and memory, at most 8)")
    p.add_argument(
        "--no-discover",
        action="store_true",
        help="take only the programs, their dependencies and the manifests: not what discovery finds they may"
        " load or start (library names, name patterns, paths and plugin directories in their strings, private"
        " library directories, built-in manifests of the software they load)",
    )


def _hex(text: str) -> int:
    try:
        return int(text, 16)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a hexadecimal address: {text!r}") from None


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
        "--loader", type=Path, default=LOADER, help=f"interpreter for a rewritten executable (default {LOADER})"
    )
    p.add_argument(
        "--prewarm",
        action="store_true",
        help="also rewrite into the store every module the program loads (as `bincfi prewarm`), so the copy runs"
        " protected as it is",
    )
    _add_manifest_options(p)
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    p.add_argument(
        "--relax",
        type=_hex,
        action="append",
        metavar="SITE",
        help="let this indirect jump (original address) reach both target classes; repeatable",
    )
    p.add_argument(
        "--debug-options",
        action="store_true",
        help="internal: the runtime in the copy (ld.so, a static program) honours BINCFI_DEBUG_SS=1:"
        " it reports shadow stack switches it does not follow (tests)",
    )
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
    p.add_argument("--loader", type=Path, default=LOADER, help=f"interpreter for copies of executables (default {LOADER})")
    p.set_defaults(func=cmd_store)

    p = sub.add_parser("sites", help="list the indirect branch sites of a rewritten module and their policy")
    p.add_argument("file", type=Path, help="a rewritten module (store copy or bincfi rewrite output)")
    p.add_argument("--all", action="store_true", help="also list indirect calls and PLT jumps")
    p.add_argument("--site", type=_hex, help="only this site (original address)")
    p.set_defaults(func=cmd_sites)

    p = sub.add_parser("override", help="relax indirect jumps of a module in the store (both target classes)")
    p.add_argument("action", choices=("add", "remove", "list"))
    p.add_argument("original", type=Path, help="the original module")
    p.add_argument("sites", nargs="*", type=_hex, help="original addresses of indirect jumps")
    p.add_argument("--reason", help="why (kept in the overrides file)")
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    p.set_defaults(func=cmd_override)

    p = sub.add_parser("install-loader", help=f"rewrite the system loader into {LOADER} (needs root)")
    p.add_argument("--dest", type=Path, default=LOADER)
    p.add_argument("--source", type=Path, default=SYSTEM_LOADER)
    p.add_argument("--if-stale", action="store_true", help="do nothing if the loader was made from the current system ld.so")
    p.add_argument(
        "--apt-hook",
        action="store_true",
        help="also install an apt hook that runs `install-loader --if-stale` after each dpkg run (bincfi must be root's)",
    )
    p.add_argument("--apt-hook-file", type=Path, default=None, help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_install_loader)

    p = sub.add_parser("audit", help="list a program's modules and whether the store has them")
    p.add_argument("program", help="a program (path, or name in PATH) or #! script")
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser(
        "prewarm", help="rewrite into the store everything the programs load or start: dependencies, manifests and"
        " what discovery predicts"
    )
    p.add_argument(
        "programs", nargs="+", metavar="PROGRAM", help="programs (paths, or names in PATH) or #! scripts (with --trace: one command line)"
    )
    _add_manifest_options(p)
    p.add_argument(
        "--trace",
        action="store_true",
        help="run PROGRAM... as one command line, unprotected, and prewarm every program and library its processes"
        " load (an LD_AUDIT library; put -- before the command if it has options)",
    )
    p.add_argument("-n", "--dry-run", action="store_true", help="list what would be rewritten, and why; rewrite nothing")
    p.add_argument("--exclude", action="append", metavar="GLOB", help="leave out modules whose path or name matches; repeatable")
    p.add_argument("--force", action="store_true", help="rewrite modules the store already has")
    p.add_argument("--loader", type=Path, default=LOADER, help=f"interpreter for copies of executables (default {LOADER})")
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    p.add_argument("-q", "--quiet", action="store_true", help="list only modules that are not in the store")
    p.set_defaults(func=cmd_prewarm)

    p = sub.add_parser("jit", help="let a program's JIT engines (PCRE2, CPython perf) make JIT code, or stop it")
    p.add_argument("action", choices=("enable", "disable", "status"))
    p.add_argument("program", nargs="?", help="a dynamically linked program (path, or name in PATH)")
    p.add_argument("engines", nargs="*", help="engines (default for enable: those the program loads; for disable: all)")
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    p.set_defaults(func=cmd_jit)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 1
    try:
        return args.func(args)
    except BrokenPipeError:  # output piped into `head` and the like
        import os

        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0


if __name__ == "__main__":
    sys.exit(main())

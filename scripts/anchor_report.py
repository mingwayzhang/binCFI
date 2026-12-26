#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Report the anchors M5d's software shadow stack relies on, in this system's glibc and libgcc.

    uv run scripts/anchor_report.py [--json OUT] [--libc F] [--ldso F] [--libgcc F] [--libpthread F] [FILE...]
    python3 -I scripts/roots.py run NAME -- python scripts/anchor_report.py   # inside a root

The anchors are the patterns P1-P12 of M5d (docs/compat.md: exported entry points, glibc's
pointer-mangling signature, the context return, libgcc's eh_return exit, aliases at hooked
addresses). Each is "found", with where, or "missing", with why: M5d treats a missing anchor
as "not followed" (admitted, failing closed, with a warning), so a missing one here is a
feature M5d would not follow on this glibc. Nothing is executed. Modules are found the way
binCFI finds libraries; libpthread only matters before glibc 2.34.

Then, for those modules and every FILE, what the rewriter itself finds
(`analysis/anchors.py`, the hooks `bincfi rewrite` inserts): the anchors found, the
missing ones, the stack switches it follows and those it does not (D7; 0 of each expected in
glibc, libgcc, libstdc++). Exit status 1 if anything is missing or a switch is reported in
glibc or libgcc.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from elftools.elf.elffile import ELFFile  # noqa: E402
from elftools.elf.gnuversions import GNUVerDefSection, GNUVerSymSection  # noqa: E402

from bincfi.analysis.eh import EhInfo  # noqa: E402
from bincfi.deploy import find_library  # noqa: E402
from bincfi.disasm import Flow  # noqa: E402
from bincfi.disasm.insn import Insn, from_capstone, make_decoder  # noqa: E402
from bincfi.elf import ElfImage  # noqa: E402

LOADER = "/lib64/ld-linux-x86-64.so.2"
SETJMP = ("__sigsetjmp", "setjmp", "_setjmp")
LONGJMP = ("longjmp", "_longjmp", "siglongjmp", "__longjmp_chk")
CONTEXT = ("getcontext", "setcontext", "swapcontext", "makecontext")
VFORK = ("vfork", "__vfork")
UNWIND = ("_Unwind_RaiseException", "_Unwind_ForcedUnwind", "_Unwind_Resume", "_Unwind_Resume_or_Rethrow")
CET = ("rdsspq", "rdsspd", "incsspq", "incsspd", "rstorssp", "saveprevssp")
SYS_VFORK = 58


class Module:
    def __init__(self, path: str):
        self.path = path
        self.image = ElfImage.from_path(path)
        self.md = make_decoder()
        self.versions = dynamic_versions(path)  # (name, value) -> version
        self.symbols: dict[str, list[int]] = {}
        for s in [*self.image.dynamic_symbols, *self.image.static_symbols]:
            if s.defined and s.is_function and s.value:
                self.symbols.setdefault(s.name, []).append(s.value)
        sizes = {}
        for s in [*self.image.dynamic_symbols, *self.image.static_symbols]:
            if s.defined and s.is_function and s.size:
                sizes[s.value] = max(sizes.get(s.value, 0), s.size)
        # A function's FDE can end before its code does: glibc's PSEUDO_END opens a second FDE
        # over setcontext's final `xor; ret` (docs/cases.md SS-1). The symbol size covers both.
        self.ranges = {f.code_start: f.end for f in EhInfo(self.image).frame_entries}
        for a, n in sizes.items():
            self.ranges[a] = max(self.ranges.get(a, 0), a + n)

    def addr(self, name: str) -> int | None:
        v = self.symbols.get(name)
        return v[0] if v else None

    def code(self, start: int, end: int | None = None) -> list[Insn]:
        end = end or self.ranges.get(start)
        if end is None:
            return []
        return [from_capstone(ci) for ci in self.md.disasm(self.image.read(start, end - start), start)]

    def functions(self):
        for start in sorted(self.ranges):
            yield start, self.code(start)

    def names_at(self, addr: int) -> list[str]:
        out = []
        for s in [*self.image.dynamic_symbols, *self.image.static_symbols]:
            if s.defined and s.value == addr:
                v = self.versions.get((s.name, s.value))
                out.append(f"{s.name}@{v}" if v else s.name)
        return sorted(set(out))


def dynamic_versions(path: str) -> dict[tuple[str, int], str]:
    out = {}
    with open(path, "rb") as f:
        elf = ELFFile(f)
        dynsym = elf.get_section_by_name(".dynsym")
        versym = next((s for s in elf.iter_sections() if isinstance(s, GNUVerSymSection)), None)
        verdef = next((s for s in elf.iter_sections() if isinstance(s, GNUVerDefSection)), None)
        if dynsym is None or versym is None or verdef is None:
            return out
        names = {}
        for vd, aux in verdef.iter_versions():
            names[vd["vd_ndx"]] = next(aux).name
        for i, sym in enumerate(dynsym.iter_symbols()):
            ndx = versym.get_symbol(i)["ndx"]
            if isinstance(ndx, int) and (ndx & 0x7FFF) in names and sym["st_shndx"] != "SHN_UNDEF":
                out[(sym.name, sym["st_value"])] = names[ndx & 0x7FFF]
    return out


def glibc_version(m: Module) -> str | None:
    """From libc's banner ("... release version 2.31."): symbol versions lag behind releases
    that add no symbols (2.31 defines nothing newer than GLIBC_2.30), and distributions
    backport (RHEL 9's 2.34 defines GLIBC_2.35)."""
    v = re.search(rb"release version (2\.\d+)", m.image.data)
    return v.group(1).decode() if v else None


def writes_rsp(i: Insn) -> bool:
    # the destination is the first operand in Intel syntax (reg_ops would also list a store of %rsp)
    return i.mnemonic == "mov" and i.op_str.split(",", 1)[0].strip() == "rsp" and i.op_str.split(",", 1)[-1].strip() != "rsp"


def rewriter_anchors(path: str) -> dict:
    """What `bincfi rewrite` finds and hooks in this module (analysis/anchors.py)."""
    from bincfi.analysis.anchors import find_anchors
    from bincfi.analysis.module import analyze

    an = find_anchors(analyze(ElfImage.from_path(path)))
    return {
        "found": {k: [hex(x) for x in v] for k, v in sorted(an.found.items())},
        "missing": an.missing,
        "context_returns": len([r for r, k in an.rets.items() if k == "__bincfi_ret_ctx"]),
        "switches": [hex(x) for x in an.switches],
        "unfollowed": [hex(x) for x in an.unfollowed],
    }


def guard(i: Insn, prev: list[Insn]) -> str | None:
    """The pointer guard operand of a `xor`: %fs:0x30 (libc's TCB, up to glibc 2.43), a
    RIP-relative global (ld.so), or `__pointer_chk_guard` through the GOT (`mov
    guard@GOT(%rip),%r11; xor (%r11),REG`: libc in glibc 2.44, Fedora 45)."""
    if i.mnemonic != "xor" or i.mem is None:
        return None
    if i.mem.segment == "fs" and i.mem.disp == 0x30 and i.mem.base is None:
        return "%fs:0x30"
    if i.mem.base == "rip":
        return f"rip:{i.rip_ref:#x}"
    if i.mem.base and not i.mem.index and i.mem.disp == 0:
        load = next((x for x in reversed(prev) if x.reg_ops[:1] == (i.mem.base,)), None)
        if load is not None and load.mnemonic == "mov" and load.rip_ref is not None:
            return f"got:{load.rip_ref:#x}"
    return None


def mangle_signature(code: list[Insn]) -> dict | None:
    """P8: glibc's setjmp (`xor GUARD; rol $0x11`) or longjmp (`ror $0x11; xor GUARD`, then a
    load of %rsp and `jmp *REG`)."""
    rol = [k for k, i in enumerate(code) if i.mnemonic == "rol" and 0x11 in i.imms]
    ror = [k for k, i in enumerate(code) if i.mnemonic == "ror" and 0x11 in i.imms]
    guards = sorted({g for k, i in enumerate(code) if (g := guard(i, code[max(0, k - 3):k]))})
    if ror and guards:
        jumps = [i.addr for i in code[ror[0]:] if i.flow is Flow.JMP and i.indirect and i.mem is None]
        if any(writes_rsp(i) for i in code[ror[0]:]) and jumps:
            return {"kind": "longjmp", "final_jump": hex(jumps[-1]), "guard": guards}
    if rol and guards:
        return {"kind": "mangle", "guard": guards}  # PTR_MANGLE: setjmp, but also atexit, ...
    return None


def context_returns(code: list[Insn]) -> list[int]:
    """P5: a `ret` whose return address the same function pushed after loading %rsp."""
    out, pushed = [], False
    for i in code:
        if writes_rsp(i):
            pushed = False
        elif i.mnemonic == "push":
            pushed = True
        elif i.flow is Flow.RET:
            if pushed:
                out.append(i.addr)
            pushed = False
        elif i.mnemonic == "pop" or (i.flow is Flow.CALL):
            pushed = pushed and i.flow is Flow.CALL
    return out


def eh_return_exit(code: list[Insn]) -> list[dict]:
    """P9: `mov REG,%rsp` followed by `pop %rcx; jmp *%rcx` (with -fcf-protection) or `ret`."""
    out = []
    for k, i in enumerate(code):
        if writes_rsp(i) and i.mem is None:
            rest = [x for x in code[k + 1 : k + 4]]
            if len(rest) >= 2 and rest[0].mnemonic == "pop" and rest[1].flow is Flow.JMP and rest[1].indirect and rest[0].reg_ops == rest[1].reg_ops:
                out.append({"at": hex(i.addr), "form": f"pop %{rest[0].reg_ops[0]}; jmp *%{rest[1].reg_ops[0]}"})
            elif rest and rest[0].flow is Flow.RET:
                out.append({"at": hex(i.addr), "form": "ret"})
    return out


def found(where, **kw) -> dict:
    return {"state": "found", "where": where, **kw}


def missing(why, **kw) -> dict:
    return {"state": "missing", "why": why, **kw}


def report(libc: Module, ldso: Module | None, libgcc: Module | None, libpthread: Module | None) -> dict:
    r: dict = {"glibc": glibc_version(libc), "modules": {"libc": libc.path}}
    ver = tuple(int(x) for x in (r["glibc"] or "0.0").split("."))

    # P1: setjmp family, and none of them calling another.
    at = {n: libc.addr(n) for n in SETJMP}
    if not at["__sigsetjmp"]:
        r["P1"] = missing("no __sigsetjmp")
    else:
        calls = [f"{n} calls {m}" for n, a in at.items() if a for i in libc.code(a) for m, b in at.items()
                 if b and i.flow is Flow.CALL and i.target == b]
        r["P1"] = found({n: hex(a) if a else None for n, a in at.items()}, inner_calls=calls)
        if calls:
            r["P1"] = missing("a setjmp entry calls another (the inner hook must be skipped)", calls=calls)

    # P8 (libc) and P2: the internal longjmp whose final jump commits, reached from the entries.
    sig = {a: s for a, code in libc.functions() if (s := mangle_signature(code))}
    longjmps = {a: s for a, s in sig.items() if s["kind"] == "longjmp"}
    r["P8_libc"] = (found({hex(a): s["final_jump"] for a, s in longjmps.items()}, guards=sorted({g for s in sig.values() for g in s["guard"]}),
                          mangling_functions=len(sig) - len(longjmps)) if longjmps else missing("no demangling longjmp signature"))
    p2 = {}
    for n in LONGJMP:
        a = libc.addr(n)
        if not a:
            p2[n] = "not exported"
            continue
        reach = [i.target for i in libc.code(a) if i.flow in (Flow.CALL, Flow.JMP) and i.target in longjmps]
        if a in longjmps:
            reach.append(a)
        p2[n] = [f"{t:#x} (final jump {longjmps[t]['final_jump']})" for t in reach] or "no internal longjmp reached"
    bad = {n: v for n, v in p2.items() if isinstance(v, str) and v != "not exported"}
    r["P2"] = missing("an entry reaches no internal longjmp", entries=p2) if bad or not longjmps else found(p2)

    # P3: ucontext.__ssp exists from 2.28.
    r["P3"] = found("ucontext_t has __ssp (glibc >= 2.28)") if ver >= (2, 28) else missing(f"glibc {r['glibc']} < 2.28: no __ssp")

    # P4-P6: contexts.
    ctx = {n: libc.addr(n) for n in CONTEXT}
    r["P4"] = found(hex(ctx["getcontext"])) if ctx["getcontext"] else missing("no getcontext")
    p5 = {}
    for n in ("setcontext", "swapcontext"):
        a = ctx[n]
        p5[n] = [hex(x) for x in context_returns(libc.code(a))] if a else None
    r["P5"] = found(p5) if all(p5.values()) else missing("a context return was not found", where=p5)
    if ctx["makecontext"]:
        rets = [hex(i.addr) for i in libc.code(ctx["makecontext"]) if i.flow is Flow.RET]
        r["P6"] = found(hex(ctx["makecontext"]), exits=rets) if rets else missing("makecontext has no ret in its range")
    else:
        r["P6"] = missing("no makecontext")

    # P7: vfork's system call.
    v = next((a for n in VFORK if (a := libc.addr(n))), None)
    if v is None:
        r["P7"] = missing("no vfork")
    else:
        code = libc.code(v)
        sites = [hex(i.addr) for k, i in enumerate(code) if i.flow is Flow.SYSCALL and any(
            x.mnemonic == "mov" and x.reg_ops[:1] in (("eax",), ("rax",)) and SYS_VFORK in x.imms for x in code[max(0, k - 4):k])]
        shape = "; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in code[:8])
        r["P7"] = found(sites, shape=shape) if sites else missing("no syscall with nr 58 in vfork", shape=shape)

    # P8 (ld.so): its private setjmp/longjmp (no symbols there).
    if ldso:
        r["modules"]["ldso"] = ldso.path
        s = {hex(a): sg for a, code in ldso.functions() if (sg := mangle_signature(code))}
        kinds = sorted(x["kind"] for x in s.values())
        r["P8_ldso"] = found(s) if "longjmp" in kinds and "mangle" in kinds else missing("ld.so's private setjmp/longjmp not both found", where=s)

    # P9: libgcc's eh_return exits.
    if libgcc:
        r["modules"]["libgcc_s"] = libgcc.path
        p9 = {n: eh_return_exit(libgcc.code(a)) if (a := libgcc.addr(n)) else None for n in UNWIND}
        r["P9"] = found(p9) if all(p9.values()) else missing("an eh_return exit was not found", where=p9)

    # P12: names at the hooked addresses (a GLIBC_PRIVATE alias may be called from elsewhere).
    hooked = {n: a for n in (*SETJMP, *LONGJMP, *CONTEXT, *VFORK) if (a := libc.addr(n))}
    aliases = {n: libc.names_at(a) for n, a in hooked.items()}
    private = {n: [x for x in v if "GLIBC_PRIVATE" in x] for n, v in aliases.items()}
    private = {n: v for n, v in private.items() if v}
    pt = {}
    if libpthread:
        r["modules"]["libpthread"] = libpthread.path
        undefined = {s.name for s in libpthread.image.dynamic_symbols if not s.defined}
        pt = {"separate": bool(libpthread.addr("pthread_create")),
              "uses": sorted(undefined & {"__libc_longjmp", "__libc_siglongjmp", "longjmp", "siglongjmp"})}
    # An alias at longjmp's address (glibc < 2.34: cancellation's __libc_longjmp) enters the
    # same hooked longjmp; its buffer's slot is validated at the commit (docs/cases.md SS-5).
    r["P12"] = (found("GLIBC_PRIVATE aliases at hooked addresses, followed as the hooked function (SS-5)",
                      private=private, libpthread=pt)
                if private else found("no GLIBC_PRIVATE alias at a hooked address", libpthread=pt))
    r["aliases"] = aliases

    # Whether each module carries glibc's/libgcc's own CET code (informational).
    r["cet_instructions"] = {}
    for key, m in (("libc", libc), ("ldso", ldso), ("libgcc_s", libgcc)):
        if m:
            r["cet_instructions"][key] = sum(1 for _, code in m.functions() for i in code if i.mnemonic in CET)
    return r


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--libc")
    ap.add_argument("--ldso")
    ap.add_argument("--libgcc")
    ap.add_argument("--libpthread")
    ap.add_argument("--json", help="write the report here as JSON")
    ap.add_argument("files", nargs="*", help="more modules for the rewriter's anchors")
    a = ap.parse_args()
    libc = a.libc or find_library("libc.so.6")
    if not libc:
        print("no libc.so.6 found", file=sys.stderr)
        return 2
    ldso = a.ldso or (os.path.realpath(LOADER) if os.path.exists(LOADER) else None)
    libgcc = a.libgcc or find_library("libgcc_s.so.1")
    libpthread = a.libpthread or find_library("libpthread.so.0")
    r = report(Module(str(libc)), Module(str(ldso)) if ldso else None,
               Module(str(libgcc)) if libgcc else None, Module(str(libpthread)) if libpthread else None)
    for k, v in r.items():
        if isinstance(v, dict) and "state" in v:
            detail = {x: y for x, y in v.items() if x != "state"}
            print(f"{k:9} {v['state']:8} {json.dumps(detail)}")
        elif k != "aliases":
            print(f"{k:9} {json.dumps(v)}")
    bad = any(isinstance(v, dict) and v.get("state") == "missing" for v in r.values())
    r["rewriter"] = {}
    for path, glibc in [(libc, True), (ldso, True), (libgcc, True), (libpthread, True)] + [(f, False) for f in a.files]:
        if not path:
            continue
        x = r["rewriter"][str(path)] = rewriter_anchors(str(path))
        print(f"rewriter  {path}: found {json.dumps(x['found'])}, context returns {x['context_returns']},"
              f" missing {x['missing']}, switches {x['switches']}, unfollowed {x['unfollowed']}")
        bad |= bool(x["missing"]) or (glibc and bool(x["switches"] or x["unfollowed"]))
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=2) + "\n")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

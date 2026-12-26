# SPDX-License-Identifier: BSD-2-Clause
"""JIT engines (docs/design.md, "JIT engines").

A JIT engine writes code into memory it makes executable itself. binCFI lets a few engines do
so, in the programs a user opts in (`bincfi jit enable PROGRAM`), and nowhere else:

  - a name list (jit/catalog.py, reviewed code) says which modules get the JIT-style rewrite;
  - the rewriter verifies the engine's facts on the binary (jit/engines/): its allocator's
    calls that ask for executable memory (each identified exactly; any other such call stays
    denied), and the allowed set A, the static functions its JIT code may call. A listed
    module that fails is rewritten strictly, and the summary says which fact failed;
  - the copy gets a 5-byte `jmp G_T` over the first bytes of each member T of A, and no other
    byte of its original code changes (jit/core.py). G_T, in the binCFI segment, checks the
    return address and pushes a shadow stack entry (runtime/jit.s), then jumps to T's
    translation. The pages holding entries become executable only in opted-in processes
    (runtime/ldso/jit.c), so everywhere else the entries are inert.

Everything binCFI does for JIT engines is in this package, runtime/jit.s and
runtime/ldso/jit.c; each engine's special cases cite their docs/cases.md entries. The rest of
binCFI holds no engine's name or fact, and calls only:

  plan(analysis, runtime)        rewrite/rewriter.py: the engine module, the summary lines
  patch(image, data, module, symbols, code_base)
                                 rewrite/rewriter.py: the entries in the copy's bytes
  emit.defs/header/runtime/gates/tables
                                 rewrite/emit.py: what the copy's binCFI segment carries
  report_json(analysis), report_lines(analysis)
                                 analysis/report.py: `bincfi analyze`
  optin.*                        store.py (put), cli.py (rewrite, audit, prewarm)
  cli.add_parser(subparsers)     cli.py: `bincfi jit`
"""

from __future__ import annotations

from dataclasses import dataclass

from bincfi.jit import emit
from bincfi.jit.catalog import ENGINE_BY_NAME, ENGINES, engine_word, listed, notes_for
from bincfi.jit.core import ENTRY_SIZE, ExecRequest, JitError, JitModule, exec_requests, request_summary, with_entries
from bincfi.jit.engines import v8

__all__ = [
    "ENGINES", "ENGINE_BY_NAME", "ENTRY_SIZE", "ExecRequest", "JitError", "JitModule", "Plan",
    "engine_word", "exec_requests", "identify", "listed", "notes_for", "patch", "plan",
    "report_json", "report_lines", "request_summary",
]


def identify(a) -> tuple[JitModule | None, str | None]:
    """(the module's engine data, a line for the rewrite summary): (None, None) for a module
    no name names; (None, why) for a listed module whose facts do not hold."""
    from bincfi.jit import core

    engine = listed(a.image)
    if engine is None:
        return None, None
    try:
        if a.image.interp is None and a.image.kind != "shared":
            raise JitError("a static program")
        allowed = engine.facts(a, exec_requests(a))
        ep = core.plan_entries(a, allowed)
    except JitError as e:
        return None, f"{engine.name} engine not supported here ({e}); its JIT stays denied"
    functions, labels, forwarded, unentered = ep.functions, ep.labels, ep.forwarded, ep.unentered
    jm = JitModule(engine, tuple(allowed.requesters), functions, labels, forwarded, unentered, ep.native)
    n = len(functions) + len(labels)
    sites = f"{len(jm.requesters)} allocation site{'s' if len(jm.requesters) != 1 else ''}"
    line = f"{engine.name} engine: {n} entries on {len(jm.pages)} pages, {sites}"
    if labels:
        line += f"; {len(functions)} functions, {len(labels)} labels"
    if forwarded:
        line += f"; {len(forwarded)} forwarded by their own jump"
    if ep.native:
        line += f"; {len(ep.native)} lone returns run natively"
    if unentered:
        t, why = unentered[0]
        line += f"; {len(unentered)} labels without an entry (JIT code reaching one faults; {t:#x}: {why})"
    return jm, line


@dataclass(frozen=True)
class Plan:
    module: JitModule | None  # an engine module: its allocation sites and entries; None otherwise
    lines: tuple[str, ...]  # for the rewrite summary


def plan(a, runtime: bool = False) -> Plan:
    """What the rewrite of a module does for JIT engines. `runtime`: the module carries the
    loader's runtime (ld.so, a static program): never an engine."""
    jm, report = identify(a) if not runtime else (None, None)
    lines = []
    if report:  # the engine's line, or why a listed module is not one
        lines.append(f"JIT: {report}")
    else:
        requests = request_summary(exec_requests(a))
        if requests:
            lines.append(f"{requests}; no JIT engine binCFI supports: denied at run time")
    blob = v8.rewrite_line(a)
    if blob:
        lines.append(blob)
    return Plan(jm, tuple(lines))


def patch(image, data: bytes, jm: JitModule | None, symbols: dict[str, int], code_base: int) -> bytes:
    """The copy's bytes with the entries written (unchanged for a module of no engine):
    `symbols`, the assembled binCFI section's symbols, at `code_base`."""
    if jm is None:
        return data
    return with_entries(image, data, {t: code_base + symbols[name] for t, name in emit.entry_symbols(jm).items()})


def report_json(a) -> dict:
    """`bincfi analyze -o`'s JIT fields."""
    return {"v8_blob": v8.report_json(a)}


def report_lines(a) -> list[str]:
    """`bincfi analyze`'s JIT lines."""
    line = v8.analyze_line(a)
    return [line] if line else []

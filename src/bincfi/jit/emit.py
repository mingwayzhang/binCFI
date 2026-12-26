# SPDX-License-Identifier: BSD-2-Clause
"""What a JIT engine module's copy gets in its binCFI segment (rewrite/emit.py asks for it):

- the header's JIT fields, at offset 144 of the general header: u32 jit_engine (this module's
  engine, 0 for none), u32 jit_engines (a program's opt-in word, 0 when rewritten; set by
  `bincfi jit enable`, jit/optin.py), u32 jit, jit_size (the JIT record, 0 for none);
- runtime/jit.s, before runtime/lookup.s: the gate and the zone conversion (assembled into
  engine modules only; lookup.s names its macros only under `.if __bincfi_jit_engine`);
- a gate stub per function entry T: `call __bincfi_jit_gate; nopl T; jmp T'`; a label entry
  L jumps straight to L' (a jump makes no frame: nothing to check or push);
- the JIT record, module-relative:
     0  u32 flags            (bit 0: the engine's memory may be writable and executable)
     4  u32 req, req_size    ({u32 return address}: the engine's verified allocation calls)
    12  u32 ent, ent_size    ({u32 address, u32 where its entry goes}, sorted: a function
                             entry's gate stub, a label entry's translation; 0 for a
                             forwarded target, whose own short jump runs natively, and for
                             a lone return. The runtime opens the pages these addresses are
                             on.)
  read by runtime/ldso/jit.c.
"""

from __future__ import annotations

import importlib.resources
from collections.abc import Callable

from bincfi.jit.core import JitModule

HEADER_JIT = 144  # the JIT fields' offset in the binCFI header (rewrite/emit.py)
HEADER_JIT_ENGINES = HEADER_JIT + 4  # the program's opt-in word (jit/optin.py)
RECORD_SIZE = 20
RECORD_RWX = 1


def gate_symbol(t: int) -> str:
    """The assembler symbol of function entry t's gate stub."""
    return f"__bincfi_jit_g_{t:x}"


def label_symbol(t: int) -> str:
    """The assembler symbol of label entry t's destination, its translation."""
    return f"__bincfi_jit_l_{t:x}"


def entry_symbols(jm: JitModule) -> dict[int, str]:
    """Each entry's destination: function entries' gate stubs, label entries' translations."""
    return {**{t: gate_symbol(t) for t in jm.entries}, **{t: label_symbol(t) for t in jm.labels}}


def defs(jm: JitModule | None) -> list[str]:
    """`__bincfi_jit_engine`: the module's engine (0: not an engine module; lookup.s)."""
    return [f"\t.set __bincfi_jit_engine, {jm.engine.id if jm is not None else 0}"]


def header(jm: JitModule | None) -> list[str]:
    """The header's JIT fields (offset 144)."""
    if jm is None:
        return ["\t.long 0, 0, 0, 0"]
    return [f"\t.long {jm.engine.id}, 0", "\t.long __bincfi_jitrec-__bincfi_base, __bincfi_jitrec_end-__bincfi_jitrec"]


def runtime(jm: JitModule | None) -> list[str]:
    """runtime/jit.s, for an engine module."""
    if jm is None:
        return []
    return [importlib.resources.files("bincfi.runtime").joinpath("jit.s").read_text()]


def gates(jm: JitModule | None, label: Callable[[int], str], site_record: str) -> list[str]:
    """JIT code's calls to the allowed targets: the entry over a target's first bytes jumps to
    its stub; the gate checks and pushes, then the target's translation runs (runtime/jit.s
    __bincfi_jit_gate). Every boundary has the callee-entry state, so one FDE covers them all.
    `site_record`: the bytes of the nopl whose disp32 names the target for a violation report."""
    if jm is None:
        return []
    out = ["\t.cfi_startproc"]
    for t in jm.entries:
        out += [f"{gate_symbol(t)}:", "\tcall __bincfi_jit_gate", site_record, f"\t.long {t:#x}", f"\tjmp {label(t)}"]
    out.append("\t.cfi_endproc")
    out += [f"\t.set {label_symbol(t)}, {label(t)}" for t in jm.labels]
    return out


def tables(jm: JitModule | None) -> list[str]:
    """The JIT record and its tables, in the binCFI segment."""
    if jm is None:
        return []
    out = [
        "\t.balign 4",
        "__bincfi_jitrec:",
        f"\t.long {RECORD_RWX if jm.engine.rwx else 0}",
        "\t.long __bincfi_jitreq-__bincfi_base, __bincfi_jitreq_end-__bincfi_jitreq",
        "\t.long __bincfi_jitent-__bincfi_base, __bincfi_jitent_end-__bincfi_jitent",
        "__bincfi_jitrec_end:",
        "__bincfi_jitreq:",
    ]
    out += [f"\t.long {r:#x}" for r in jm.requesters]
    out += ["__bincfi_jitreq_end:", "__bincfi_jitent:"]
    dest = entry_symbols(jm)
    out += [f"\t.long {t:#x}, " + (f"{dest[t]}-__bincfi_base" if t in dest else "0") for t in jm.opened]
    out.append("__bincfi_jitent_end:")
    return out

# SPDX-License-Identifier: BSD-2-Clause
"""Detection of clang's kCFI type checks (`-fsanitize=kcfi`).

kCFI stores a type hash in the code just before every address-taken function (the immediate
of a `mov $hash,%eax` that ends at the function entry), and checks it at each indirect call:

    mov  $-hash,%r10d
    add  -4(%reg),%r10d        ; reads the 4 bytes before the callee
    je   1f
    ud2
 1: call *%reg                 ; or jmp *%reg for a tail call

The read goes through a register, so the rewriter cannot tell that those bytes are data; the
data-pointer rule (analysis/targets.py) also reads the load as a data use. Before header
format 6 the overlay could also overwrite them (docs/cases.md RW-6). binCFI does not support
kCFI binaries; this module finds the check sites so the rewriter can refuse them.
"""

from __future__ import annotations

from collections.abc import Collection

from bincfi.disasm import Disassembly

# kCFI reads the hash at a small negative offset: -4, or further back when
# -fpatchable-function-entry puts nops before the entry.
_MAX_OFFSET = 64


def find_kcfi_checks(dis: Disassembly, reachable: Collection[int]) -> list[int]:
    """Addresses of the reachable kCFI check sequences (their `mov $-hash,%r10d`)."""
    insns = dis.insns
    out = []
    for k in range(1, len(insns) - 2):
        add = insns[k]
        if add.mnemonic != "add" or add.reg_ops != ("r10d",) or add.mem is None:
            continue
        m = add.mem
        if m.base in (None, "rip") or m.index is not None or m.size != 4 or not -_MAX_OFFSET <= m.disp < 0:
            continue
        mov, je, trap = insns[k - 1], insns[k + 1], insns[k + 2]
        if (
            mov.mnemonic == "mov"
            and mov.reg_ops == ("r10d",)
            and len(mov.imms) == 1
            and mov.end == add.addr
            and je.mnemonic == "je"
            and je.addr == add.end
            and trap.mnemonic == "ud2"
            and trap.addr == je.end
            and je.target == trap.end
            and add.addr in reachable
        ):
            out.append(mov.addr)
    return out

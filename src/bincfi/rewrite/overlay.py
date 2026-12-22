# SPDX-License-Identifier: BSD-2-Clause
"""The original-code overlay: what the rewritten file keeps at the original code addresses.

Code that is not rewritten (the kernel, the vDSO, and until M4 the original libraries)
still enters the module at original addresses: the entry point, signal handlers, callbacks,
init functions, and returns into the module from a library function it called. Since M5b
the module's own checked indirect jumps also land here: the lookup routine only checks the
target, and the site runs the original jump again into the target's jmp (runtime/lookup.s).
So in the rewritten copy's original code:

  - every indirect target (any class) gets a `jmp rel32` to its translation, or, when the
    next target is closer than 5 bytes, a `jmp rel8` to an "island" `jmp rel32` placed in
    nearby free bytes;
  - a target with no room for either (a 1-byte `nop` return site right before a jump-table
    target, say) keeps its original instructions and falls through them into the next
    `jmp`: ordinary instructions are copied verbatim into the translation, and RIP-relative
    ones are right at their original address, so running them in place is equivalent.
    The chain stops at any control transfer (it always ends at another target's jmp or
    chain: if there were 5 free bytes on the way, the target would have had room itself),
    and at `syscall`, whose translation may be a system-call hook (rewrite/ldso.py) that
    running it in place would skip;
  - with `fill` (the default, `--original-code int3`), every other byte of a reachable
    instruction becomes `int3`, so stale or unexpected entries trap instead of running
    unchecked original code. Data inside code (gaps), bytes the code reads as data, and
    unreachable "instructions" other than nop/int3 padding are left untouched: the latter
    are often data the linear sweep decoded (a table after a `ret` that only a computed
    pointer reads), and only an unchecked branch could reach them once the whole process
    is rewritten;
  - without `fill` (`--original-code keep`), every other byte keeps its original value, so
    data inside code survives even where the analysis took it for code. Once the whole
    process is rewritten, CFI never sends control to a non-target original address, so
    those bytes are never executed.

The jumps, islands and chains are the same in both modes. Islands go into nop/int3 padding
when there is some in reach, and into other overwritable bytes only otherwise: in `keep`
mode they are the only bytes changed besides the targets', and padding is the least likely
to be data. A target none of this works for keeps an `int3` and is reported.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from bincfi.disasm import Disassembly, Flow

INT3 = 0xCC
JMP32 = 0xE9
JMP8 = 0xEB


@dataclass
class Overlay:
    patches: list[tuple[int, bytes]] = field(default_factory=list)  # (vaddr, new bytes)
    direct: int = 0  # targets with a jmp rel32 in place
    via_island: int = 0  # targets with a jmp rel8 to an island
    chained: int = 0  # targets that run original instructions in place into a jmp
    trapped: list[int] = field(default_factory=list)  # targets left as int3
    preserved_targets: list[int] = field(default_factory=list)  # targets inside preserved bytes
    preserved_bytes: int = 0
    unreachable_bytes: int = 0  # instruction bytes left as they are (not reachable)
    modified_bytes: int = 0  # bytes that differ from the original
    # Accounting (overlay_report): how each target is served and what the bytes are for.
    served: dict[int, str] = field(default_factory=dict)  # target -> direct|island|chain|trap|preserved
    code_bytes: int = 0  # size of the original code ranges
    chain_bytes: int = 0  # original bytes run in place by chains (relied on, not changed)
    fill_bytes: int = 0  # bytes set to int3 by `fill` (not relied on: they only trap)


def _rel32(src_end: int, dst: int) -> bytes:
    return (dst - src_end).to_bytes(4, "little", signed=True)


def build_overlay(
    dis: Disassembly,
    targets: Iterable[int],
    translate: dict[int, int],
    reachable: set[int],
    preserve: Iterable[tuple[int, int]] = (),
    fill: bool = True,
) -> Overlay:
    image = dis.image
    result = Overlay()
    target_set = set(targets)
    targets = sorted(target_set)
    preserve = sorted(preserve)
    for rng in image.code_ranges:
        start, size = rng.start, rng.size
        result.code_bytes += size
        original = image.read(start, size)
        data = bytearray(original)
        free = bytearray(size)  # 1: an instruction byte the overlay may overwrite
        pad = bytearray(size)  # 1: a byte of a nop or int3 instruction
        here = [i for i in dis.insns if start <= i.addr < rng.end]
        for i in here:
            if i.mnemonic in ("nop", "int3"):
                pad[i.addr - start : min(i.end, rng.end) - start] = b"\x01" * (min(i.end, rng.end) - i.addr)
        live = [i.addr in reachable or i.addr in target_set for i in here]
        k = 0
        while k < len(here):
            if live[k]:
                insn = here[k]
                free[insn.addr - start : insn.end - start] = b"\x01" * insn.size
                k += 1
                continue
            # A run of adjacent unreachable instructions. Overwritable only if it is
            # alignment padding: all nop/int3, running into live code or the section end.
            j = k
            while j + 1 < len(here) and not live[j + 1] and here[j + 1].addr == here[j].end:
                j += 1
            run = here[k : j + 1]
            ends_well = (j + 1 < len(here) and live[j + 1] and here[j + 1].addr == here[j].end) or (
                here[j].end == rng.end
            )
            if ends_well and all(i.mnemonic in ("nop", "int3") for i in run):
                free[run[0].addr - start : run[-1].end - start] = b"\x01" * (run[-1].end - run[0].addr)
            else:
                result.unreachable_bytes += run[-1].end - run[0].addr
            k = j + 1
        for p_lo, p_hi in preserve:
            lo, hi = max(p_lo, start) - start, min(p_hi, rng.end) - start
            if lo < hi:
                result.preserved_bytes += sum(free[lo:hi])
                free[lo:hi] = bytes(hi - lo)
        used = bytearray(size)

        local = [t for t in targets if start <= t < rng.end]
        shorts, pending = [], []
        slot_starts: set[int] = set()  # offsets where a jmp (rel32 or rel8) begins
        for k, t in enumerate(local):
            off = t - start
            if not free[off]:
                result.preserved_targets.append(t)
                result.served[t] = "preserved"
                continue
            limit = (local[k + 1] if k + 1 < len(local) else rng.end) - start
            room = 0
            while room < 5 and off + room < limit and free[off + room]:
                room += 1
            if room >= 5:
                data[off] = JMP32
                data[off + 1 : off + 5] = _rel32(t + 5, translate[t])
                used[off : off + 5] = b"\x01" * 5
                slot_starts.add(off)
                result.direct += 1
                result.served[t] = "direct"
            elif room >= 2:
                used[off : off + 2] = b"\x01\x01"
                shorts.append(t)
            else:
                pending.append(t)

        def island_near(src_end: int) -> int | None:
            """A run of 5 free, unused bytes reachable by rel8 from `src_end`, in padding
            if possible."""
            base = src_end - start
            for padding_only in (True, False):
                for dist in range(0, 128):
                    for s in (base + dist, base - dist - 1):
                        if -128 <= s - base <= 127 and 0 <= s and s + 5 <= size:
                            if all(free[s + j] and not used[s + j] and (pad[s + j] or not padding_only) for j in range(5)):
                                return s
            return None

        for t in shorts:
            off = t - start
            island = island_near(t + 2)
            if island is None:
                used[off : off + 2] = b"\0\0"
                pending.append(t)
                continue
            data[off] = JMP8
            data[off + 1] = (island - (off + 2)) & 0xFF
            data[island] = JMP32
            data[island + 1 : island + 5] = _rel32(start + island + 5, translate[t])
            used[island : island + 5] = b"\x01" * 5
            slot_starts.add(off)
            result.via_island += 1
            result.served[t] = "island"

        def unclaimed(lo: int, hi: int) -> bool:
            return hi <= size and all(free[j] and not used[j] for j in range(lo, hi))

        # Highest first, so a chain can end in a later target's chain.
        for t in sorted(pending, reverse=True):
            off = t - start
            u, end = off, None
            while u - off <= 64:
                if u != off and u in slot_starts:
                    end = u
                    break
                insn = dis.at(start + u)
                # Not through a `syscall`: run in place it would skip the system-call hook
                # the translation puts there (rewrite/ldso.py); such a target traps instead (OVL-4).
                if insn is None or insn.flow is not Flow.NONE or not unclaimed(u, u + insn.size):
                    break
                u += insn.size
            if end is None:
                used[off] = 1
                data[off] = INT3
                result.trapped.append(t)
                result.served[t] = "trap"
            else:
                used[off:end] = b"\x01" * (end - off)  # original bytes, run in place
                slot_starts.add(off)
                result.chained += 1
                result.chain_bytes += end - off
                result.served[t] = "chain"

        if fill:
            for i in range(size):
                if free[i] and not used[i]:
                    result.fill_bytes += data[i] != INT3
                    data[i] = INT3
        result.modified_bytes += sum(a != b for a, b in zip(original, data))
        result.patches.append((start, bytes(data)))
    return result


def overlay_report(o: Overlay, classes: dict[int, int]) -> list[str]:
    """What the overlay changes in the original code, and what binCFI relies on there.

    The overlay is the only change to the original code. Its bytes serve one purpose,
    entering the translation at a target, reached by:
      - code binCFI does not rewrite: the kernel (entry point, signal handlers), the vDSO
        returning natively, callbacks from unrewritten modules;
      - since M5b, the module's own checked indirect jumps, which run the original jump
        again into the target's entry (runtime/lookup.s).
    Relied on: the entry jumps, islands and chains. The int3 fill only traps stray entries."""
    from bincfi.analysis.targets import TargetClass

    def pct(n: int) -> str:
        return f"{100 * n / o.code_bytes:.2f}%" if o.code_bytes else "-"

    count = {k: 0 for k in ("direct", "island", "chain", "trap", "preserved")}
    for how in o.served.values():
        count[how] += 1
    entry = 5 * count["direct"]
    short, island = 2 * count["island"], 5 * count["island"]
    relied = entry + short + island + o.chain_bytes
    lines = [
        f"  original code {o.code_bytes} bytes; changed {o.modified_bytes} ({pct(o.modified_bytes)}); "
        f"relied on at run time {relied} ({pct(relied)})",
        f"    entry jmp rel32 at a target: {count['direct']} places, {entry} bytes ({pct(entry)})",
        f"    jmp rel8 to an island: {count['island']} places, {short} + {island} island bytes ({pct(short + island)})",
        f"    chain (original instructions run in place): {count['chain']} places, {o.chain_bytes} bytes "
        f"({pct(o.chain_bytes)}, unchanged)",
        f"    int3 at a target without an entry: {count['trap']}; target in preserved bytes: {count['preserved']}",
        f"    int3 fill (traps stray entries, not relied on): {o.fill_bytes} bytes ({pct(o.fill_bytes)})",
    ]
    names = [c for c in TargetClass if c.name]
    by_class = []
    for c in names:
        n = sum(1 for t in o.served if classes.get(t, 0) & c)
        if n:
            by_class.append(f"{c.name} {n}")
    only_ra = sum(1 for t in o.served if classes.get(t, 0) == TargetClass.RA)
    lines.append(f"    entries by target class (a target can have several): {', '.join(by_class)}; "
                 f"return addresses only (RA): {only_ra}")
    return lines

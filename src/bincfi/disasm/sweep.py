# SPDX-License-Identifier: BSD-2-Clause
"""Linear-sweep disassembly with error detection and correction (paper §2.2), for x86-64.

1. Linear sweep over every code range. Strong anchors (addresses known to start an
   instruction, such as .eh_frame function starts and exported functions) split the sweep
   into chunks, so a decoding error can never run past one.
2. Error detection:
   - invalid opcode, or an instruction that would run over the next anchor;
   - a direct branch whose target is outside the module's code;
   - a direct branch into the middle of an instruction.
3. Error correction: each error becomes a *gap* (bytes treated as data). A gap starts after
   the closest preceding unconditional control transfer and ends at the next known target
   address (or anchor) after the error. For a branch into the middle of an instruction, the
   side with less evidence is blamed: if the branch is reachable from strong anchors through
   direct control flow, its target becomes a new anchor; otherwise the branch itself is in
   a gap. A branch that only skips legacy prefixes (glibc's `je 1f; lock; 1: cmpxchg`) is
   not an error: the instruction is split into a prefix record and the bare instruction.
4. Repeat until a sweep finds no errors.

Bytes that decode cleanly but are never reached by control flow (for example a jump table
placed after a `ret` in hand-written assembly) are not errors; `reachable_from` lets later
stages tell them apart from code.
"""

from __future__ import annotations

import bisect
from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from bincfi.disasm.insn import LEGACY_PREFIXES, Flow, Insn, from_capstone, make_decoder, prefix_insn
from bincfi.elf import CodeRange, ElfImage


class DisassemblyError(Exception):
    pass


@dataclass(frozen=True)
class Gap:
    start: int
    end: int
    reason: str

    def contains(self, addr: int) -> bool:
        return self.start <= addr < self.end


@dataclass
class SweepError:
    addr: int  # address of the faulty instruction, or of the undecodable bytes
    reason: str
    new_anchor: int | None = None  # set when the fix is to trust a branch target instead


class GapSet:
    """Sorted, non-overlapping gaps with O(log n) membership."""

    def __init__(self, gaps: Iterable[Gap] = ()):
        self.gaps = _merge_gaps(list(gaps))
        self._starts = [g.start for g in self.gaps]

    def __iter__(self) -> Iterator[Gap]:
        return iter(self.gaps)

    def __len__(self) -> int:
        return len(self.gaps)

    def find(self, addr: int) -> Gap | None:
        i = bisect.bisect_right(self._starts, addr) - 1
        if i >= 0 and self.gaps[i].contains(addr):
            return self.gaps[i]
        return None

    def covers(self, start: int, end: int) -> bool:
        g = self.find(start)
        return g is not None and end <= g.end

    def cut_at(self, anchors: list[int]) -> GapSet:
        """Truncate every gap at the first anchor inside it (a gap that starts at an anchor
        disappears): an anchor is stronger evidence than a gap, and whatever follows the
        anchor is swept again."""
        out = []
        for g in self.gaps:
            i = bisect.bisect_left(anchors, g.start)
            if i < len(anchors) and anchors[i] < g.end:
                if anchors[i] == g.start:
                    continue
                g = Gap(g.start, anchors[i], g.reason)
            out.append(g)
        return GapSet(out)

    def spans(self) -> tuple[tuple[int, int], ...]:
        return tuple((g.start, g.end) for g in self.gaps)

    def overlapping(self, start: int, end: int) -> list[Gap]:
        i = max(bisect.bisect_right(self._starts, start) - 1, 0)
        out = []
        while i < len(self.gaps) and self.gaps[i].start < end:
            if self.gaps[i].end > start:
                out.append(self.gaps[i])
            i += 1
        return out


@dataclass
class Disassembly:
    """The result: instructions in address order, plus the gaps that were treated as data."""

    image: ElfImage
    insns: list[Insn]
    gaps: list[Gap]
    anchors: frozenset[int]
    rounds: int
    rejected_anchors: frozenset[int] = frozenset()  # branch targets that turned out not to decode
    _addrs: list[int] = field(init=False, repr=False)
    _by_addr: dict[int, Insn] = field(init=False, repr=False)
    _gapset: GapSet = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._addrs = [i.addr for i in self.insns]
        self._by_addr = {i.addr: i for i in self.insns}
        self._gapset = GapSet(self.gaps)

    def __len__(self) -> int:
        return len(self.insns)

    def __iter__(self) -> Iterator[Insn]:
        return iter(self.insns)

    def at(self, addr: int) -> Insn | None:
        """The instruction starting exactly at `addr`."""
        return self._by_addr.get(addr)

    def is_boundary(self, addr: int) -> bool:
        return addr in self._by_addr

    def index_of(self, addr: int) -> int:
        """Position in `insns` of the instruction starting at `addr` (KeyError if none)."""
        i = bisect.bisect_left(self._addrs, addr)
        if i < len(self._addrs) and self._addrs[i] == addr:
            return i
        raise KeyError(addr)

    def between(self, start: int, end: int) -> list[Insn]:
        """Instructions that start in [start, end)."""
        return self.insns[bisect.bisect_left(self._addrs, start) : bisect.bisect_left(self._addrs, end)]

    def containing(self, addr: int) -> Insn | None:
        """The instruction whose bytes include `addr`."""
        i = bisect.bisect_right(self._addrs, addr) - 1
        if i >= 0 and self.insns[i].addr <= addr < self.insns[i].end:
            return self.insns[i]
        return None

    def next_insn(self, insn: Insn) -> Insn | None:
        """The instruction that physically follows `insn`, if it is adjacent."""
        return self._by_addr.get(insn.end)

    def in_gap(self, addr: int) -> bool:
        return self._gapset.find(addr) is not None

    def reachable_from(self, roots: Iterable[int]) -> set[int]:
        """Instruction addresses reachable from `roots` through fall-through and direct branches.

        Calls are assumed to return (the paper's assumption (a)), so the instruction after a
        call is reachable too.
        """
        seen: set[int] = set()
        work = deque(r for r in roots if r in self._by_addr)
        while work:
            addr = work.popleft()
            if addr in seen:
                continue
            insn = self._by_addr.get(addr)
            if insn is None:
                continue
            seen.add(addr)
            if insn.target is not None and insn.target in self._by_addr:
                work.append(insn.target)
            if insn.flow not in (Flow.JMP, Flow.RET, Flow.HALT) and insn.end in self._by_addr:
                work.append(insn.end)
        return seen


def _merge_gaps(gaps: list[Gap]) -> list[Gap]:
    merged: list[Gap] = []
    for g in sorted(gaps, key=lambda g: g.start):
        if merged and g.start <= merged[-1].end:
            last = merged[-1]
            merged[-1] = Gap(last.start, max(last.end, g.end), last.reason)
        else:
            merged.append(g)
    return merged


class Disassembler:
    """Runs the sweep / detect / correct loop for one module."""

    def __init__(
        self,
        image: ElfImage,
        anchors: Iterable[int] = (),
        candidates: Iterable[int] = (),
        max_rounds: int = 50,
    ):
        self.image = image
        self.md = make_decoder()
        self.ranges = image.code_ranges
        self.anchors = {a for a in anchors if image.in_code(a)} | {r.start for r in self.ranges}
        self.strong_anchors = frozenset(self.anchors)
        # Derived anchors (branch targets) whose bytes did not decode: never trusted again.
        self.rejected: set[int] = set()
        # Weaker evidence of code addresses, used only to decide where a gap ends.
        self.candidates = {c for c in candidates if image.in_code(c)}
        self.max_rounds = max_rounds
        self.gaps = GapSet()
        self._chunk_cache: dict[tuple[int, int], tuple[list[Insn], int | None]] = {}
        self._sorted_anchors: list[int] = []
        self._sorted_candidates: list[int] = []
        self._sorted_targets: list[int] = []
        self._reach_cache: tuple[Disassembly, set[int]] | None = None

    def _range_of(self, addr: int) -> CodeRange | None:
        for r in self.ranges:
            if r.contains(addr):
                return r
        return None

    # -- sweep -----------------------------------------------------------------------

    def _chunks(self, rng: CodeRange, anchors: list[int]) -> list[tuple[int, int]]:
        cuts = {rng.start, rng.end}
        cuts.update(anchors[bisect.bisect_left(anchors, rng.start) : bisect.bisect_left(anchors, rng.end)])
        for g in self.gaps.overlapping(rng.start, rng.end):
            cuts.add(max(g.start, rng.start))
            cuts.add(min(g.end, rng.end))
        points = sorted(cuts)
        return [(a, b) for a, b in zip(points, points[1:]) if b > a and not self.gaps.covers(a, b)]

    def _sweep_chunk(self, start: int, end: int) -> tuple[list[Insn], int | None]:
        """Decode [start, end) linearly. Returns the instructions and the address where decoding
        stopped early (invalid bytes, or an instruction that would cross `end`), if it did."""
        key = (start, end)
        cached = self._chunk_cache.get(key)
        if cached is not None:
            return cached
        code = self.image.read(start, end - start)
        insns = [from_capstone(ci) for ci in self.md.disasm(code, start)]
        pos = insns[-1].end if insns else start
        stopped: int | None = pos if pos < end else None
        if stopped is not None:
            # Prefix bytes right before an anchor: a branch target that skips a prefix.
            tail = code[stopped - start :]
            if end in self.anchors and all(b in LEGACY_PREFIXES for b in tail):
                insns.append(prefix_insn(stopped, tail))
                stopped = None
        self._chunk_cache[key] = (insns, stopped)
        return insns, stopped

    def _sweep(self) -> tuple[list[Insn], list[SweepError]]:
        anchors = sorted(self.anchors)
        insns: list[Insn] = []
        errors: list[SweepError] = []
        for rng in self.ranges:
            for start, end in self._chunks(rng, anchors):
                chunk, stopped = self._sweep_chunk(start, end)
                insns.extend(chunk)
                if stopped is not None:
                    errors.append(SweepError(stopped, "undecodable bytes or instruction crossing an anchor"))
        insns.sort(key=lambda i: i.addr)
        return insns, errors

    # -- error detection -------------------------------------------------------------

    def _skips_prefix(self, outer: Insn, target: int) -> bool:
        raw = self.image.read(outer.addr, target - outer.addr)
        if not all(b in LEGACY_PREFIXES for b in raw):
            return False
        inner = next(self.md.disasm(self.image.read(target, outer.end - target), target, 1), None)
        return inner is not None and inner.address + inner.size == outer.end

    def _strong_reach(self, dis: Disassembly) -> set[int]:
        if self._reach_cache is None or self._reach_cache[0] is not dis:
            self._reach_cache = (dis, dis.reachable_from(self.anchors))
        return self._reach_cache[1]

    def _branch_errors(self, dis: Disassembly) -> list[SweepError]:
        errors = []
        for insn in dis.insns:
            t = insn.target
            # Target 0: a call to an undefined weak function in a static binary, which the
            # linker resolves to address 0 (guarded by `if (fn)` and never executed).
            if t is None or t == 0:
                continue
            if not self.image.in_code(t):
                errors.append(SweepError(insn.addr, f"direct branch outside the code, to {t:#x}"))
                continue
            in_gap = dis.in_gap(t)
            if not in_gap and dis.is_boundary(t):
                continue
            if not in_gap:
                outer = dis.containing(t)
                if outer is not None and self._skips_prefix(outer, t):
                    errors.append(SweepError(t, f"branch from {insn.addr:#x} skips a prefix", new_anchor=t))
                    continue
            # Conflict between the branch and the bytes at its target: trust whichever side
            # is reachable from the strong anchors.
            strong_reach = self._strong_reach(dis)
            where = "into a gap" if in_gap else "into an instruction"
            if insn.addr in strong_reach and t not in self.rejected:
                errors.append(SweepError(t, f"branch from {insn.addr:#x} {where}", new_anchor=t))
            else:
                errors.append(SweepError(insn.addr, f"branch {where} at {t:#x}"))
        return errors

    # -- error correction ------------------------------------------------------------

    def _gap_for(self, dis: Disassembly, err: SweepError) -> Gap:
        rng = self._range_of(err.addr)
        assert rng is not None
        # Start: walk back over contiguous instructions to the closest preceding unconditional
        # transfer; the gap starts right after it. Never extend the gap over a strong anchor:
        # if one is reached first, the gap starts at the error itself.
        k = bisect.bisect_left(dis._addrs, err.addr) - 1
        cursor = err.addr
        while True:
            if k < 0:
                start = cursor
                break
            prev = dis.insns[k]
            if prev.end != cursor or prev.addr < rng.start:
                start = cursor  # a break in the instruction stream (range start or earlier gap)
                break
            if prev.is_terminator:
                start = prev.end
                break
            if prev.addr in self.anchors:
                start = err.addr
                break
            cursor = prev.addr
            k -= 1
        start = max(start, rng.start)
        # End: the next known code address after the error.
        end = self._next_known(err.addr, rng.end)
        return Gap(start, max(end, err.addr + 1), err.reason)

    def _next_known(self, addr: int, limit: int) -> int:
        best = limit
        for s in (self._sorted_anchors, self._sorted_candidates, self._sorted_targets):
            i = bisect.bisect_right(s, addr)
            if i < len(s) and s[i] < best:
                best = s[i]
        return best

    def _reject(self, anchor: int, reason: str) -> None:
        if anchor in self.strong_anchors:
            raise DisassemblyError(f"strong anchor {anchor:#x} does not decode: {reason}")
        self.anchors.discard(anchor)
        self.rejected.add(anchor)

    def run(self) -> Disassembly:
        """Sweep, detect, correct, repeat. Every round that finds errors must add an anchor,
        reject a derived anchor for good, or add gap bytes that hold no anchor; all three are
        bounded, so the loop terminates."""
        self._sorted_candidates = sorted(self.candidates)
        for round_no in range(1, self.max_rounds + 1):
            insns, errors = self._sweep()
            dis = Disassembly(
                self.image, insns, list(self.gaps), frozenset(self.anchors), round_no, frozenset(self.rejected)
            )
            errors += self._branch_errors(dis)
            if not errors:
                return dis
            before = (frozenset(self.anchors), len(self.rejected), self.gaps.spans())
            gap_errors = []
            for err in errors:
                if err.new_anchor is not None:
                    if err.new_anchor not in self.rejected:
                        self.anchors.add(err.new_anchor)
                elif err.addr in self.anchors:
                    # The anchor's own bytes do not decode, or run over the next anchor.
                    self._reject(err.addr, err.reason)
                else:
                    gap_errors.append(err)
            self._sorted_anchors = sorted(self.anchors)
            # The paper ends a gap at the next known target. Direct branch targets count, but
            # only from trusted code: "branches" decoded from data point anywhere.
            reach = self._strong_reach(dis)
            self._sorted_targets = sorted({i.target for i in insns if i.target and i.addr in reach})
            new_gaps = list(self.gaps) + [self._gap_for(dis, err) for err in gap_errors]
            self.gaps = GapSet(new_gaps).cut_at(self._sorted_anchors)
            if (frozenset(self.anchors), len(self.rejected), self.gaps.spans()) == before:
                raise DisassemblyError(f"no progress correcting errors: {errors[:3]}")
        raise DisassemblyError(f"disassembly did not converge after {self.max_rounds} rounds")


def disassemble(image: ElfImage, anchors: Iterable[int] = (), candidates: Iterable[int] = ()) -> Disassembly:
    return Disassembler(image, anchors, candidates).run()

# SPDX-License-Identifier: BSD-2-Clause
"""Module translation tables (MTTs): original code address -> translated code address.

Each module has two, one per column of the paper's Figure 2: the RET table (RA, EH, CK, CC;
used by `ret` and indirect jumps) and the CALL table (ES, CK, CC; used by indirect calls and
PLT jumps). A lookup that misses is a CFI violation.

Layout, shared with the lookup code in runtime/lookup.s: a power-of-two array of 8-byte
slots `{u32 key; u32 value}`, where key is the original address and value the translated
address, both relative to the module's load base (so the tables need no relocations). Key 0
marks an empty slot; offset 0 is the ELF header, never code. The home slot of key k is
`(k * HASH_MUL mod 2^32) >> (32 - log2(size))`; collisions probe linearly with wrap-around.
The table is at most half full, so a miss ends at an empty slot after a few probes.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

HASH_MUL = 0x9E3779B1  # 2^32 / golden ratio
MIN_LOG2 = 4


@dataclass(frozen=True)
class HashTable:
    log2: int
    slots: tuple[int, ...]  # key in each slot, 0 when empty

    @property
    def size(self) -> int:
        return 1 << self.log2

    @property
    def mask(self) -> int:
        return self.size - 1

    @property
    def shift(self) -> int:
        return 32 - self.log2

    def home(self, key: int) -> int:
        return ((key * HASH_MUL) & 0xFFFFFFFF) >> self.shift

    def find(self, key: int) -> int | None:
        """The slot holding `key`, probing exactly as the runtime does; None on a miss."""
        i = self.home(key)
        while self.slots[i]:
            if self.slots[i] == key:
                return i
            i = (i + 1) & self.mask
        return None


def build_table(keys: Iterable[int]) -> HashTable:
    keys = sorted(set(keys))
    if any(not 0 < k < 1 << 32 for k in keys):
        raise ValueError("MTT keys must be non-zero 32-bit module offsets")
    log2 = MIN_LOG2
    while (1 << log2) < 2 * len(keys):
        log2 += 1
    table = HashTable(log2, ())
    slots = [0] * table.size
    for k in keys:
        i = table.home(k)
        while slots[i]:
            i = (i + 1) & table.mask
        slots[i] = k
    return HashTable(log2, tuple(slots))

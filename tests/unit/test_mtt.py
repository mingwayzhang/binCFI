# SPDX-License-Identifier: BSD-2-Clause
"""Module translation table layout (rewrite/mtt.py), mirrored by runtime/lookup.s."""

from __future__ import annotations

import random

import pytest

from bincfi.rewrite.mtt import HASH_MUL, MIN_LOG2, build_table


def test_every_key_is_found_and_misses_end_at_an_empty_slot():
    rng = random.Random(1)
    keys = {rng.randrange(0x1000, 0x400000) for _ in range(5000)}
    table = build_table(keys)
    assert table.size >= 2 * len(keys)
    for k in keys:
        slot = table.find(k)
        assert slot is not None and table.slots[slot] == k
    for k in range(0x400000, 0x400000 + 2000):
        assert table.find(k) is None


def test_home_slot_matches_the_runtime_formula():
    table = build_table([0x1139])
    k = 0x1139
    assert table.home(k) == ((k * HASH_MUL) & 0xFFFFFFFF) >> (32 - table.log2)
    assert table.shift == 32 - table.log2 and table.mask == table.size - 1


def test_collisions_probe_linearly_with_wraparound():
    table = build_table([])
    # Keys that share a home slot in a minimal table.
    same = [k for k in range(1, 100000) if table.home(k) == table.mask][:3]
    t = build_table(same)
    assert t.log2 == MIN_LOG2
    slots = sorted(t.find(k) for k in same)
    assert slots == sorted([t.mask, 0, 1])  # wraps from the last slot to the first


def test_empty_table_has_minimum_size():
    t = build_table([])
    assert t.size == 1 << MIN_LOG2 and not any(t.slots)
    assert t.find(0x1234) is None


@pytest.mark.parametrize("bad", [0, 1 << 32, -1])
def test_keys_must_be_nonzero_32_bit(bad):
    with pytest.raises(ValueError):
        build_table([bad])

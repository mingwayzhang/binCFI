# SPDX-License-Identifier: BSD-2-Clause
"""Everything about particular JIT engines stays in the JIT package (src/bincfi/jit/) and the
runtime's jit.c and jit.s: the general CFI code and the rest of the runtime name no engine and
hold none of their facts (docs/design.md, "JIT engines")."""

from __future__ import annotations

import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src" / "bincfi"
JIT_FILES = {SRC / "runtime" / "jit.s", SRC / "runtime" / "ldso" / "jit.c"}
# engines' names and symbols: PCRE2 (not PCREL, a DWARF encoding), CPython's perf trampolines,
# PHP's opcache, V8 and Node.js
ENGINE = re.compile(r"\bpcre2?\b|pcre2_|cpython|_Py[A-Z_]|perf.trampoline|opcache|\bphp|\bv8\b|_ZN2v8|libnode|node\.js", re.IGNORECASE)


def test_general_code_names_no_engine():
    found = []
    for path in sorted(SRC.rglob("*")):
        if path.suffix not in (".py", ".c", ".s") or path in JIT_FILES or (SRC / "jit") in path.parents:
            continue
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if ENGINE.search(line):
                found.append(f"{path.relative_to(SRC)}:{n}: {line.strip()}")
    assert not found, "engine-specific code outside the JIT package:\n" + "\n".join(found)

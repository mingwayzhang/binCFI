# SPDX-License-Identifier: BSD-2-Clause
"""The JIT engines binCFI supports, by name (reviewed code; docs/design.md, "JIT engines").

A name list says which modules get the JIT-style rewrite: libraries by DT_SONAME, executables
by file name. Sonames come from upstream and are the same on every distribution, unlike
package names. An engine made of modules no name list can cover (PHP's extension modules)
names them by facts of its own (Engine.member; jit/engines/opcache.py, docs/cases.md JIT-14).
The rewriter then verifies the engine's facts (jit/engines/) on the binary; a listed module
that fails is rewritten strictly, and the summary says which fact failed.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from bincfi.jit.core import Engine
from bincfi.jit.engines import cpython, opcache, pcre2

ENGINES = (
    Engine(1, "pcre2", pcre2.SONAMES, None, rwx=True, facts=pcre2.facts),  # its 8-, 16- and 32-bit libraries
    Engine(2, "cpython-perf", cpython.SONAMES, cpython.PROGRAMS, rwx=False, facts=cpython.facts),
    Engine(3, "opcache", None, None, rwx=True, facts=opcache.facts, member=opcache.member),  # PHP 8's JIT
)
ENGINE_BY_NAME = {e.name: e for e in ENGINES}

# Programs known to need an engine, for prewarm and audit: (file name, engine, what happens
# without `bincfi jit enable`). A note never enables anything. Programs whose libraries fall
# back to an interpreter when JIT memory is refused (grep -P, git grep -P, GLib's GRegex)
# need nothing and get no note.
NOTES = (
    (r"haproxy", "pcre2", "a regex in its configuration (path_reg, map_reg, ...) is a fatal error"),
    (r"php(-fpm|-cgi)?[0-9.]*", "pcre2", "preg_* functions warn once, then run without JIT, several times slower"),
    (opcache.PROGRAMS, "opcache", "with opcache.jit on, its JIT memory is refused (PHP 8.6 stops at start-up, earlier versions at their first JIT code)"),
    (r"python3\.1[2-9]", "cpython-perf", "`python3 -X perf` and PYTHONPERFSUPPORT=1 fail at start-up"),
)


def engine_word(names) -> int:
    """The header's jit_engines for these engine names."""
    word = 0
    for n in names:
        word |= 1 << (ENGINE_BY_NAME[n].id - 1)
    return word


def notes_for(program: str | os.PathLike) -> list[tuple[str, str]]:
    """(engine, what fails) for each JIT engine `program` is known to need."""
    name = Path(os.path.realpath(program)).name
    return [(engine, what) for pattern, engine, what in NOTES if re.fullmatch(pattern, name)]


def listed(image) -> Engine | None:
    """The engine whose name list names this module (an ElfImage): its DT_SONAME, or the file
    name of an executable (symbolic links resolved) that does not load the engine's library
    (Fedora's and RHEL's python3.12 is a launcher linked to libpython3.12.so, the engine;
    Debian's and Ubuntu's holds the interpreter itself; docs/cases.md JIT-5)."""
    soname = image.soname
    name = Path(os.path.realpath(image.path)).name if image.path else None
    for e in ENGINES:
        if e.member is not None and e.member(image):
            return e
        if soname is not None and e.sonames and re.fullmatch(e.sonames, soname):
            return e
        if soname is None and image.interp is not None and name and e.programs and re.fullmatch(e.programs, name):
            if not any(re.fullmatch(e.sonames, n) for n in image.needed):
                return e
    return None

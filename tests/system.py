# SPDX-License-Identifier: BSD-2-Clause
"""Where this system keeps what the tests use, on any distribution (M5e, docs/compat.md).

Debian and Ubuntu keep libraries in /lib/x86_64-linux-gnu (multiarch), Fedora, RHEL and
SUSE in /lib64 and /usr/lib64. Every path here is found the way binCFI finds libraries
(`deploy.find_library`). A name that is not found gives a path that does not exist, so the
tests' "needs ..." skips keep working.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import functools
import subprocess
import tempfile

from bincfi.deploy import LIBRARY_DIRS, find_library

MISSING = Path("/nonexistent")


def system_lib(name: str) -> Path:
    """A shared library by file name (libc.so.6, libstdc++.so.6, ...)."""
    return find_library(name) or MISSING / name


def static_lib(name: str) -> Path:
    """An archive by file name (libc.a): in the multiarch or the lib64 directory."""
    for d in ("/usr/lib/x86_64-linux-gnu", "/usr/lib64", "/usr/lib"):
        if (Path(d) / name).is_file():
            return Path(d) / name
    return MISSING / name


def system_header(name: str) -> Path:
    """A C header by name, in the multiarch or the plain include directory."""
    for d in ("/usr/include/x86_64-linux-gnu", "/usr/include"):
        if (Path(d) / name).is_file():
            return Path(d) / name
    return MISSING / name


def system_prog(name: str) -> Path:
    """A program by name: /usr/bin, or /bin where /usr is not merged (Debian 11 keeps
    coreutils' ls, echo, true and false only in /bin)."""
    for d in ("/usr/bin", "/bin"):
        if (Path(d) / name).is_file():
            return Path(d) / name
    return MISSING / name


def resolver_jumps(ldso: Path) -> int:
    """How many `jmp *%r11` objdump finds in ld.so: the exits of _dl_runtime_resolve_{fxsave,
    xsave,xsavec} and _dl_runtime_profile_{sse,avx,avx512}, 6 in most builds; RHEL 10, built
    for x86-64-v3, has neither the fxsave nor the sse variant. Before glibc 2.35 they carry
    an MPX prefix (`bnd jmp`); older objdump (binutils 2.30, RHEL 8) says `jmpq`."""
    out = subprocess.run(["objdump", "-d", str(ldso)], capture_output=True, text=True, check=True).stdout
    return len(re.findall(r"\t(?:bnd )?jmpq?\s+\*%r11\s*$", out, re.M))


@functools.cache
def gcc_builds(*flags: str) -> bool:
    """Whether the system gcc compiles and links a program with these flags (GCC 7, openSUSE
    Leap 15.6's, has no -fcf-protection and no -static-pie: docs/cases.md TC-4)."""
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "t.c"
        src.write_text("int main(void) { return 0; }\n")
        try:
            r = subprocess.run(["gcc", *flags, "-o", Path(d) / "t", src], capture_output=True, timeout=120, check=False)
        except OSError:
            return False
        return r.returncode == 0


# -fcf-protection=full where gcc has it (GCC 8 and later): the endbr64 and notrack shapes the
# distributions' builds have.
CF_PROTECTION = ["-fcf-protection=full"] if gcc_builds("-fcf-protection=full") else []

# glibc before 2.34 keeps dlopen and dlsym in libdl; from 2.34 on, -ldl links an empty archive.
DL_LIBS = ["-ldl"]

# Separate modules before glibc 2.34 (libpthread holds the thread functions, libdl dlopen):
# what a -pthread or -ldl program loads besides libc there. From 2.34 on they are stubs
# that nothing built there needs.
GLIBC_COMPANIONS = [p for p in map(system_lib, ("libpthread.so.0", "libdl.so.2", "librt.so.1", "libutil.so.1")) if p.exists()]

LOADER = Path("/lib64/ld-linux-x86-64.so.2")  # the x86-64 ABI's PT_INTERP, on every distribution
LOADER_FILE = Path(os.path.realpath(LOADER))
LIBC = system_lib("libc.so.6")

__all__ = ["CF_PROTECTION", "DL_LIBS", "GLIBC_COMPANIONS", "gcc_builds", "LIBRARY_DIRS", "LIBC", "LOADER", "LOADER_FILE", "MISSING", "resolver_jumps", "static_lib", "system_header", "system_lib", "system_prog"]

# SPDX-License-Identifier: BSD-2-Clause
"""PHP 8's opcache JIT (PHP 8.0 to 8.6; DynASM up to 8.3, IR from 8.4): one engine made of
several modules (docs/design.md "JIT engines", v2):

  - the program, which holds the VM (`execute_ex`): php, php-cgi, php-fpm, phpdbg, with a
    version suffix (Debian: php8.3) or a `zts-` prefix (Fedora's thread-safe build), and
    libphp*.so (Apache's mod_php, the embed SAPI). From PHP 8.5 opcache is linked into it;
  - opcache.so (8.0 to 8.4), a Zend extension (exports `zend_extension_entry`);
  - every extension module: a module exporting `get_module` that uses the Zend API. No name
    list can cover them: third-party extensions (redis, imagick, xdebug) and each
    distribution's directory (/usr/lib/php/<api>/, /usr/lib64/php/modules/,
    /usr/lib64/php8/extensions/, ...). JIT code calls their functions through the pointers
    their function tables hold (docs/cases.md JIT-14).

The JIT runs on `execute_ex`'s frame: the VM jumps into JIT code (`jmp *(%r15)`, an indirect
jump: runtime/jit.s BINCFI_JIT_JUMP), and JIT code jumps back to the VM's handler labels and
its halt label, and calls helpers.

Facts, the same for every module of the engine:
  - allocation sites: every request of executable memory the module makes (jit/core.py
    exec_requests) that is a call, so the runtime can find its return address. Not a list per
    version: 8.0 to 8.3 export zend_jit_startup and zend_jit_protect, 8.4 makes them static
    and its start-up request has a computed protection, 8.6 inlines zend_jit_protect into 15
    functions; every such site in opcache's code is opcache's own (cases.md JIT-13). Memory
    may be writable and executable at once: ZTS builds unprotect the buffer to RWX, and so do
    opcache.jit_debug's perf and gdb modes;
  - the allowed set A: the functions the module takes the address of, its exported functions
    (any other module of the engine can read their addresses from its GOT, extensions
    installed later included), and the code-pointer labels inside its functions (the VM's
    handlers and halt label; user, 2026-12-25, option (c)).
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from bincfi.analysis.module import Analysis
from bincfi.jit.core import Allowed, ExecRequest, JitError, code_labels, export, exported_functions, taken_functions

PROGRAMS = r"(zts-)?(php(-cgi|-fpm)?|phpdbg)[0-9.]*"
SONAMES = r"libphp[0-9.]*\.so"
VM = "execute_ex"


def _defines(image, name: str) -> bool:
    return any(s.name == name and s.defined for s in image.dynamic_symbols)


def _uses_zend(image) -> bool:
    return any(not s.defined and s.name.startswith("zend_") for s in image.dynamic_symbols)


def member(image) -> bool:
    """Whether a module (an ElfImage) belongs to the engine, by its name and its exports."""
    name = Path(os.path.realpath(image.path)).name if image.path else ""
    if image.interp is not None and image.soname is None and re.fullmatch(PROGRAMS, name):
        return _defines(image, VM)
    if image.soname is not None and re.fullmatch(SONAMES, image.soname) or name.startswith("libphp") and name.endswith(".so"):
        return _defines(image, VM)
    if name == "opcache.so":
        return _defines(image, "zend_extension_entry")
    return image.kind == "shared" and _defines(image, "get_module") and _uses_zend(image)


def facts(a: Analysis, requests: list[ExecRequest]) -> Allowed:
    image = a.image
    if (image.interp is not None or (image.soname or "").startswith("libphp")) and export(a, VM) is None:
        raise JitError(f"no export {VM}")
    requesters = tuple(sorted({r.ret for r in requests if r.ret is not None}))
    functions = tuple(sorted(set(taken_functions(a)) | set(exported_functions(a))))
    return Allowed(requesters, functions, code_labels(a))

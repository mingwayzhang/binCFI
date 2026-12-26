# SPDX-License-Identifier: BSD-2-Clause
"""The instrumented ld.so: its runtime (runtime/ldso/rt.c + rt.s) and its syscall hooks.

ld.so is rewritten like any module, plus:
  - its data segment has STATE_PAGES more pages after the link page, for rt.c's state;
  - rt.c, compiled with `gcc -S`, and rt.s are assembled into its code segment;
  - its openat, mmap, munmap and close `syscall` instructions call the runtime's hooks;
  - its entry point becomes rt.s's __bincfi_rt_start, which runs rt_init first.

A static program's copy carries the same runtime (docs/cases.md LDR-7): it has no loader,
and the runtime is what makes the vDSO, signal handlers and executable memory work without
executable original code. Its `syscall` sites are hooked like any module's (FOLLOWED), and
rt_init registers only the program itself and the vDSO.
"""

from __future__ import annotations

import functools
import importlib.resources
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from bincfi.analysis.module import Analysis
from bincfi.disasm import Flow
from bincfi.elf import ElfImage

PAGE = 0x1000
STATE_PAGES = 16
HOOKED = {257: "__bincfi_sys_openat", 9: "__bincfi_sys_mmap", 11: "__bincfi_sys_munmap", 3: "__bincfi_sys_close"}
# M5 (docs/design.md, "Special system calls"): in every module, `syscall` sites with these
# numbers, or with a number that is not a constant, call the module's __bincfi_syscall stub,
# which goes to the loader's rt_syscall through the link page (a plain `syscall` without the
# binCFI loader): execve, execveat (exec following), readlink, readlinkat, openat, open
# (/proc/self/exe), mmap, mprotect, pkey_mprotect, munmap (executable memory), rt_sigaction
# (the kernel enters handlers at their translation), rt_sigreturn (a RIP a handler set),
# exit (a thread's shadow stack is unmapped, M5c), arch_prctl (ARCH_SET_GS turns the shadow
# stack off), prctl (syscall user dispatch refused, docs/cases.md LDR-22), personality
# (READ_IMPLIES_EXEC stripped, LDR-23), rseq (RSEQ_SIG only, LDR-25). clone, vfork and clone3
# are handled inline at their sites (emit.CLONE_FAMILY).
FOLLOWED = frozenset({59, 322, 89, 267, 257, 2, 9, 10, 329, 11, 13, 15, 60, 158, 157, 135, 334})
# In ld.so, whose loading system calls have their own hooks: its execve (it re-executes a
# static program it was asked to run, docs/cases.md LDR-4) and its rseq registration for the
# main thread (glibc 2.35 and later, LDR-25).
LDSO_FOLLOWED = frozenset({59, 322, 334})
GENERIC = "__bincfi_syscall"
EAX = {"eax", "rax", "ax", "al", "ah"}

CFLAGS = [
    "-O2",
    "-std=gnu11",
    "-ffreestanding",
    "-fno-builtin",
    "-fno-tree-loop-distribute-patterns",
    "-fPIC",
    "-fno-plt",
    "-fvisibility=hidden",
    "-fno-stack-protector",
    "-fasynchronous-unwind-tables",  # its FDEs go into every copy's new .eh_frame (rewrite/ehframe.py)
    "-fno-exceptions",
    "-fno-jump-tables",
    "-mgeneral-regs-only",
    "-Wall",
    "-Werror",
]

# Section and symbol directives dropped from gcc's output: everything goes into the one
# section binCFI assembles, and symbols stay local so `as` resolves every reference.
_DROP = re.compile(r"^\s*\.(file|ident|section|text|data|bss|globl|global|previous|addrsig)\b")
_FORBIDDEN = re.compile(r"\.(comm|lcomm|local)\b|@GOTPCREL|@GOTOFF|@TPOFF|@GOT\b|\(%rip\)@")


class RuntimeBuildError(Exception):
    pass


@functools.lru_cache(maxsize=4)
def _cflags(gcc: str) -> list[str]:
    """CFLAGS plus `-fcf-protection=none` where gcc knows the option: GCC 7 (openSUSE Leap 15)
    predates CET and rejects it, and emits no CET code anyway."""
    r = subprocess.run([gcc, "-fcf-protection=none", "-E", "-x", "c", "-o", os.devnull, os.devnull], capture_output=True)
    return [*CFLAGS, "-fcf-protection=none"] if r.returncode == 0 else list(CFLAGS)


# A call through the GOT to a function rt.c defines itself: with -fno-plt, GCC 16 calls the
# `memcpy` it emits for a struct copy as `call *memcpy@GOTPCREL(%rip)`, without the hidden
# visibility of rt.c's own memcpy (Fedora 45). It becomes a direct call.
_GOT_CALL = re.compile(r"\b(call|jmp)\s+\*([A-Za-z_][\w.]*)@GOTPCREL\(%rip\)")


def is_ldso(image: ElfImage) -> bool:
    return (image.soname or "").startswith("ld-linux")


def is_static_program(image: ElfImage) -> bool:
    """A statically linked executable (static or static-pie): no interpreter."""
    return image.kind in ("exec", "pie") and image.interp is None and image.entry != 0 and not is_ldso(image)


@functools.lru_cache(maxsize=4)
def runtime_source(state_size: int = STATE_PAGES * PAGE) -> str:
    """rt.c (with jit.c, which it includes) compiled to assembly that can be pasted into a
    module's code section, followed by rt.s."""
    gcc = shutil.which("gcc")
    if gcc is None:
        raise RuntimeBuildError("gcc is needed to build the ld.so runtime")
    pkg = importlib.resources.files("bincfi.runtime").joinpath("ldso")
    with tempfile.TemporaryDirectory(prefix="bincfi-rt-") as tmp:
        src = Path(tmp) / "rt.c"
        out = Path(tmp) / "rt.s"
        src.write_text(pkg.joinpath("rt.c").read_text())
        (Path(tmp) / "jit.c").write_text(pkg.joinpath("jit.c").read_text())  # rt.c includes it (JIT engines)
        r = subprocess.run([gcc, *_cflags(gcc), f"-DSTATE_SIZE={state_size}", "-S", "-o", out, src], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeBuildError(f"compiling rt.c failed:\n{r.stderr}")
        text = out.read_text().splitlines()
        defined = {m.group(1) for line in text if (m := re.match(r"([A-Za-z_][\w.]*):", line))}
        lines = []
        for line in text:
            if _DROP.match(line):
                continue
            line = _GOT_CALL.sub(lambda m: f"{m.group(1)}\t{m.group(2)}" if m.group(2) in defined else m.group(0), line)
            if _FORBIDDEN.search(line):
                raise RuntimeBuildError(f"rt.c must not need relocations or writable data: {line.strip()}")
            line = line.replace("@PLT", "")
            line = re.sub(r"\.L([A-Za-z_]*\d+)\b", r".Lrt_\1", line)
            lines.append(line)
    return "\n".join(["# rt.c (gcc -S)", *lines, "# rt.s", pkg.joinpath("rt.s").read_text()])


@dataclass
class LdsoRuntime:
    hooks: dict[int, str]  # syscall instruction address -> hook routine
    source: str  # assembly for the runtime
    state: int  # module-relative address of rt.c's struct state
    state_size: int
    static: bool = False  # a static program's copy, not ld.so's


def syscall_numbers(a: Analysis) -> dict[int, int | None]:
    """Every reachable `syscall` instruction and its number: a `mov $n` to %eax (or `xor
    %eax,%eax`) earlier in the same straight-line run, with nothing in between that writes
    %eax or is a branch target (another path could arrive with a different number); None
    when it is not a constant."""
    insns = a.dis.insns
    landing = set(a.targets.classes)
    landing.update(i.target for i in insns if i.target is not None)
    out: dict[int, int | None] = {}
    for k, insn in enumerate(insns):
        if insn.mnemonic != "syscall" or insn.addr not in a.reachable:
            continue
        nr = None
        for j in range(k - 1, max(k - 16, -1), -1):
            p = insns[j]
            if p.end != insns[j + 1].addr or p.flow not in (Flow.NONE,) or insns[j + 1].addr in landing:
                break
            if p.reg_ops and p.reg_ops[0] in EAX:
                if p.mnemonic == "mov" and p.imms and p.mem is None and len(p.reg_ops) == 1:
                    nr = p.imms[0]
                elif p.mnemonic == "xor" and p.mem is None and len(p.reg_ops) == 2 and p.reg_ops[0] == p.reg_ops[1]:
                    nr = 0
                break
        out[insn.addr] = nr
    return out


def syscall_hooks(a: Analysis) -> dict[int, str]:
    """ld.so's hooked `syscall` sites: its loading system calls (HOOKED), and its execve."""
    out = {}
    for addr, nr in syscall_numbers(a).items():
        if nr in HOOKED:
            out[addr] = HOOKED[nr]
        elif nr in LDSO_FOLLOWED:
            out[addr] = GENERIC
    return out


def followed_syscalls(a: Analysis) -> dict[int, str]:
    """Any other module's hooked `syscall` sites (FOLLOWED numbers and unknown numbers)."""
    return {addr: GENERIC for addr, nr in syscall_numbers(a).items() if nr is None or nr in FOLLOWED}


def prepare(a: Analysis, state: int) -> LdsoRuntime:
    hooks = syscall_hooks(a)
    missing = set(HOOKED.values()) - set(hooks.values())
    if missing:
        raise RuntimeBuildError(f"ld.so: no syscall site found for {', '.join(sorted(missing))}")
    return LdsoRuntime(hooks, runtime_source(), state, STATE_PAGES * PAGE)


def prepare_static(a: Analysis, state: int) -> LdsoRuntime:
    """The runtime for a static program's copy (is_static_program)."""
    return LdsoRuntime(followed_syscalls(a), runtime_source(), state, STATE_PAGES * PAGE, static=True)

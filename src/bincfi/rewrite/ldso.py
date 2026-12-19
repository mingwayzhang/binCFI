"""The instrumented ld.so: its runtime (runtime/ldso/rt.c + rt.s) and its syscall hooks.

ld.so is rewritten like any module, plus:
  - its data segment has STATE_PAGES more pages after the link page, for rt.c's state;
  - rt.c, compiled with `gcc -S`, and rt.s are assembled into its code segment;
  - its openat, mmap, munmap and close `syscall` instructions call the runtime's hooks;
  - its entry point becomes rt.s's __bincfi_rt_start, which runs rt_init first.
"""

from __future__ import annotations

import functools
import importlib.resources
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
    "-fno-asynchronous-unwind-tables",
    "-fno-exceptions",
    "-fcf-protection=none",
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


def is_ldso(image: ElfImage) -> bool:
    return (image.soname or "").startswith("ld-linux")


@functools.lru_cache(maxsize=4)
def runtime_source(state_size: int = STATE_PAGES * PAGE) -> str:
    """rt.c compiled to assembly that can be pasted into a module's code section, followed
    by rt.s."""
    gcc = shutil.which("gcc")
    if gcc is None:
        raise RuntimeBuildError("gcc is needed to build the ld.so runtime")
    pkg = importlib.resources.files("bincfi.runtime").joinpath("ldso")
    with tempfile.TemporaryDirectory(prefix="bincfi-rt-") as tmp:
        src = Path(tmp) / "rt.c"
        out = Path(tmp) / "rt.s"
        src.write_text(pkg.joinpath("rt.c").read_text())
        r = subprocess.run([gcc, *CFLAGS, f"-DSTATE_SIZE={state_size}", "-S", "-o", out, src], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeBuildError(f"compiling rt.c failed:\n{r.stderr}")
        lines = []
        for line in out.read_text().splitlines():
            if _DROP.match(line):
                continue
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


def syscall_hooks(a: Analysis) -> dict[int, str]:
    """The `syscall` instructions whose number is a constant in HOOKED: a `mov $n` to %eax
    earlier in the same straight-line run, with nothing in between that writes %eax or is a
    branch target (another path could arrive with a different number)."""
    insns = a.dis.insns
    landing = set(a.targets.classes)
    landing.update(i.target for i in insns if i.target is not None)
    out = {}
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
                break
        if nr in HOOKED:
            out[insn.addr] = HOOKED[nr]
    return out


def prepare(a: Analysis, state: int) -> LdsoRuntime:
    hooks = syscall_hooks(a)
    missing = set(HOOKED.values()) - set(hooks.values())
    if missing:
        raise RuntimeBuildError(f"ld.so: no syscall site found for {', '.join(sorted(missing))}")
    return LdsoRuntime(hooks, runtime_source(), state, STATE_PAGES * PAGE)

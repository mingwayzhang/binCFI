# SPDX-License-Identifier: BSD-2-Clause
"""Control-flow hijacks in C programs: the original goes where the corrupted pointer says;
the rewritten copy stops with a CFI violation (SIGABRT and a binCFI message).

The corruptions are simulated in-process (a pointer is overwritten on purpose), so the
original's behaviour is deterministic and the test needs no exploit.
"""

from __future__ import annotations

import shutil
import signal
import subprocess
from pathlib import Path

import pytest

from bincfi.rewrite.rewriter import rewrite
from tests.system import CF_PROTECTION, DL_LIBS, system_lib

SOURCE = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void say(const char *s) { ssize_t n = write(1, s, strlen(s)); (void)n; }

/* The hijack primitives are assembly so that every optimisation level behaves the same.
 *   smash(where): overwrite this call's own return address with `where`, then return,
 *                 as after a stack buffer overflow.
 *   icall_return_address(): take a return address off the stack and call it.
 *   tail_to(where): a tail call to `where` (unwind information says the frame is gone, so
 *                   binCFI labels the jump a tail call: CALL-class targets only).
 *   tail_return_address(): take a return address off the stack and tail-call it. */
__asm__(
    "    .text\n"
    "    .globl smash\n"
    "    .hidden smash\n"
    "    .type smash, @function\n"
    "smash:\n"
    "    mov %rdi, (%rsp)\n"
    "    xor %edi, %edi\n"           /* a smashed return into _exit exits with status 0 */
    "    ret\n"
    "    .size smash, .-smash\n"
    "    .globl icall_return_address\n"
    "    .hidden icall_return_address\n"
    "    .type icall_return_address, @function\n"
    "icall_return_address:\n"
    "    sub $8, %rsp\n"
    "    call get_ra\n"
    "1:  cmpb $0, ra_pass(%rip)\n"
    "    jne 2f\n"
    "    movb $1, ra_pass(%rip)\n"
    "    call *%rax\n"                 /* %rax = 1b: a return address used as a call target */
    "    ud2\n"
    "2:  and $-16, %rsp\n"
    "    call second_pass\n"
    "    ud2\n"
    "get_ra:\n"
    "    mov (%rsp), %rax\n"
    "    ret\n"
    "    .size icall_return_address, .-icall_return_address\n"
    "    .local ra_pass\n"
    "    .comm ra_pass, 1, 1\n"
    "    .globl tail_to\n"
    "    .hidden tail_to\n"
    "    .type tail_to, @function\n"
    "tail_to:\n"
    "    .cfi_startproc\n"
    "    jmp *%rdi\n"
    "    .cfi_endproc\n"
    "    .size tail_to, .-tail_to\n"
    "    .globl tail_return_address\n"
    "    .hidden tail_return_address\n"
    "    .type tail_return_address, @function\n"
    "tail_return_address:\n"
    "    sub $8, %rsp\n"
    "    call get_ra\n"
    "1:  cmpb $0, tail_pass(%rip)\n"
    "    jne 2f\n"
    "    movb $1, tail_pass(%rip)\n"
    "    mov %rax, %rdi\n"
    "    call tail_to\n"              /* tail_to jumps to 1b: a return address */
    "    ud2\n"
    "2:  and $-16, %rsp\n"
    "    call second_pass\n"
    "    ud2\n"
    "    .size tail_return_address, .-tail_return_address\n"
    "    .local tail_pass\n"
    "    .comm tail_pass, 1, 1\n");
void smash(void *where);
void icall_return_address(void);
long tail_to(void *where);
void tail_return_address(void);

__attribute__((used)) void second_pass(void) {
    say("second pass\n");
    _exit(0);
}

static volatile int offset = 4; /* not a constant: the compiler cannot fold f+4 */

__attribute__((used, noreturn)) static void landing_body(void) {
    say("landed\n");
    _exit(0);
}

/* The victims start with a 4-byte endbr64 whatever the compiler (GCC 7 emits none: docs/cases.md
 * TC-4), so f+4 is the first instruction of the body. */
__asm__(
    "    .text\n"
    "    .globl add\n"
    "    .type add, @function\n"
    "add:\n"
    "    .cfi_startproc\n"
    "    .byte 0xf3, 0x0f, 0x1e, 0xfa\n"  /* endbr64 */
    "    lea (%rdi,%rsi), %eax\n"
    "    ret\n"
    "    .cfi_endproc\n"
    "    .size add, .-add\n"
    "    .globl landing\n"
    "    .type landing, @function\n"
    "landing:\n"
    "    .cfi_startproc\n"
    "    .byte 0xf3, 0x0f, 0x1e, 0xfa\n"
    "    jmp landing_body\n"
    "    .cfi_endproc\n"
    "    .size landing, .-landing\n");
int add(int a, int b);
void landing(void);

/* A function pointer corrupted to point past add's endbr64, into its body. */
static int fp_into_body(void) {
    int (*fp)(int, int) = (int (*)(int, int))((char *)add + offset);
    say(fp(2, 3) == 5 ? "body ran\n" : "wrong\n");
    return 0;
}

/* A return address overwritten with an address inside landing(), past its endbr64. */
static int ret_into_body(void) {
    smash((char *)landing + offset);
    say("not reached\n");
    return 1;
}

/* A return into another module: a libc function that ends the process and is not a return
 * target there (`name`, chosen by the test: _exit, or exit where _exit follows a call to a
 * noreturn function). Looked up at run time: `&_exit` in a non-PIE program is the program's
 * own canonical PLT entry, a code-pointer constant there. */
static int ret_into_libc(const char *name) {
    smash(dlsym(RTLD_DEFAULT, name));
    return 1;
}

/* Not a hijack: a tail call through a pointer from dlsym to getppid, which is only an
 * exported symbol of libc (libc never takes its address). Allowed: a tail call may go
 * wherever a call may. */
static int tail_into_libc(void) {
    long r = tail_to(dlsym(RTLD_DEFAULT, "getppid"));
    say(r == getppid() ? "tail call ok\n" : "wrong\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (!strcmp(argv[1], "fp")) return fp_into_body();
    if (!strcmp(argv[1], "ret")) return ret_into_body();
    if (!strcmp(argv[1], "icall-ra")) { icall_return_address(); return 1; }
    if (!strcmp(argv[1], "ret-libc")) return argc > 2 ? ret_into_libc(argv[2]) : 2;
    if (!strcmp(argv[1], "tail-ra")) { tail_return_address(); return 1; }
    if (!strcmp(argv[1], "tail-libc")) return tail_into_libc();
    return 2;
}
"""

VARIANTS = {
    "pie-O0": ["-O0", "-fPIE", "-pie"],
    "pie-O2": ["-O2", "-fPIE", "-pie"],
    "nopie-O0": ["-O0", "-fno-pie", "-no-pie"],
    "nopie-O2": ["-O2", "-fno-pie", "-no-pie"],
}
FLAGS = [*CF_PROTECTION, "-fno-stack-protector"]


@pytest.fixture(scope="module")
def programs(tmp_path_factory: pytest.TempPathFactory, cfi_runtime) -> dict[str, tuple[Path, Path]]:
    if shutil.which("gcc") is None:
        pytest.skip("gcc not installed")
    d = tmp_path_factory.mktemp("hijack")
    src = d / "hijack.c"
    src.write_text(SOURCE)
    out = {}
    for name, flags in VARIANTS.items():
        exe = d / f"hijack-{name}"
        subprocess.run(["gcc", *flags, *FLAGS, "-o", exe, src, *DL_LIBS], check=True)
        copy = d / f"hijack-{name}.cfi"
        rewrite(exe, copy, interp=str(cfi_runtime.short_loader))  # started by the kernel
        out[name] = (exe, copy)
    return out


def run(path: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([str(path), *args], capture_output=True, timeout=30, check=False, env=env)


@pytest.fixture(scope="module")
def ret_victim() -> str:
    """A libc function that ends the process and is not in libc's RET table. `_exit` is in it
    where the function before it ends with a call to a noreturn function (Debian 13's and
    Fedora 45's `_Fork` with `call __stack_chk_fail`): that call's return address is `_exit`
    (docs/cases.md, "Open cases and explained residue")."""
    from bincfi.analysis.module import analyze
    from bincfi.analysis.targets import TargetClass as T
    from bincfi.elf import ElfImage

    a = analyze(ElfImage.from_path(system_lib("libc.so.6")))
    names = {s.name: s.value for s in a.image.dynamic_symbols if s.defined}
    ret = T.RA | T.EH | T.CK | T.CC
    return next(n for n in ("_exit", "exit", "quick_exit") if n in names and not a.targets.classes.get(names[n], 0) & ret)


# Every changed return address is a violation on the shadow stack (M5d: no table fallback).
RET = "ret (return address changed; shadow stack)"


@pytest.mark.parametrize("variant", VARIANTS)
@pytest.mark.parametrize(
    "scenario,branch,original_says",
    [
        ("fp", "icall", b"body ran\n"),
        ("ret", RET, b"landed\n"),
        ("icall-ra", "icall", b"second pass\n"),
        ("tail-ra", "tail call", b"second pass\n"),
    ],
)
def test_hijack_is_stopped(programs, cfi_runtime, variant, scenario, branch, original_says):
    exe, copy = programs[variant]
    before = run(exe, scenario)
    assert (before.returncode, before.stdout) == (0, original_says), before
    after = run(copy, scenario, env=cfi_runtime.env())
    assert after.returncode == -signal.SIGABRT, after
    assert f"binCFI: CFI violation: {branch} at 0x".encode() in after.stderr
    assert after.stdout == b""


@pytest.mark.parametrize("variant", VARIANTS)
def test_return_into_another_module_is_stopped(programs, cfi_runtime, variant, ret_victim):
    """With ld.so and libc rewritten, a return into libc's _exit (an exported function, not a
    return target) is a violation: the shadow stack's entry says otherwise (M5d; before it, the
    loader's dispatcher checked libc's RET table)."""
    exe, copy = programs[variant]
    before = run(exe, "ret-libc", ret_victim)
    assert (before.returncode, before.stdout) == (0, b""), before
    after = cfi_runtime.run([copy, "ret-libc", ret_victim])
    assert after.returncode == -signal.SIGABRT, after
    assert f"binCFI: CFI violation: {RET} at 0x".encode() in after.stderr, after.stderr


@pytest.mark.parametrize("variant", VARIANTS)
def test_whole_process_hijacks_are_stopped(programs, cfi_runtime, variant, ret_victim):
    """The original program run under the binCFI loader: it is swapped for its store copy when
    ld.so opens it, and every hijack ends in a violation without any other warning."""
    exe, _ = programs[variant]
    cfi_runtime.put(exe)
    for scenario, branch in [
        ("fp", "icall"),
        ("ret", RET),
        ("icall-ra", "icall"),
        ("ret-libc", RET),
        ("tail-ra", "tail call"),
    ]:
        after = cfi_runtime.run([exe, scenario, *([ret_victim] if scenario == "ret-libc" else [])])
        assert after.returncode == -signal.SIGABRT, (scenario, after)
        assert after.stderr.startswith(f"binCFI: CFI violation: {branch} at 0x".encode()), (scenario, after.stderr)


@pytest.mark.parametrize("variant", VARIANTS)
def test_tail_call_into_another_module(programs, cfi_runtime, variant):
    """A tail call to an exported-only function of libc, through a pointer from dlsym, is
    checked against libc's CALL table and allowed (under the paper's Figure 2, where an
    indirect jump checks the RET table, it would be a false violation)."""
    exe, _ = programs[variant]
    cfi_runtime.put(exe)
    after = cfi_runtime.run([exe, "tail-libc"])
    assert (after.returncode, after.stdout, after.stderr) == (0, b"tail call ok\n", b""), after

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

__attribute__((noinline)) int add(int a, int b) { return a + b; }

/* A function pointer corrupted to point past add's endbr64, into its body. */
static int fp_into_body(void) {
    int (*fp)(int, int) = (int (*)(int, int))((char *)add + offset);
    say(fp(2, 3) == 5 ? "body ran\n" : "wrong\n");
    return 0;
}

__attribute__((noinline)) void landing(void) {
    say("landed\n");
    _exit(0);
}

/* A return address overwritten with an address inside landing(), past its endbr64. */
static int ret_into_body(void) {
    smash((char *)landing + offset);
    say("not reached\n");
    return 1;
}

/* A return into another module: libc's _exit, which is not a return target there. Looked
 * up at run time: `&_exit` in a non-PIE program is the program's own canonical PLT entry, a
 * code-pointer constant there. */
static int ret_into_libc(void) {
    smash(dlsym(RTLD_DEFAULT, "_exit"));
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
    if (!strcmp(argv[1], "ret-libc")) return ret_into_libc();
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
FLAGS = ["-fcf-protection=full", "-fno-stack-protector"]
MODES = ["int3", "keep"]  # --original-code: CFI is enforced the same way in both


@pytest.fixture(scope="module")
def programs(tmp_path_factory: pytest.TempPathFactory) -> dict[tuple[str, str], tuple[Path, Path]]:
    if shutil.which("gcc") is None:
        pytest.skip("gcc not installed")
    d = tmp_path_factory.mktemp("hijack")
    src = d / "hijack.c"
    src.write_text(SOURCE)
    out = {}
    for name, flags in VARIANTS.items():
        exe = d / f"hijack-{name}"
        subprocess.run(["gcc", *flags, *FLAGS, "-o", exe, src], check=True)
        for mode in MODES:
            copy = d / f"hijack-{name}.{mode}.cfi"
            rewrite(exe, copy, original_code=mode)
            out[name, mode] = (exe, copy)
    return out


def run(path: Path, arg: str) -> subprocess.CompletedProcess:
    return subprocess.run([str(path), arg], capture_output=True, timeout=30, check=False)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("variant", VARIANTS)
@pytest.mark.parametrize(
    "scenario,branch,original_says",
    [
        ("fp", "icall", b"body ran\n"),
        ("ret", "ret", b"landed\n"),
        ("icall-ra", "icall", b"second pass\n"),
        ("tail-ra", "tail call", b"second pass\n"),
    ],
)
def test_hijack_is_stopped(programs, variant, mode, scenario, branch, original_says):
    exe, copy = programs[variant, mode]
    before = run(exe, scenario)
    assert (before.returncode, before.stdout) == (0, original_says), before
    after = run(copy, scenario)
    assert after.returncode == -signal.SIGABRT, after
    assert f"binCFI: CFI violation: {branch} at 0x".encode() in after.stderr
    assert after.stdout == b""


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("variant", VARIANTS)
def test_return_into_another_module_is_stopped(programs, cfi_runtime, variant, mode):
    """With ld.so and libc rewritten, a return into libc's _exit (an exported function, not a
    return target) is checked against libc's RET table by the loader's dispatcher."""
    exe, copy = programs[variant, mode]
    before = run(exe, "ret-libc")
    assert (before.returncode, before.stdout) == (0, b""), before
    after = cfi_runtime.run([copy, "ret-libc"])
    assert after.returncode == -signal.SIGABRT, after
    assert b"binCFI: CFI violation: ret at 0x" in after.stderr, after.stderr


@pytest.mark.parametrize("variant", VARIANTS)
def test_whole_process_hijacks_are_stopped(programs, cfi_runtime, variant):
    """The original program run under the binCFI loader: it is swapped for its store copy when
    ld.so opens it, and every hijack ends in a violation without any other warning."""
    exe, _ = programs[variant, "int3"]
    cfi_runtime.put(exe)
    for scenario, branch in [
        ("fp", "icall"),
        ("ret", "ret"),
        ("icall-ra", "icall"),
        ("ret-libc", "ret"),
        ("tail-ra", "tail call"),
    ]:
        after = cfi_runtime.run([exe, scenario])
        assert after.returncode == -signal.SIGABRT, (scenario, after)
        assert after.stderr.startswith(f"binCFI: CFI violation: {branch} at 0x".encode()), (scenario, after.stderr)


@pytest.mark.parametrize("variant", VARIANTS)
def test_tail_call_into_another_module(programs, cfi_runtime, variant):
    """A tail call to an exported-only function of libc, through a pointer from dlsym, is
    checked against libc's CALL table and allowed (under the paper's Figure 2, where an
    indirect jump checks the RET table, it would be a false violation)."""
    exe, _ = programs[variant, "int3"]
    cfi_runtime.put(exe)
    after = cfi_runtime.run([exe, "tail-libc"])
    assert (after.returncode, after.stdout, after.stderr) == (0, b"tail call ok\n", b""), after

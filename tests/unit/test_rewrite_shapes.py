# SPDX-License-Identifier: BSD-2-Clause
"""Rewriting small hand-written programs, one instrumentation shape each.

Each program is freestanding (no libc): it checks its own behaviour, prints a line, and
exits 0, or exits with a distinct code at the first check that fails. Every test builds a
position-dependent ("exec") and a position-independent ("static-pie") variant, runs the
original, rewrites it, and runs the copy.
"""

from __future__ import annotations

import signal
import subprocess
from pathlib import Path

import pytest

from bincfi.disasm import Flow
from bincfi.rewrite.rewriter import rewrite

KINDS = ["exec", "static-pie"]

PRELUDE = r"""
    .macro EXIT code
    mov $\code, %edi
    mov $60, %eax
    syscall
    .endm
    .macro SAY label
    mov $1, %edi
    lea \label(%rip), %rsi
    mov $(\label\()_end - \label), %edx
    mov $1, %eax
    syscall
    .endm
    .section .rodata
ok: .ascii "ok\n"
ok_end:
    .text
"""


def run(path: Path, timeout: float = 30) -> subprocess.CompletedProcess:
    return subprocess.run([str(path)], capture_output=True, timeout=timeout, check=False)


def build_and_rewrite(assemble, tmp_path: Path, body: str, kind: str):
    original = assemble(PRELUDE + body, kind=kind)
    copy = tmp_path / f"{original.name}.{kind}.cfi"
    result = rewrite(original, copy)
    return original, copy, result


def check_same(assemble, tmp_path: Path, body: str, kind: str):
    original, copy, result = build_and_rewrite(assemble, tmp_path, body, kind)
    before = run(original)
    assert before.returncode == 0, f"original fails ({before.returncode}): the test program is wrong"
    after = run(copy)
    assert (after.returncode, after.stdout) == (before.returncode, before.stdout), after.stderr.decode()
    return result


def check_violation(assemble, tmp_path: Path, body: str, kind: str, branch: str):
    """The original runs to completion; the rewritten copy stops with a CFI violation."""
    original, copy, result = build_and_rewrite(assemble, tmp_path, body, kind)
    assert run(original).returncode == 0
    after = run(copy)
    assert after.returncode == -signal.SIGABRT, (after.returncode, after.stdout, after.stderr)
    assert f"binCFI: CFI violation: {branch} at 0x".encode() in after.stderr
    assert b"ok" not in after.stdout
    return result


@pytest.mark.parametrize("kind", KINDS)
def test_direct_call_pushes_original_return_address(assemble, tmp_path, kind):
    body = r"""
    .globl _start
_start:
    call f
after_call:
    SAY ok
    EXIT 0
f:  lea after_call(%rip), %rax
    cmp %rax, (%rsp)
    jne 1f
    ret
1:  EXIT 3
"""
    r = check_same(assemble, tmp_path, body, kind)
    assert r.stats.kinds["call"] == 1 and r.stats.kinds["ret"] == 1


@pytest.mark.parametrize("kind", KINDS)
def test_indirect_call_forms(assemble, tmp_path, kind):
    body = r"""
    .globl _start
_start:
    xor %ebx, %ebx
    lea f(%rip), %rax
    call *%rax                      # register
    mov %rax, slot(%rip)
    call *slot(%rip)                # RIP-relative memory
    push %rax
    call *(%rsp)                    # %rsp-relative memory, evaluated before the push
    pop %rax
    lea table(%rip), %rcx
    mov %rax, 8(%rcx)
    mov $1, %edx
    call *(%rcx,%rdx,8)             # base + index
    cmp $4, %ebx
    jne 1f
    SAY ok
    EXIT 0
1:  EXIT 3
f:  lea 0(%rip), %r8                # anything; the return address must be original
    inc %ebx
    ret
    .data
slot:  .quad 0
table: .quad 0, 0
"""
    r = check_same(assemble, tmp_path, body, kind)
    assert r.stats.kinds["icall"] == 4


# A leaf function keeps values in its red zone across an indirect jump, and the jump target
# reads flags set just before the jump.
JUMP_TABLE_RED_ZONE = r"""
    .globl _start
_start:
    xor %r12d, %r12d
    xor %edi, %edi
1:  call pick
    add %rax, %r12
    inc %edi
    cmp $4, %edi
    jb 1b
    cmp $(10+20+30+40), %r12
    jne 9f
    SAY ok
    EXIT 0
9:  EXIT 3

    .type pick, @function
pick:
    .cfi_startproc
    movq $0x1111, -8(%rsp)
    movq $0x2222, -120(%rsp)
    cmp $3, %rdi
    ja .Ldefault
    lea .Ljt(%rip), %rdx
    movslq (%rdx,%rdi,4), %rax
    add %rdx, %rax
    mov $0x7f, %cl
    add $1, %cl                     # OF=1 SF=1 ZF=0 CF=0
    jmp *%rax
.Lc0: mov $10, %eax
    jmp .Lcheck
.Lc1: mov $20, %eax
    jmp .Lcheck
.Lc2: mov $30, %eax
    jmp .Lcheck
.Lc3: mov $40, %eax
    jmp .Lcheck
.Lcheck:
    jno .Lbad
    jns .Lbad
    jz .Lbad
    jc .Lbad
    cmpq $0x1111, -8(%rsp)
    jne .Lbad
    cmpq $0x2222, -120(%rsp)
    jne .Lbad
    ret
.Ldefault:
.Lbad:
    EXIT 4
    .cfi_endproc
    .size pick, .-pick
    .section .rodata
    .p2align 2
.Ljt: .long .Lc0-.Ljt, .Lc1-.Ljt, .Lc2-.Ljt, .Lc3-.Ljt
"""


@pytest.mark.parametrize("kind", KINDS)
def test_jump_table_keeps_red_zone_and_flags(assemble, tmp_path, kind):
    r = check_same(assemble, tmp_path, JUMP_TABLE_RED_ZONE, kind)
    assert r.stats.kinds["jtab"] == 1


@pytest.mark.parametrize("kind", KINDS)
def test_ret_imm16(assemble, tmp_path, kind):
    body = r"""
    .globl _start
_start:
    mov %rsp, %rbx
    push $1
    push $2
    call f
    cmp %rsp, %rbx
    jne 1f
    cmp $3, %rax
    jne 1f
    SAY ok
    EXIT 0
1:  EXIT 3
f:  mov 8(%rsp), %rax
    add 16(%rsp), %rax
    ret $16
"""
    check_same(assemble, tmp_path, body, kind)


@pytest.mark.parametrize("kind", KINDS)
def test_loop_and_jrcxz(assemble, tmp_path, kind):
    body = r"""
    .globl _start
_start:
    xor %eax, %eax
    mov $5, %ecx
1:  add $2, %eax
    loop 1b
    jrcxz 2f
    EXIT 3
2:  cmp $10, %eax
    jne 3f
    SAY ok
    EXIT 0
3:  EXIT 4
"""
    r = check_same(assemble, tmp_path, body, kind)
    assert r.stats.kinds["loop"] == 2


@pytest.mark.parametrize("kind", KINDS)
def test_branch_over_lock_prefix(assemble, tmp_path, kind):
    # glibc's single-threaded fast path: `je 1f; lock; 1: cmpxchg` skips only the prefix.
    body = r"""
    .globl _start
_start:
    xor %ebx, %ebx
1:  mov $0, %eax
    mov $7, %ecx
    movl $0, var(%rip)
    cmpb $0, flag(%rip)
    je 2f
    lock
2:  cmpxchg %ecx, var(%rip)
    cmpl $7, var(%rip)
    jne 9f
    inc %ebx
    movb $1, flag(%rip)
    cmp $2, %ebx
    jb 1b
    SAY ok
    EXIT 0
9:  EXIT 3
    .data
flag: .byte 0
var:  .long 0
"""
    r = check_same(assemble, tmp_path, body, kind)
    assert r.stats.kinds["prefix"] == 1


@pytest.mark.parametrize("kind", KINDS)
def test_tls_general_dynamic_call_padding(assemble, tmp_path, kind):
    # The TLS general-dynamic sequence keeps `data16 data16 rex.W` in front of
    # `call __tls_get_addr` for the linker's relaxation (libstdc++ has it). With REX.W the
    # operand-size prefix does not truncate the target, so it is an ordinary call.
    body = r"""
    .globl _start
_start:
    .byte 0x66, 0x66, 0x48
    call f
    cmp $7, %eax
    jne 9f
    SAY ok
    EXIT 0
9:  EXIT 3
f:  mov $7, %eax
    ret
"""
    r = check_same(assemble, tmp_path, body, kind)
    assert r.stats.kinds["call"] == 1


@pytest.mark.parametrize("kind", KINDS)
def test_violation_ret_into_function_body(assemble, tmp_path, kind):
    # `victim` overwrites its return address with an address inside `body`, computed so it
    # is not a code-pointer constant (`lea inside(%rip)` would make it one, and the policy
    # lets `ret` reach those). The original goes there and exits 0.
    body = r"""
    .globl _start
_start:
    call victim
    EXIT 3
victim:
    lea body(%rip), %rax
    inc %rax
    mov %rax, (%rsp)
    ret
    .type body, @function
body:
    .cfi_startproc
    nop
inside:
    SAY ok
    EXIT 0
    .cfi_endproc
    .size body, .-body
"""
    check_violation(assemble, tmp_path, body, kind, "ret (return address changed; shadow stack)")


@pytest.mark.parametrize("kind", KINDS)
def test_violation_icall_to_return_address(assemble, tmp_path, kind):
    # A return address is a valid `ret` target but not a valid indirect-call target. (Taking
    # it with `lea ra(%rip)` would make it a code-pointer constant, so read it off the stack.)
    body = r"""
    .globl _start
_start:
    call f
ra: SAY ok
    EXIT 0
f:  mov (%rsp), %rax
    call *%rax
    EXIT 3
"""
    check_violation(assemble, tmp_path, body, kind, "icall")


@pytest.mark.parametrize("kind", KINDS)
def test_violation_ijmp_into_function_body(assemble, tmp_path, kind):
    # body+3 is computed from argc (1), so the analysis cannot fold it into a constant
    # (which would make it a computed-code-pointer target).
    body = r"""
    .globl _start
_start:
    mov (%rsp), %rax
    add $2, %rax
    lea body(%rip), %rcx
    add %rax, %rcx
    jmp *%rcx
    .type body, @function
body:
    .cfi_startproc
    nop
    nop
    nop
    SAY ok
    EXIT 0
    .cfi_endproc
    .size body, .-body
"""
    check_violation(assemble, tmp_path, body, kind, "ijmp")


@pytest.mark.parametrize("kind", KINDS)
def test_lookups_survive_signals(assemble, tmp_path, kind):
    # A 20 us interval timer interrupts a loop of indirect calls, returns and jump-table jumps
    # thousands of times. The handler itself runs instrumented code and dirties the stack
    # below the interrupted frame. Lookups keep their state within 128 bytes below %rsp,
    # which the kernel skips when it builds a signal frame.
    body = r"""
    .globl _start
_start:
    lea handler(%rip), %rax
    mov %rax, sa(%rip)
    lea restorer(%rip), %rax
    mov %rax, sa+16(%rip)
    mov $14, %edi                   # SIGALRM
    lea sa(%rip), %rsi
    xor %edx, %edx
    mov $8, %r10d
    mov $13, %eax                   # rt_sigaction
    syscall
    test %rax, %rax
    jnz 9f
    mov $0, %edi                    # ITIMER_REAL (high resolution)
    lea timer(%rip), %rsi
    xor %edx, %edx
    mov $38, %eax                   # setitimer
    syscall
    test %rax, %rax
    jnz 9f
    xor %r12d, %r12d                # sum
    mov $3000000, %r13d
1:  mov %r13d, %edi
    and $3, %edi
    lea step(%rip), %rax
    call *%rax
    add %rax, %r12
    dec %r13d
    jnz 1b
    cmp $(750000 * (1+2+3+4)), %r12
    jne 9f
    cmpq $10, ticks(%rip)
    jb 8f
    SAY ok
    EXIT 0
8:  EXIT 4
9:  EXIT 3

    .type step, @function
step:
    .cfi_startproc
    movq $0x5a5a, -8(%rsp)
    cmp $3, %rdi
    ja 9b
    lea .Ljt(%rip), %rdx
    movslq (%rdx,%rdi,4), %rax
    add %rdx, %rax
    jmp *%rax
.Ls0: mov $1, %eax
    jmp .Lchk
.Ls1: mov $2, %eax
    jmp .Lchk
.Ls2: mov $3, %eax
    jmp .Lchk
.Ls3: mov $4, %eax
.Lchk:
    cmpq $0x5a5a, -8(%rsp)
    jne 9b
    ret
    .cfi_endproc
    .size step, .-step

handler:
    incq ticks(%rip)
    lea scribble(%rip), %rax
    call *%rax
    ret
scribble:                           # fill the 128 bytes below %rsp
    lea -128(%rsp), %rdx
    mov $16, %ecx
1:  movq $-1, -8(%rdx,%rcx,8)
    loop 1b
    ret
restorer:
    mov $15, %eax                   # rt_sigreturn
    syscall

    .section .rodata
    .p2align 2
.Ljt: .long .Ls0-.Ljt, .Ls1-.Ljt, .Ls2-.Ljt, .Ls3-.Ljt
    .p2align 3
timer: .quad 0, 20, 0, 20           # 20 us interval and first expiry
    .data
    .p2align 3
sa:    .quad 0, 0x04000000, 0, 0    # handler, SA_RESTORER, restorer, mask
ticks: .quad 0
"""
    r = check_same(assemble, tmp_path, body, kind)
    assert r.stats.kinds["jtab"] == 1


def test_original_file_is_not_modified(assemble, tmp_path):
    from tests.e2e.harness import sha256_file

    original = assemble(PRELUDE + ".globl _start\n_start:\n    SAY ok\n    EXIT 0\n", kind="exec")
    digest = sha256_file(original)
    rewrite(original, tmp_path / "copy")
    assert sha256_file(original) == digest
    with pytest.raises(ValueError):
        rewrite(original, original)


# -- indirect-jump labels and relaxing a site ------------------------------------------------

# f jumps to its own return address with its frame gone (CFA = %rsp+8): the analysis labels
# the jump a tail call, which may reach CALL-class targets only, and a return address is a
# RET-class target. (Read off the stack, so it is not a code-pointer constant.)
TAIL_TO_RETURN_ADDRESS = r"""
    .globl _start
_start:
    call f
ra: SAY ok
    EXIT 0
    .type f, @function
f:
    .cfi_startproc
    mov (%rsp), %rax
    jmp *%rax
    .cfi_endproc
    .size f, .-f
"""


@pytest.mark.parametrize("kind", KINDS)
def test_violation_tail_call_to_return_address(assemble, tmp_path, kind):
    r = check_violation(assemble, tmp_path, TAIL_TO_RETURN_ADDRESS, kind, "tail call")
    assert r.stats.kinds["tail"] == 1


@pytest.mark.parametrize("kind", KINDS)
def test_unlabelled_jump_reaches_either_class(assemble, tmp_path, kind):
    # Without unwind information the same jump cannot be labelled: it checks both tables.
    body = TAIL_TO_RETURN_ADDRESS.replace("    .cfi_startproc\n", "").replace("    .cfi_endproc\n", "")
    r = check_same(assemble, tmp_path, body, kind)
    assert r.stats.kinds["ijmp"] == 1


@pytest.mark.parametrize("kind", KINDS)
def test_relaxing_a_tail_call(assemble, tmp_path, kind):
    from bincfi.analysis.targets import BranchKind
    from bincfi.rewrite.sites import RewrittenModule

    original = assemble(PRELUDE + TAIL_TO_RETURN_ADDRESS, kind=kind)
    copy = tmp_path / "copy"
    r = rewrite(original, copy)
    (site,) = [a for a, k in r.analysis.branches.items() if k is BranchKind.TAIL]
    module = RewrittenModule.from_path(copy)
    s = module.site(site)
    assert (s.kind, s.routine, s.relaxed, module.relaxed_count) == (BranchKind.TAIL, "tail", False, 0)
    assert module.call_target(s) == module.routine_entry("tail")

    # Relaxed in a new file: the site's call now reaches __bincfi_ij (CALL, then RET).
    relaxed = tmp_path / "relaxed"
    relaxed.write_bytes(module.with_relaxed({site}))
    relaxed.chmod(0o755)
    after = run(relaxed)
    assert (after.returncode, after.stdout) == (0, b"ok\n"), after.stderr
    m2 = RewrittenModule.from_path(relaxed)
    s2 = m2.site(site)
    assert (s2.routine, s2.relaxed, m2.relaxed_count) == ("ij", True, 1)
    assert m2.call_target(s2) == m2.routine_entry("ij")

    # Undone, it is the original rewrite again; relaxed at rewrite time, the relaxed file.
    assert m2.with_relaxed(set()) == copy.read_bytes()
    again = tmp_path / "again"
    rewrite(original, again, relax={site})
    assert again.read_bytes() == relaxed.read_bytes()


def test_only_indirect_jumps_can_be_relaxed(assemble, tmp_path):
    from bincfi.rewrite.emit import RewriteError
    from bincfi.rewrite.sites import RewrittenModule, SiteError

    body = r"""
    .globl _start
_start:
    lea f(%rip), %rax
    call *%rax
    SAY ok
    EXIT 0
f:  ret
"""
    original = assemble(PRELUDE + body, kind="static-pie")
    copy = tmp_path / "copy"
    r = rewrite(original, copy)
    (icall,) = [a for a, k in r.analysis.branches.items() if k.value == "icall"]
    with pytest.raises(RewriteError, match="only indirect jumps"):
        rewrite(original, tmp_path / "x", relax={icall})
    module = RewrittenModule.from_path(copy)
    with pytest.raises(SiteError, match="only indirect jumps"):
        module.with_relaxed({icall})
    with pytest.raises(SiteError, match="not an indirect branch site"):
        module.with_relaxed({icall + 1})


# -- paired calls and returns (format 5) -----------------------------------------------------

PAIRED = r"""
    .globl _start
_start:
    call f                          # a direct call
    lea f(%rip), %rax
    call *%rax                      # an indirect call
    call f
    call f                          # back to back
    lea fp(%rip), %rax
    lea f(%rip), %rcx
    mov %rcx, (%rax)                # stored at run time: a static PIE has no relocations
    call *(%rax)                    # a 2-byte memory call
    SAY ok
    EXIT 0
f:  ret
    .data
fp: .quad 0
"""


@pytest.mark.parametrize("kind", KINDS)
def test_every_call_is_followed_by_its_continuation(assemble, tmp_path, kind):
    # A call pushes the address right after it (R'), which must be the translation of the
    # original return address R: the return check writes it back, `ret` pops it, and the
    # return stack buffer predicted it. The stubs go elsewhere.
    r = check_same(assemble, tmp_path, PAIRED, kind)
    calls = [i for i in r.analysis.dis.insns if i.flow is Flow.CALL]
    assert len(calls) == 5
    for c in calls:
        assert r.translation[c.addr] + 5 == r.translation[c.end], hex(c.addr)


@pytest.mark.parametrize("kind", KINDS)
def test_call_with_nothing_after_it(assemble, tmp_path, kind):
    # The last instruction of the code is a call that does not return: the translation
    # continues at the original address after it, and the call's stub still gets a place.
    body = r"""
    .globl _start
_start:
    jmp 2f
done:
    SAY ok
    EXIT 0
2:  call done
"""
    r = check_same(assemble, tmp_path, body, kind)
    (call,) = [i for i in r.analysis.dis.insns if i.flow is Flow.CALL]
    assert r.stats.fallthrough_into_data == [call.addr]


@pytest.mark.parametrize("kind", KINDS)
def test_indirect_call_through_the_red_zone(assemble, tmp_path, kind):
    # docs/cases.md RW-7: the pointer sits in the bytes the call overwrites with its return
    # address, or that the stub's shadow-stack push spills into (the original reads it
    # first). The paired call's stub reads its operand after the call, so the rewriter parks
    # the pointer below both first (IC_PARK).
    body = r"""
    .globl _start
_start:
    xor %ebx, %ebx
    lea f(%rip), %rax
    mov %rax, -8(%rsp)
    lea 1f(%rip), %r12
    call *-8(%rsp)                  # exactly the return address's bytes
1:  lea f(%rip), %rax
    mov %rax, -12(%rsp)
    lea 2f(%rip), %r12
    call *-12(%rsp)                 # overlapping them
2:  lea f(%rip), %rax
    mov %rax, -16(%rsp)
    lea 3f(%rip), %r12
    call *-16(%rsp)                 # just below them: the push routine's return address
3:  lea f(%rip), %rax
    mov %rax, -24(%rsp)
    lea 4f(%rip), %r12
    call *-24(%rsp)                 # a push spill
4:  lea f(%rip), %rax
    mov %rax, -40(%rsp)
    lea 5f(%rip), %r12
    call *-40(%rsp)                 # the lowest push spill
5:  lea f(%rip), %rax
    mov %rax, -48(%rsp)
    lea 6f(%rip), %r12
    call *-48(%rsp)                 # below everything the stub writes: read as usual
6:  cmp $6, %ebx
    jne 9f
    SAY ok
    EXIT 0
9:  EXIT 3
f:  cmp (%rsp), %r12                # the original return address
    jne 9b
    inc %ebx
    ret
"""
    r = check_same(assemble, tmp_path, body, kind)
    assert r.stats.kinds["icall"] == 6


@pytest.mark.parametrize("kind", KINDS)
def test_unfollowed_stack_switch_fails_closed(assemble, tmp_path, kind):
    # M5d D7: f leaves its stack by `mov ..., %rsp; ret` (as nongnu libunwind's resume or a
    # coroutine library binCFI has no anchor for). The rewrite reports the switch; at run
    # time its return finds the entry of `call f` on top of the shadow stack, not back_a: a
    # violation, as CET raises #CP there. (Superseded M5c's lenient switch returns, SS-1/SS-2.)
    body = r"""
    .globl _start
_start:
    lea -4096(%rsp), %rsp
    lea back_a(%rip), %rax
    push %rax
    mov %rsp, %r13                  # f's switch returns here, to back_a
    lea -1024(%rsp), %rsp
    call f
    EXIT 2
back_a:
    SAY ok
    EXIT 0

    .type f, @function
f:  .cfi_startproc
    mov %r13, %rsp                  # to another frame, as swapcontext does
    ret
    .cfi_endproc
"""
    r = check_violation(assemble, tmp_path, body, kind, "ret (return address changed; shadow stack)")
    f = next(s.value for s in r.analysis.image.static_symbols if s.name == "f")
    assert r.anchors.unfollowed == [f] and r.anchors.switches == []  # %r13: no stack pointer f's caller passed
    assert "1 stack switches binCFI does not follow" in r.summary()


@pytest.mark.parametrize("kind", KINDS)
def test_return_address_popped_and_pushed_back_is_a_return(assemble, tmp_path, kind):
    # glibc 2.28 to 2.33's vfork: `pop %rdi; syscall; ... push %rdi; ret`. The `push; ret`
    # puts back the function's own return address: an ordinary return, which pops vfork's
    # entry. Taken for a jump, it left the entry, and g's return failed (docs/cases.md SS-9).
    body = r"""
    .globl _start
_start:
    call g
    SAY ok
    EXIT 0

    .type g, @function
g:  .cfi_startproc
    call f
    ret
    .cfi_endproc

    .type f, @function
f:  .cfi_startproc
    pop %rdi
    .cfi_adjust_cfa_offset -8
    mov $39, %eax                   # getpid: the kernel keeps %rdi
    syscall
    push %rdi
    .cfi_adjust_cfa_offset 8
    ret
    .cfi_endproc
"""
    check_same(assemble, tmp_path, body, kind)


@pytest.mark.parametrize("kind", KINDS)
def test_memory_call_keeps_every_register(assemble, tmp_path, kind):
    # The TLS descriptor call `call *(%rax)`: the resolver may rely on every register but
    # %rax, and the caller keeps all of them across it.
    body = r"""
    .macro SETREGS
    mov $0x1111, %rbx
    mov $0x2222, %rcx
    mov $0x3333, %rdx
    mov $0x4444, %rsi
    mov $0x5555, %rdi
    mov $0x6666, %r8
    mov $0x7777, %r9
    mov $0x8888, %r10
    mov $0x9999, %r11
    mov $0xaaaa, %r12
    mov $0xbbbb, %r13
    mov $0xcccc, %r14
    mov $0xdddd, %r15
    mov $0xeeee, %rbp
    .endm
    .macro CHECKREGS code
    cmp $0x1111, %rbx
    jne 8f
    cmp $0x2222, %rcx
    jne 8f
    cmp $0x3333, %rdx
    jne 8f
    cmp $0x4444, %rsi
    jne 8f
    cmp $0x5555, %rdi
    jne 8f
    cmp $0x6666, %r8
    jne 8f
    cmp $0x7777, %r9
    jne 8f
    cmp $0x8888, %r10
    jne 8f
    cmp $0x9999, %r11
    jne 8f
    cmp $0xaaaa, %r12
    jne 8f
    cmp $0xbbbb, %r13
    jne 8f
    cmp $0xcccc, %r14
    jne 8f
    cmp $0xdddd, %r15
    jne 8f
    cmp $0xeeee, %rbp
    jne 8f
    jmp 7f
8:  EXIT \code
7:
    .endm
    .globl _start
_start:
    lea resolver(%rip), %rax
    mov %rax, desc(%rip)            # stored at run time: a static PIE has no relocations
    SETREGS
    lea desc(%rip), %rax
    call *(%rax)
    CHECKREGS 4
    cmp $0x42, %rax
    jne 9f
    SAY ok
    EXIT 0
9:  EXIT 5
resolver:
    CHECKREGS 3
    mov $0x42, %eax
    ret
    .data
desc: .quad 0, 0
"""
    r = check_same(assemble, tmp_path, body, kind)
    assert r.stats.kinds["icall"] == 1


@pytest.mark.parametrize("kind", KINDS)
def test_original_code_unchanged_and_not_executable(assemble, tmp_path, kind):
    # The copy keeps every original byte and maps the original segments without PROT_EXEC.
    # The program reads its own code through a computed pointer (data inside code, or an
    # unwinder reading instructions): it sees the original bytes, which the overlay used to
    # replace with a jump at every indirect target (docs/cases.md, "Known gaps after M5b").
    from bincfi.elf import ElfImage
    from bincfi.elf import constants as C

    body = r"""
    .globl _start
_start:
    lea f(%rip), %rax               # f is a code-pointer target
    add $1, %rax                    # computed: not itself a constant
    cmpl $0x90909090, (%rax)        # f's second to fifth bytes
    jne 9f
    call f
    SAY ok
    EXIT 0
9:  EXIT 3
    .type f, @function
f:  ret
    nop; nop; nop; nop
    ret
"""
    original, copy, result = build_and_rewrite(assemble, tmp_path, body, kind)
    assert (run(copy).returncode, run(copy).stdout) == (0, b"ok\n")
    before, after = ElfImage.from_path(original), ElfImage.from_path(copy)
    for seg in before.load_segments:  # all but the ELF header (entry, header table offsets)
        lo, hi = max(seg.offset, 64), seg.offset + seg.filesz
        assert after.data[lo:hi] == before.data[lo:hi]
    originals = after.load_segments[: len(before.load_segments)]  # the new ones come after them
    assert [s.vaddr for s in originals] == [s.vaddr for s in before.load_segments]
    assert not any(s.flags & C.PF_X for s in originals)
    assert [s.vaddr for s in after.load_segments if s.flags & C.PF_X] == [result.segment]

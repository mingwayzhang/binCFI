# SPDX-License-Identifier: BSD-2-Clause
"""JIT engines (jit/): which modules are engines, their facts, the allowed set A,
the 5-byte entries and the copy's original code (only those bytes change)."""

from __future__ import annotations

import struct
import subprocess
from pathlib import Path

import capstone
import pytest
from tests.system import system_lib

from bincfi.analysis.module import analyze, entry_points
from bincfi.analysis.targets import TargetClass
from bincfi.elf import ElfImage
from bincfi import jit
from bincfi.rewrite.rewriter import rewrite
from bincfi.rewrite.sites import RewrittenModule

PYTHON = Path("/usr/bin/python3.12")
GATE_MESSAGE = b"JIT call (return address outside its engine's JIT code)"
LIBPYTHON = system_lib("libpython3.12.so.1.0")

# A stand-in for libpcre2: the JIT compiler maps RWX memory and embeds the address of its
# helper; the matcher calls the JIT code. {helper} is the helper's body, {extra} more code
# in the compiler, {data} a data section.
FAKE_PCRE2 = r"""
    .text
    .globl pcre2_jit_compile_8
    .type pcre2_jit_compile_8, @function
pcre2_jit_compile_8:
    .cfi_startproc
    endbr64
    push %rbx
    .cfi_adjust_cfa_offset 8
    xor %edi, %edi
    mov $4096, %esi
    mov $7, %edx
    mov $0x22, %ecx
    mov $-1, %r8d
    xor %r9d, %r9d
    call mmap@PLT
    lea helper(%rip), %rax
{extra}
    pop %rbx
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size pcre2_jit_compile_8, .-pcre2_jit_compile_8

    .type helper, @function
helper:
    .cfi_startproc
{helper}
    .cfi_endproc
    .size helper, .-helper

    .globl pcre2_jit_match_8
    .type pcre2_jit_match_8, @function
pcre2_jit_match_8:
    .cfi_startproc
    endbr64
    sub $8, %rsp
    .cfi_adjust_cfa_offset 8
    call *%rdi
    add $8, %rsp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size pcre2_jit_match_8, .-pcre2_jit_match_8
{data}
"""
GOOD_HELPER = """
    endbr64
    push %rbp
    .cfi_adjust_cfa_offset 8
    mov %rsp, %rbp
    xor %eax, %eax
    pop %rbp
    .cfi_adjust_cfa_offset -8
    ret
"""
SONAME = ("-soname", "libpcre2-8.so.0")
ELF_HEADER_SIZE = 64


def fake(assemble, helper=GOOD_HELPER, extra="", data="", soname=SONAME) -> Path:
    # e_entry at the start of .text, as ld 2.38 and older set it in a library: no member of A
    # (docs/cases.md JIT-6)
    entry = ("-e", "pcre2_jit_compile_8")
    return assemble(FAKE_PCRE2.format(helper=helper, extra=extra, data=data), ldflags=(*soname, *entry))


def helper_of(path: Path) -> int:
    return next(s.value for s in ElfImage.from_path(path).static_symbols if s.name == "helper")


def text_ranges(image: ElfImage) -> list[tuple[int, int]]:
    """File ranges of the original executable segments."""
    return [(s.offset, s.offset + s.filesz) for s in image.segments if s.type == "PT_LOAD" and s.executable]


def changed_bytes(original: Path, copy: Path) -> list[int]:
    """File offsets inside the original's executable segments whose bytes differ in the copy,
    but for the ELF header, which every copy rewrites: the ld of Fedora 41 and later and of
    openSUSE Leap 15.6 maps it in the first executable segment."""
    o, c = original.read_bytes(), copy.read_bytes()
    ranges = text_ranges(ElfImage.from_path(original))
    return [i for lo, hi in ranges for i in range(max(lo, ELF_HEADER_SIZE), hi) if o[i] != c[i]]


# -- identification -------------------------------------------------------------------------


def test_fake_pcre2_is_an_engine(assemble):
    path = fake(assemble)
    a = analyze(ElfImage.from_path(path))
    jm, report = jit.identify(a)
    assert jm is not None, report
    assert jm.engine.name == "pcre2" and jm.entries == (helper_of(path),)
    (req,) = [r for r in jit.exec_requests(a) if r.constant_exec]
    assert req.func == "mmap" and req.prot == 7 and jm.requesters == (req.ret,)
    assert report == "pcre2 engine: 1 entries on 1 pages, 1 allocation site"


def test_unlisted_soname_is_no_engine(assemble):
    a = analyze(ElfImage.from_path(fake(assemble, soname=("-soname", "libpcre2-8-renamed.so.0"))))
    assert jit.identify(a) == (None, None)
    assert jit.request_summary(jit.exec_requests(a)) == (
        "asks for executable memory: 1 site(s) with a constant PROT_EXEC, 0 with a computed protection"
    )


@pytest.mark.parametrize(
    "extra, why",
    [
        # a second request for executable memory: the allocator is not the only one
        ("    mov $5, %edx\n    call mprotect@PLT", "expected one call to mmap with constant prot 7"),
        # the helper's address is read, not only taken
        ("    movzbl helper+1(%rip), %eax", "reads its first 5 bytes"),
    ],
)
def test_listed_module_whose_facts_fail_is_strict(assemble, extra, why):
    jm, report = jit.identify(analyze(ElfImage.from_path(fake(assemble, extra=extra))))
    assert jm is None
    assert report.startswith("pcre2 engine not supported here (") and why in report, report


@pytest.mark.parametrize(
    "helper, data, why",
    [
        # a loop head 2 bytes in: a jump lands inside the entry (docs/cases.md JIT-1)
        ("    xor %eax, %eax\n1:  inc %eax\n    cmp $3, %eax\n    jb 1b\n    ret", "", "a branch target lies in its first 5 bytes"),
        # a one-byte function: the entry would cover the next one
        ("    ret", "", "its first 5 bytes leave its FDE"),
        # a data word pointing 2 bytes in
        (GOOD_HELPER, "    .section .data.rel.ro,\"aw\"\n    .quad helper+2", "a data pointer points into its first 5 bytes"),
    ],
)
def test_no_entry_where_its_bytes_are_used(assemble, helper, data, why):
    jm, report = jit.identify(analyze(ElfImage.from_path(fake(assemble, helper=helper, data=data))))
    assert jm is None
    assert "no entry at" in report and why in report, report


def test_older_sljit_mprotects_its_chunk_again(assemble):
    """PCRE2 10.34 to 10.39 (Ubuntu 20.04 and 22.04, Debian 11): alloc_chunk maps RWX, then calls
    mprotect(RWX) on the chunk; both calls are allocation sites (docs/cases.md JIT-3)."""
    path = fake(assemble, extra="    mov $7, %edx\n    call mprotect@PLT")
    a = analyze(ElfImage.from_path(path))
    jm, report = jit.identify(a)
    assert jm is not None, report
    reqs = sorted((r for r in jit.exec_requests(a) if r.constant_exec), key=lambda r: r.site)
    assert [(r.func, r.prot) for r in reqs] == [("mmap", 7), ("mprotect", 7)]
    assert jm.requesters == tuple(r.ret for r in reqs) and report.endswith("2 allocation sites")

    # the mprotect in another function is no part of the allocator
    other = """
    .text
    .globl other
    .type other, @function
other:
    .cfi_startproc
    mov $7, %edx
    call mprotect@PLT
    ret
    .cfi_endproc
"""
    jm, report = jit.identify(analyze(ElfImage.from_path(fake(assemble, data=other))))
    assert jm is None and "is not in the function of its mmap" in report, report


# A stand-in for libpython3.12 (perf_trampoline.c): new_code_arena maps memory, copies the
# trampoline from _Py_trampoline_func_start ({take}), and makes it R|X ({protect}); the
# evaluator passes _PyEval_EvalFrameDefault to the trampoline, through a local alias, as GCC's
# -fno-semantic-interposition makes (ld 2.38 and older refuse a PC32 relocation against a
# protected symbol in a shared object). {other}: more functions.
FAKE_PYTHON = r"""
    .text
    .globl _PyEval_EvalFrameDefault
    .type _PyEval_EvalFrameDefault, @function
_PyEval_EvalFrameDefault:
.Leval:
    .cfi_startproc
    endbr64
    push %rbp
    .cfi_adjust_cfa_offset 8
    mov %rsp, %rbp
    xor %eax, %eax
    pop %rbp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size _PyEval_EvalFrameDefault, .-_PyEval_EvalFrameDefault

    .globl py_trampoline_evaluator
    .type py_trampoline_evaluator, @function
py_trampoline_evaluator:
    .cfi_startproc
    sub $8, %rsp
    .cfi_adjust_cfa_offset 8
    lea .Leval(%rip), %rcx
    call *%rax
    add $8, %rsp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc

    .globl _Py_trampoline_func_start, _Py_trampoline_func_end
_Py_trampoline_func_start:
.Lstart:
    sub $8, %rsp
    call *%rcx
    add $8, %rsp
    ret
_Py_trampoline_func_end:

    .globl new_code_arena
    .type new_code_arena, @function
new_code_arena:
    .cfi_startproc
    sub $8, %rsp
    .cfi_adjust_cfa_offset 8
    mov $3, %edx
    call mmap@PLT
{take}
{protect}
    add $8, %rsp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
{other}
"""
PROTECT = "    mov $5, %edx\n    call mprotect@PLT"
COLD = """    jmp new_code_arena.cold
    .cfi_endproc
    .type new_code_arena.cold, @function
new_code_arena.cold:
    .cfi_startproc
    .cfi_adjust_cfa_offset 8
    mov $5, %edx
    call mprotect@PLT"""
OTHER_SITES = """
    .globl mark_executable
    .type mark_executable, @function
mark_executable:
    .cfi_startproc
    mov $5, %edx
    call mprotect@PLT
    mov $5, %edx
    call mmap@PLT
    ret
    .cfi_endproc
"""


@pytest.mark.parametrize(
    "take, protect, other",
    [
        ("    lea .Lstart(%rip), %rsi", PROTECT, ""),
        # Fedora: the address from its GOT slot; 3.13 and later: other R|X sites (perf_jit's
        # jitdump mapping, the experimental JIT), which stay denied
        ("    mov _Py_trampoline_func_start@GOTPCREL(%rip), %rsi", PROTECT, OTHER_SITES),
        # Debian's PGO build: the mprotect in the function's cold part
        ("    lea .Lstart(%rip), %rsi", COLD, OTHER_SITES),
    ],
    ids=["direct", "got", "cold"],
)
def test_fake_cpython_requester_is_the_trampoline_arena(assemble, take, protect, other):
    """docs/cases.md JIT-4"""
    path = assemble(FAKE_PYTHON.format(take=take, protect=protect, other=other), ldflags=("-soname", "libpython3.12.so.1.0"))
    a = analyze(ElfImage.from_path(path))
    jm, report = jit.identify(a)
    assert jm is not None, report
    image = ElfImage.from_path(path)
    evaluator = next(s.value for s in image.dynamic_symbols if s.name == "_PyEval_EvalFrameDefault")
    arena = [r for r in jit.exec_requests(a) if r.func == "mprotect" and r.prot == 5 and jit.core.function_of(a, r.site)[0] != next(
        s.value for s in image.dynamic_symbols if s.name == "mark_executable")] if other else [
        r for r in jit.exec_requests(a) if r.func == "mprotect"]
    assert jm.entries == (evaluator,) and jm.requesters == (arena[0].ret,) and len(arena) == 1


def test_fake_cpython_program_takes_the_trampoline_as_an_immediate(tmp_path):
    """Debian's and Ubuntu's python3.12, a fixed-address program holding the interpreter, takes
    the trampoline's address as an immediate (docs/cases.md JIT-4). Linked here as such a
    program (ld with the system's loader and libc; it is only read)."""
    src = FAKE_PYTHON.format(take="    mov $.Lstart, %esi", protect=PROTECT, other="") + "    .globl _start\n_start:\n    hlt\n"
    (tmp_path / "p.s").write_text(src)
    subprocess.run(["as", "--64", "-o", tmp_path / "p.o", tmp_path / "p.s"], check=True)
    prog = tmp_path / "python3.12"
    loader = "/lib64/ld-linux-x86-64.so.2"
    subprocess.run(["ld", "-dynamic-linker", loader, "--export-dynamic", "-e", "_start", "--eh-frame-hdr", "-z", "noexecstack",
                    "-o", prog, tmp_path / "p.o", system_lib("libc.so.6"), loader], check=True)
    image = ElfImage.from_path(prog)
    assert not image.is_position_independent and image.interp is not None
    a = analyze(image)
    jm, report = jit.identify(a)
    assert jm is not None and jm.engine.name == "cpython-perf", report
    evaluator = next(s.value for s in image.dynamic_symbols if s.name == "_PyEval_EvalFrameDefault")
    arena = [r for r in jit.exec_requests(a) if r.func == "mprotect"]
    assert jm.entries == (evaluator,) and jm.requesters == (arena[0].ret,) and len(arena) == 1


def test_fake_cpython_without_the_arena_is_strict(assemble):
    src = FAKE_PYTHON.format(take="", protect=PROTECT, other="")
    jm, report = jit.identify(analyze(ElfImage.from_path(assemble(src, ldflags=("-soname", "libpython3.12.so.1.0")))))
    assert jm is None and "where the trampoline is copied" in report, report


def test_python_launcher_is_no_engine():
    """Fedora's and RHEL's python3.12 loads libpython3.12.so, the engine; Debian's and Ubuntu's
    holds the interpreter (docs/cases.md JIT-5)."""
    from types import SimpleNamespace

    def image(needed):
        return SimpleNamespace(soname=None, path="/usr/bin/python3.12", interp="/lib64/ld-linux-x86-64.so.2", needed=needed)

    assert jit.listed(image(["libpython3.12.so.1.0", "libc.so.6"])) is None
    assert jit.listed(image(["libm.so.6", "libc.so.6"])).name == "cpython-perf"


def test_no_exports_no_engine(assemble):
    src = "    .text\n    .globl f\nf:\n    .cfi_startproc\n    ret\n    .cfi_endproc\n"
    jm, report = jit.identify(analyze(ElfImage.from_path(assemble(src, ldflags=SONAME))))
    assert jm is None and "no export pcre2_jit_compile_8" in report


@pytest.mark.parametrize("width", [8, 16, 32])
def test_system_pcre2(width):
    path = system_lib(f"libpcre2-{width}.so.0")
    if not path.exists():
        pytest.skip(f"needs {path.name}")
    a = analyze(ElfImage.from_path(path))
    jm, report = jit.identify(a)
    assert jm is not None, report
    starts = a.eh.function_starts
    # A: the address-taken functions (sljit embeds only function addresses); of the CK targets
    # that start an FDE, only the loader's entry points are not in it (JIT-6)
    ck = {t for t, c in a.targets.classes.items() if c & TargetClass.CK and t in starts}
    assert set(jm.entries) <= ck and ck - set(jm.entries) <= entry_points(a.image)
    # PCRE2 10.34 to 10.39 also mprotects its chunk (JIT-3)
    assert len(jm.requesters) in (1, 2) and len(jm.pages) <= len(jm.entries)


@pytest.mark.parametrize("path", [PYTHON, LIBPYTHON], ids=["python3.12", "libpython3.12"])
def test_system_cpython(path):
    if not path.exists():
        pytest.skip(f"needs {path}")
    image = ElfImage.from_path(path)
    a = analyze(image)
    jm, report = jit.identify(a)
    if not any(s.name == "_Py_trampoline_func_start" for s in image.dynamic_symbols):
        assert jm is None  # a build without perf trampolines (libpython linked statically into python3.12)
        return
    assert jm is not None, report
    evaluator = next(s.value for s in image.dynamic_symbols if s.name == "_PyEval_EvalFrameDefault" and s.defined)
    assert jm.engine.name == "cpython-perf" and jm.entries == (evaluator,)


def test_other_modules_are_no_engines():
    for name in ("libc.so.6", "libstdc++.so.6"):
        p = system_lib(name)
        if p.exists():
            assert jit.identify(analyze(ElfImage.from_path(p))) == (None, None), name


# -- the copy ---------------------------------------------------------------------------------


def test_copy_changes_only_the_entries(assemble, tmp_path):
    path = fake(assemble)
    out = tmp_path / "pcre2.cfi"
    r = rewrite(path, out)
    t = helper_of(path)
    assert r.jit is not None and r.jit.entries == (t,)
    off = ElfImage.from_path(path).vaddr_to_offset(t)
    assert changed_bytes(path, out) == list(range(off, off + jit.ENTRY_SIZE))
    assert "unchanged but for 1 JIT entries of 5 bytes" in r.summary() and "JIT: pcre2 engine" in r.summary()

    # the entry jumps to T's gate stub: a call to the gate, a site record naming T, a jump to T'
    data = out.read_bytes()
    assert data[off] == 0xE9
    stub = t + jit.ENTRY_SIZE + struct.unpack_from("<i", data, off + 1)[0]
    image = ElfImage(data, str(out))
    so = image.vaddr_to_offset(stub)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    call, nopl, jmp = list(md.disasm(data[so : so + 17], stub))[:3]
    assert call.mnemonic == "call" and nopl.mnemonic == "nop" and f"{t:#x}" in nopl.op_str and jmp.mnemonic == "jmp"
    assert int(jmp.op_str, 16) == r.translation[t]

    assert GATE_MESSAGE in data  # the gate (runtime/jit.s)

    # the header names the engine and its JIT record (jit/emit.py), which names the tables
    m = RewrittenModule.from_path(out)
    assert m.format == 11 and m.header_u32(144) == 1 and m.header_u32(148) == 0
    rec, rec_size = m.header_u32(152), m.header_u32(156)
    assert rec_size == jit.emit.RECORD_SIZE
    flags, req, req_size, ent, ent_size = struct.unpack_from("<5I", data, image.vaddr_to_offset(rec))
    assert flags == jit.emit.RECORD_RWX and req_size == 4 and ent_size == 8
    ro, eo = image.vaddr_to_offset(req), image.vaddr_to_offset(ent)
    assert struct.unpack_from("<I", data, ro)[0] == r.jit.requesters[0]
    assert struct.unpack_from("<II", data, eo) == (t, stub)


def test_strict_copy_changes_nothing(assemble, tmp_path):
    path = fake(assemble, soname=("-soname", "libother.so.0"))
    out = tmp_path / "other.cfi"
    r = rewrite(path, out)
    assert r.jit is None and changed_bytes(path, out) == []
    m = RewrittenModule.from_path(out)
    assert [m.header_u32(o) for o in (144, 148, 152, 156)] == [0, 0, 0, 0]
    # runtime/jit.s is assembled into engine modules only: no gate here (its report's text marks it)
    assert GATE_MESSAGE not in out.read_bytes()
    assert "asks for executable memory: 1 site(s)" in r.summary()

# SPDX-License-Identifier: BSD-2-Clause
"""V8's embedded blob (jit/engines/v8.py, docs/cases.md JIT-7), found through V8's exported
accessors and checked against the binary. The shapes are stand-ins of
libnode: the accessors as libnode 18 compiles them, a blob without FDE in the text, its
start in a relocated pointer and its size in a constant."""

from __future__ import annotations

import pytest

from bincfi.analysis.module import analyze
from bincfi.analysis.report import summary, to_json
from bincfi.jit.engines.v8 import V8_BLOB_CODE, V8_BLOB_CODE_SIZE, find_v8_blob
from bincfi.elf import ElfImage
from bincfi.rewrite.rewriter import rewrite

CODE_ACCESSOR = """
    endbr64
    lea blob_code(%rip), %rax
    mov (%rax), %rax
    ret
"""
SIZE_ACCESSOR = """
    endbr64
    lea blob_size(%rip), %rax
    mov (%rax), %eax
    ret
"""
# the blob: V8's builtins, reached at computed addresses (an internal call, int3 padding), no FDE
BLOB = """
    push %rbp
    mov %rsp, %rbp
    call 1f
    pop %rbp
    ret
    .balign 32, 0xcc
1:  xor %eax, %eax
    ret
    .balign 32, 0xcc
"""
LIBNODE = r"""
    .text
    .globl {code}
    .type {code}, @function
{code}:
    .cfi_startproc
{code_accessor}
    .cfi_endproc
    .size {code}, .-{code}

    .globl {size}
    .type {size}, @function
{size}:
    .cfi_startproc
{size_accessor}
    .cfi_endproc
    .size {size}, .-{size}

    .type uses_v8, @function
uses_v8:
    .cfi_startproc
    endbr64
{caller}
    ret
    .cfi_endproc
    .size uses_v8, .-uses_v8

    .balign 64, 0xcc
blob:
{blob_cfi_start}
{blob}
{blob_cfi_end}
blob_end:
    int3

    .section .data.rel.ro, "aw"
    .balign 8
blob_code:
    .quad blob
    .section .rodata
    .balign 4
blob_size:
    .long blob_end - blob
"""


def libnode(
    assemble,
    code_accessor=CODE_ACCESSOR,
    size_accessor=SIZE_ACCESSOR,
    caller="",
    blob=BLOB,
    blob_cfi=False,
    code=V8_BLOB_CODE,
    size=V8_BLOB_CODE_SIZE,
):
    source = LIBNODE.format(
        code=code,
        size=size,
        code_accessor=code_accessor,
        size_accessor=size_accessor,
        caller=caller,
        blob=blob,
        blob_cfi_start=".cfi_startproc" if blob_cfi else "",
        blob_cfi_end=".cfi_endproc" if blob_cfi else "",
    )
    return assemble(source, ldflags=("-soname", "libnode.so.109"))


def symbol(path, name: str) -> int:
    return next(s.value for s in ElfImage.from_path(path).static_symbols if s.name == name)


def blob_of(path):
    return find_v8_blob(analyze(ElfImage.from_path(path)))


def test_v8_blob_is_found(assemble):
    path = libnode(assemble)
    found, why = blob_of(path)
    assert found is not None, why
    blob = symbol(path, "blob")
    assert (found.start, found.end) == (blob, symbol(path, "blob_end"))
    assert found.pointers == (blob,)  # its start, a relocated pointer: the only code pointer to it
    assert found.exits == ()


def test_accessor_loading_its_variable_directly(assemble):
    path = libnode(
        assemble,
        code_accessor="    mov blob_code(%rip), %rax\n    ret\n",
        size_accessor="    mov blob_size(%rip), %eax\n    ret\n",
    )
    found, why = blob_of(path)
    assert found is not None and found.start == symbol(path, "blob"), why


def test_direct_branch_out_of_the_blob_is_an_exit(assemble):
    # V8's builtins reach C++ through the isolate's tables; a direct branch out is a transfer
    # to static code the blob takes itself
    path = libnode(assemble, blob=BLOB.replace("call 1f", "call uses_v8"))
    found, why = blob_of(path)
    assert found is not None, why
    assert found.exits == (symbol(path, "uses_v8"),)


def test_module_without_the_accessors(assemble):
    assert blob_of(libnode(assemble, size="other_function")) == (None, None)
    assert blob_of(libnode(assemble, code="other_function")) == (None, None)


@pytest.mark.parametrize(
    "kwargs, why",
    [
        ({"code_accessor": "    xor %eax, %eax\n    ret\n"}, f"{V8_BLOB_CODE} is no load of a variable"),
        ({"size_accessor": "    mov blob_size(%rip), %rax\n    ret\n"}, f"{V8_BLOB_CODE_SIZE} is no load of a variable"),
        ({"blob_cfi": True}, "an FDE covers"),
        ({"caller": "    call blob"}, "branches to"),
        # a target inside one of the blob's instructions: the disassembler leaves a gap there
        ({"caller": "    jmp blob+5"}, "is not decoded (branch into an instruction"),
    ],
)
def test_facts_that_do_not_hold(assemble, kwargs, why):
    found, problem = blob_of(libnode(assemble, **kwargs))
    assert found is None and problem.startswith("V8 embedded blob not found (") and why in problem


def test_reported_by_analyze_and_rewrite(assemble, tmp_path):
    path = libnode(assemble)
    a = analyze(ElfImage.from_path(path))
    blob = symbol(path, "blob")
    assert f"V8            V8 embedded blob at {blob:#x}-" in summary(a)
    assert to_json(a)["v8_blob"]["start"] == f"{blob:#x}"
    r = rewrite(path, tmp_path / "libnode.cfi")
    assert "binCFI finds none of V8's entry points in it, so a call into it is a violation (docs/cases.md JIT-7)" in r.summary()

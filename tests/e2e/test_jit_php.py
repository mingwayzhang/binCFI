# SPDX-License-Identifier: BSD-2-Clause
"""PHP's opcache JIT, whole process in deny mode (jit/engines/opcache.py; docs/design.md, "JIT
engines"), on a stand-in with PHP's structure:

  - `php8.3`: a program with a computed-goto VM, `execute_ex`, whose instruction pointer lives
    in %r15 (as PHP's hybrid VM keeps its opline); it dispatches with `goto *ip[0]`, an
    indirect jump, and its handlers are code-pointer labels inside it;
  - `opcache.so`: a Zend extension (exports `zend_extension_entry`) whose compiler maps memory
    RW, then makes it R|X (its allocation site), and writes code that calls a function of an
    extension module (through the pointer its function table holds), calls an export of the
    program read from its GOT (in A because it is exported: no module of the program takes its
    address), advances %r15 and jumps to the next handler: a label entry;
  - `ext.so`: an extension module, found by the extension ABI (`get_module`, the Zend API).

The program dlopens the two modules, as PHP does. Its twin `plain/php8.3` (same source,
another build-id) is not opted in.
"""

from __future__ import annotations

import shutil
import subprocess

import pytest
from tests.system import DL_LIBS

from bincfi import jit
from bincfi.analysis.module import analyze
from bincfi.elf import ElfImage
from bincfi.jit import optin

PROGRAM = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

/* The VM's instruction pointer lives in %r15, as PHP's opline: every handler reads it there,
   so JIT code can jump to a handler label with %r15 set. The rest of the state is in memory. */
static inline const long *get_ip(void) { const long *p; __asm__ volatile("mov %%r15, %0" : "=r"(p)); return p; }
static inline void set_ip(const long *p) { __asm__ volatile("mov %0, %%r15" ::"r"(p) : "r15"); }
volatile long acc;
void *vm_labels[2];
#ifdef PLAIN
const char *twin = "plain";
#endif

long php_helper(long x) { return x + 100; } /* exported; no code here takes its address */
void zend_note(void) {}

long execute_ex(const long *prog) {
    static void *const labels[] = {&&op_add, &&op_halt};
    if (!prog) {
        memcpy(vm_labels, labels, sizeof labels);
        return 0;
    }
    set_ip(prog);
    goto *(void *)get_ip()[0];
op_add: {
    const long *p = get_ip();
    acc += p[1];
    set_ip(p + 2);
    goto *(void *)p[2];
}
op_halt:
    return acc;
}

int main(int argc, char **argv) {
    void *opc = dlopen("opcache.so", RTLD_NOW | RTLD_GLOBAL);
    void *ext = dlopen("ext.so", RTLD_NOW);
    if (!opc || !ext) {
        puts(dlerror());
        return 1;
    }
    long (*(*get_module)(void))(long) = (long (*(*)(void))(long))dlsym(ext, "get_module");
    void *(*compile)(long (*)(long)) = (void *(*)(long (*)(long)))dlsym(opc, "jit_compile");
    execute_ex(0);
    void *code = compile(get_module());
    if (!code) {
        puts("no JIT memory");
        return 0;
    }
    long prog[] = {(long)vm_labels[0], 5, (long)code, 0, (long)vm_labels[0], 1, (long)vm_labels[1], 0};
    printf("%ld\n", execute_ex(prog));
    return 0;
}
"""

OPCACHE = r"""
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

extern long php_helper(long); /* the program's export, read from this module's GOT */
extern volatile long acc;
const int zend_extension_entry = 1;

static unsigned char *put(unsigned char *c, const char *bytes, int n) { memcpy(c, bytes, n); return c + n; }
static unsigned char *movabs(unsigned char *c, int reg, uint64_t v) {
    *c++ = 0x48;
    *c++ = (unsigned char)(0xb8 + reg);
    memcpy(c, &v, 8);
    return c + 8;
}

/* acc = php_helper(ext(acc)); ip += 2; goto *ip[0] */
void *jit_compile(long (*ext)(long)) {
    unsigned char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 0;
    unsigned char *c = p;
    c = movabs(c, 0, (uint64_t)&acc);
    c = put(c, "\x48\x8b\x38", 3);               /* mov (%rax), %rdi */
    c = movabs(c, 0, (uint64_t)ext);
    c = put(c, "\xff\xd0", 2);                   /* call *%rax */
    c = put(c, "\x48\x89\xc7", 3);               /* mov %rax, %rdi */
    c = movabs(c, 0, (uint64_t)&php_helper);
    c = put(c, "\xff\xd0", 2);                   /* call *%rax */
    c = movabs(c, 1, (uint64_t)&acc);
    c = put(c, "\x48\x89\x01", 3);               /* mov %rax, (%rcx) */
    c = put(c, "\x49\x83\xc7\x10", 4);           /* add $16, %r15 */
    c = put(c, "\x41\xff\x27", 3);               /* jmp *(%r15): the next handler, a label entry */
    if (mprotect(p, 4096, PROT_READ | PROT_EXEC)) { /* its allocation site */
        munmap(p, 4096);
        return 0;
    }
    return p;
}
"""

EXTENSION = r"""
extern void zend_note(void); /* the Zend API: what makes it an extension module, with get_module */
static long zif_twice(long x) { zend_note(); return 2 * x; }
long (*get_module(void))(long) { return zif_twice; }
"""

DENY = {"BINCFI_UNINSTRUMENTED": "deny"}
needs_gcc = pytest.mark.skipif(shutil.which("gcc") is None, reason="needs gcc")


@pytest.fixture(scope="module")
def php(cfi_runtime, tmp_path_factory):
    d = tmp_path_factory.mktemp("php")
    (d / "main.c").write_text(PROGRAM)
    (d / "opcache.c").write_text(OPCACHE)
    (d / "ext.c").write_text(EXTENSION)
    subprocess.run(["gcc", "-O2", "-fPIC", "-shared", "-o", d / "opcache.so", d / "opcache.c"], check=True)
    subprocess.run(["gcc", "-O2", "-fPIC", "-shared", "-o", d / "ext.so", d / "ext.c"], check=True)
    (d / "plain").mkdir()
    out = {"dir": d, "php": d / "php8.3", "plain": d / "plain" / "php8.3"}
    for name, extra in (("php", []), ("plain", ["-DPLAIN"])):
        subprocess.run(["gcc", "-O2", "-rdynamic", *extra, "-o", out[name], d / "main.c", f"-Wl,-rpath,{d}", *DL_LIBS], check=True)
        cfi_runtime.put_dependencies(out[name])
        cfi_runtime.put(out[name])
    for m in ("opcache.so", "ext.so"):
        cfi_runtime.put(d / m)
    optin.write(cfi_runtime.store, out["php"], ["opcache"])
    optin.apply(cfi_runtime.store, ElfImage.from_path(out["php"]).build_id)
    yield out
    optin.write(cfi_runtime.store, out["php"], [])


@needs_gcc
def test_modules_of_the_engine(php):
    """The program, opcache.so and the extension are modules of the opcache engine; A holds the
    program's export that only opcache.so takes and the VM's handler labels."""
    a = analyze(ElfImage.from_path(php["php"]))
    jm, report = jit.identify(a)
    assert jm is not None and jm.engine.name == "opcache", report
    syms = {s.name: s.value for s in a.image.dynamic_symbols if s.defined}
    assert syms["php_helper"] in jm.entries and syms["execute_ex"] in jm.entries
    vm = next(s for s in a.image.dynamic_symbols if s.name == "execute_ex")
    assert len([t for t in jm.labels if vm.value < t < vm.value + vm.size]) == 2, report
    jm, report = jit.identify(analyze(ElfImage.from_path(php["dir"] / "opcache.so")))
    assert jm is not None and jm.engine.name == "opcache" and len(jm.requesters) == 1, report
    jm, report = jit.identify(analyze(ElfImage.from_path(php["dir"] / "ext.so")))
    assert jm is not None and jm.engine.name == "opcache" and not jm.requesters and jm.entries, report


@needs_gcc
def test_vm_jumps_into_jit_code_and_back(cfi_runtime, php):
    native = subprocess.run([php["php"]], capture_output=True, timeout=60)
    assert native.returncode == 0 and native.stdout == b"111\n", native
    r = cfi_runtime.run([php["php"]], env=cfi_runtime.env(**DENY))
    assert (r.returncode, r.stdout, r.stderr) == (0, b"111\n", b""), r


@needs_gcc
def test_not_opted_in(cfi_runtime, php):
    r = cfi_runtime.run([php["plain"]], env=cfi_runtime.env(**DENY))
    assert (r.returncode, r.stdout) == (0, b"no JIT memory\n"), r
    assert b"not opted in to it" in r.stderr and b"denied: executable memory" in r.stderr, r

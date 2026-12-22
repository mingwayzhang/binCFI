# SPDX-License-Identifier: BSD-2-Clause
"""M3 pieces outside the loader: the store, the ld.so runtime build, IFUNC exports, the CLI."""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from bincfi import deploy, store
from bincfi.cli import main
from bincfi.elf import ElfImage
from tests.conftest import SYSTEM_LIBC

LOADER = Path("/lib64/ld-linux-x86-64.so.2")

needs_gcc = pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc not installed")


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """A small PIE, a shared library with an exported IFUNC, and a PIE with a tail call
    through a function pointer."""
    if shutil.which("gcc") is None:
        pytest.skip("gcc not installed")
    d = tmp_path_factory.mktemp("deploy")
    (d / "prog.c").write_text('#include <stdio.h>\nint main(void) { puts("hi"); return 0; }\n')
    (d / "lib.c").write_text(
        "static int one(void) { return 1; }\n"
        "static int (*pick(void))(void) { return one; }\n"
        'int chosen(void) __attribute__((ifunc("pick")));\n'
        "int plain(void) { return 2; }\n"
    )
    subprocess.run(["gcc", "-O2", "-o", d / "prog", d / "prog.c"], check=True)
    subprocess.run(["gcc", "-O2", "-fPIC", "-shared", "-o", d / "lib.so", d / "lib.c"], check=True)
    (d / "tail.c").write_text(
        "#include <stdio.h>\n"
        "int (*hook)(const char *);\n"  # set at run time: its slot has no relocation
        "__attribute__((noinline)) int call_hook(const char *s) { return hook(s); }\n"
        'int main(void) { hook = puts; return call_hook("hi") < 0; }\n'
    )
    subprocess.run(["gcc", "-O2", "-o", d / "tail", d / "tail.c"], check=True)
    return {"prog": d / "prog", "lib": d / "lib.so", "tail": d / "tail"}


# -- store -------------------------------------------------------------------------------


def test_store_path_layout(tmp_path):
    assert store.path_for(tmp_path, "44900829b3") == tmp_path / "f7" / "44" / "900829b3"
    with pytest.raises(ValueError):
        store.path_for(tmp_path, "../x")
    with pytest.raises(ValueError):
        store.path_for(tmp_path, "ABCDEF")


def test_store_root_precedence(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("BINCFI_STORE", raising=False)
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    assert store.default_root() == tmp_path / "home" / ".cache" / "bincfi" / "store"
    monkeypatch.setenv("XDG_CACHE_HOME", "relative/ignored")
    assert store.default_root() == tmp_path / "home" / ".cache" / "bincfi" / "store"
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    assert store.default_root() == tmp_path / "xdg" / "bincfi" / "store"
    monkeypatch.setenv("BINCFI_STORE", str(tmp_path / "s"))
    assert store.default_root() == tmp_path / "s"


def test_store_put_and_lookup(built, tmp_path):
    root = tmp_path / "store"
    assert store.lookup(root, built["lib"]) is None
    path = store.put(root, built["lib"])
    assert path == store.path_for(root, ElfImage.from_path(built["lib"]).build_id)
    assert store.lookup(root, built["lib"]) == path
    assert path.stat().st_mode & 0o777 == 0o755
    assert ElfImage.from_path(path).segments  # a valid ELF file
    assert not list(path.parent.glob(".*")), "no temporary files left behind"


# -- IFUNC exports -----------------------------------------------------------------------


def test_ifunc_symbols_are_exported_functions(built):
    """pyelftools names STT_GNU_IFUNC "STT_LOOS"; an IFUNC's resolver is an ES target (ld.so
    calls it through the CALL class while relocating)."""
    image = ElfImage.from_path(built["lib"])
    by_name = {s.name: s for s in image.dynamic_symbols}
    assert by_name["chosen"].type == "STT_GNU_IFUNC"
    assert {"chosen", "plain"} <= {s.name for s in image.exported_functions}


# -- the ld.so runtime -------------------------------------------------------------------


@pytest.mark.skipif(not LOADER.exists(), reason="needs the x86-64 glibc loader")
def test_ldso_syscall_sites():
    from bincfi.analysis.module import analyze
    from bincfi.rewrite import ldso

    image = ElfImage.from_path(LOADER)
    assert ldso.is_ldso(image)
    a = analyze(image)
    hooks = ldso.syscall_hooks(a)
    # its loading system calls, and its execve (docs/cases.md LDR-4)
    assert set(hooks.values()) == set(ldso.HOOKED.values()) | {ldso.GENERIC}
    numbers = ldso.syscall_numbers(a)
    assert {numbers[s] for s, h in hooks.items() if h == ldso.GENERIC} == {59}


@pytest.mark.skipif(not Path("/lib/x86_64-linux-gnu/libc.so.6").exists(), reason="needs glibc")
def test_libc_followed_syscall_sites():
    """M5: libc's execve, execveat, readlink(at), openat, mmap, mprotect, pkey_mprotect and
    munmap sites are hooked, and those whose number is not a constant; since the side plan
    also rt_sigaction and rt_sigreturn (docs/cases.md LDR-6); since M5c exit (the thread's
    shadow-stack ring) and arch_prctl (ARCH_SET_GS). read (`xor %eax,%eax`) and the many
    other constant sites are not. clone, clone3 and vfork are inline (BINCFI_CLONE), not hooked."""
    from bincfi.analysis.module import analyze
    from bincfi.rewrite import ldso

    a = analyze(ElfImage.from_path("/lib/x86_64-linux-gnu/libc.so.6"))
    numbers = ldso.syscall_numbers(a)
    hooked = ldso.followed_syscalls(a)
    assert {numbers[s] for s in hooked} - {None} == {59, 322, 89, 267, 257, 9, 10, 329, 11, 13, 15, 60, 158}
    assert 0 in numbers.values() and len(hooked) < len(numbers) // 8


@needs_gcc
def test_runtime_source_is_self_contained():
    from bincfi.rewrite import ldso

    src = ldso.runtime_source()
    assert "__bincfi_rt_start:" in src and "rt_dispatch:" in src
    for bad in (".section", ".data", ".bss", "@PLT", "@GOTPCREL", ".globl"):
        assert bad not in src, bad
    assert ".Lrt_" in src  # gcc's local labels were renamed apart from the module's


# -- CLI ---------------------------------------------------------------------------------


def _interp(path: Path) -> str | None:
    return ElfImage.from_path(path).interp


def test_rewrite_sets_the_bincfi_loader(built, tmp_path, capsys):
    out = tmp_path / "prog.cfi"
    assert main(["rewrite", str(built["prog"]), "-o", str(out), "-q"]) == 0
    assert _interp(out) == "/lib64/ld-bincfi64.so.2"
    assert main(["rewrite", str(built["prog"]), "-o", str(out), "-q", "--loader", "/x/ld"]) == 0
    assert _interp(out) == "/x/ld"


def test_store_copies_of_executables_get_the_bincfi_loader(built, tmp_path):
    """So that a store copy runs on its own, as `bincfi rewrite` output does; libraries keep
    their (absent) interpreter."""
    from bincfi import deploy

    root = tmp_path / "store"
    assert _interp(store.put(root, built["prog"])) == str(deploy.LOADER)
    assert _interp(store.put(root, built["prog"], loader="/x/ld")) == "/x/ld"
    assert _interp(store.put(root, built["lib"])) is None
    assert main(["store", "put", str(built["prog"]), "--store", str(root), "--force", "--loader", "/y/ld"]) == 0
    assert _interp(store.lookup(root, built["prog"])) == "/y/ld"


def test_rewrite_does_not_grant_setuid(built, tmp_path, capsys):
    """Set-id bits are the administrator's to grant on the rewritten copy."""
    prog = tmp_path / "prog"
    shutil.copy(built["prog"], prog)
    prog.chmod(0o6755)
    out = tmp_path / "prog.cfi"
    assert main(["rewrite", str(prog), "-o", str(out), "-q"]) == 0
    assert out.stat().st_mode & 0o7777 == 0o755
    assert "the original is setuid/setgid, the copy is not" in capsys.readouterr().err


def test_rewrite_refuses_a_loader_path_too_long(built, tmp_path, capsys):
    out = tmp_path / "prog.cfi"
    assert main(["rewrite", str(built["prog"]), "-o", str(out), "-q", "--loader", "/" + "x" * 40]) == 2
    assert "longer than the original" in capsys.readouterr().err


def test_store_and_audit_commands(built, tmp_path, capsys):
    root = tmp_path / "store"
    assert main(["store", "path", str(built["prog"]), "--store", str(root)]) == 1
    assert main(["store", "put", str(built["prog"]), "--store", str(root)]) == 0
    assert "rewritten" in capsys.readouterr().out
    assert main(["store", "put", str(built["prog"]), "--store", str(root)]) == 0
    assert "already in the store" in capsys.readouterr().out
    assert main(["audit", str(built["prog"]), "--store", str(root)]) == 1  # libc is not in this store
    out = capsys.readouterr().out
    assert "prog" in out and "instrumented" in out
    assert "libc.so.6" in out and "missing" in out


def test_sites_and_override_commands(built, tmp_path, capsys, cfi_runtime):
    from bincfi.rewrite.sites import RewrittenModule

    root, prog = tmp_path / "store", built["tail"]
    assert main(["store", "put", str(prog), "--store", str(root)]) == 0
    copy = store.lookup(root, prog)
    capsys.readouterr()
    assert main(["sites", str(copy)]) == 0
    out = capsys.readouterr().out
    tails = [line.split()[0] for line in out.splitlines()[1:] if line.split()[1] == "tail"]
    assert len(tails) == 1, out  # call_hook's `jmp *%rax`
    site = int(tails[0], 16)

    assert main(["override", "add", str(prog), hex(site), "--reason", "needs RET targets", "--store", str(root)]) == 0
    assert "updated" in capsys.readouterr().out
    module = RewrittenModule.from_path(copy)
    s = module.site(site)
    assert (s.routine, s.relaxed, module.relaxed_count) == ("ij", True, 1)
    # The copy's interpreter is the binCFI loader (not installed here): start it with the
    # session's, libc's copy linked into this store.
    libc = store.lookup(cfi_runtime.store, SYSTEM_LIBC)
    (root / libc.relative_to(cfi_runtime.store)).parent.mkdir(parents=True, exist_ok=True)
    os.link(libc, root / libc.relative_to(cfi_runtime.store))
    env = {**cfi_runtime.env(), "BINCFI_STORE": str(root), "BINCFI_UNINSTRUMENTED": "deny"}
    r = subprocess.run([cfi_runtime.loader, copy], capture_output=True, check=False, env=env)
    assert (r.returncode, r.stdout) == (0, b"hi\n"), r
    assert main(["override", "list", str(prog), "--store", str(root)]) == 0
    assert capsys.readouterr().out == f"{site:#x} needs RET targets\n"

    # A fresh rewrite keeps the decision; removing it restores the label's routine.
    assert main(["store", "put", str(prog), "--force", "--store", str(root)]) == 0
    assert RewrittenModule.from_path(copy).site(site).relaxed
    assert main(["override", "remove", str(prog), hex(site), "--store", str(root)]) == 0
    s = RewrittenModule.from_path(copy).site(site)
    assert (s.routine, s.relaxed) == ("tail", False)
    assert not store.overrides_path(root, ElfImage.from_path(prog).build_id).exists()

    # Not an indirect jump: refused, nothing recorded.
    capsys.readouterr()
    assert main(["override", "add", str(prog), "0x1", "--store", str(root)]) == 2
    assert "not an indirect branch site" in capsys.readouterr().err
    assert not store.overrides_path(root, ElfImage.from_path(prog).build_id).exists()

    # bincfi rewrite --relax does the same for a copy outside the store.
    out = tmp_path / "tail.cfi"
    assert main(["rewrite", str(prog), "-o", str(out), "--relax", hex(site), "-q"]) == 0
    assert RewrittenModule.from_path(out).site(site).relaxed


# -- prewarm -----------------------------------------------------------------------------


def test_default_manifest_reads_nsswitch(tmp_path):
    from bincfi import deploy

    libs = tmp_path / "lib"
    libs.mkdir()
    for name in ("libgcc_s.so.1", "libnss_systemd.so.2", "libnss_ldap.so.2", "libnss_files.so.2"):
        (libs / name).write_bytes(b"")
    conf = tmp_path / "nsswitch.conf"
    conf.write_text(
        "# comment: passwd: nis\n"
        "passwd:   files systemd\n"
        "hosts:    files [NOTFOUND=return] dns ldap mdns4_minimal\n"
        "netgroup: nis\n"
    )
    got = deploy.default_manifest(conf, [libs])
    # files and dns are inside libc; nis and mdns4_minimal are not installed here.
    assert got == [libs / "libgcc_s.so.1", libs / "libnss_ldap.so.2", libs / "libnss_systemd.so.2"]


def test_read_manifest(tmp_path):
    from bincfi import deploy

    (tmp_path / "a" / "b").mkdir(parents=True)
    for p in ("a/x.so", "a/b/y.so", "a/b/z.txt", "single.so"):
        (tmp_path / p).write_bytes(b"")
    m = tmp_path / "manifest"
    m.write_text(f"# modules\n{tmp_path}/a/**/*.so\n\n{tmp_path}/single.so  # one more\n")
    assert deploy.read_manifest(m) == [tmp_path / "a/b/y.so", tmp_path / "a/x.so", tmp_path / "single.so"]
    m.write_text(f"{tmp_path}/nothing/*.so\n")
    with pytest.raises(ValueError, match="matches nothing"):
        deploy.read_manifest(m)
    assert set(deploy.builtin_manifests()) >= {"perl", "python3", "binutils", "gconv"}
    assert all(p.suffix == ".so" for p in deploy.read_manifest("gconv"))
    with pytest.raises(ValueError, match="built-in manifest"):
        deploy.read_manifest("no-such-manifest")


@pytest.fixture
def prog_with_lib(built, tmp_path) -> dict[str, Path]:
    """A program that needs lib.so (through RUNPATH) and one whose library is gone."""
    d = tmp_path / "bin"
    d.mkdir()
    shutil.copy(built["lib"], d / "lib.so")
    shutil.copy(built["lib"], d / "libgone.so")
    (d / "main.c").write_text('#include <stdio.h>\nint plain(void);\nint main(void) { printf("%d\\n", plain()); }\n')
    for exe, lib in (("uses_lib", "lib.so"), ("uses_gone", "libgone.so")):
        subprocess.run(["gcc", "-O2", "-o", d / exe, d / "main.c", f"-L{d}", f"-l:{lib}", f"-Wl,-rpath,{d}"], check=True)
    (d / "libgone.so").unlink()
    return {"uses_lib": d / "uses_lib", "lib": d / "lib.so", "uses_gone": d / "uses_gone"}


def test_prewarm(prog_with_lib, cfi_runtime, tmp_path):
    from bincfi import deploy

    root = tmp_path / "store"
    libc = Path("/lib/x86_64-linux-gnu/libc.so.6")
    seeded = store.path_for(root, ElfImage.from_path(libc).build_id)  # spare the test a libc rewrite
    seeded.parent.mkdir(parents=True)
    shutil.copy(cfi_runtime.put(libc), seeded)
    seen = []
    entries = deploy.prewarm([prog_with_lib["uses_lib"]], root, jobs=2, progress=seen.append)
    status = {e.name: e.status for e in entries}
    assert status == {"uses_lib": "rewritten", "lib.so": "rewritten", "libc.so.6": "cached"}, entries
    assert sorted(e.name for e in seen) == sorted(status)
    assert all(e.store_path == store.lookup(root, e.path) for e in entries)
    # Everything is in the store now: the program runs whole-process in deny mode.
    r = cfi_runtime.run([prog_with_lib["uses_lib"]], env=cfi_runtime.env(BINCFI_STORE=str(root), BINCFI_UNINSTRUMENTED="deny"))
    assert (r.returncode, r.stdout, r.stderr) == (0, b"2\n", b""), r
    assert {e.status for e in deploy.prewarm([prog_with_lib["uses_lib"]], root)} == {"cached"}
    gone = deploy.prewarm([prog_with_lib["uses_gone"]], root, jobs=1)
    assert {e.name: e.status for e in gone}["libgone.so"] == "not found"


def test_prewarm_command(prog_with_lib, cfi_runtime, tmp_path, capsys):
    root = tmp_path / "store"
    shutil.copytree(cfi_runtime.store, root)  # libc
    argv = ["prewarm", str(prog_with_lib["uses_lib"]), "--store", str(root), "--no-default-manifest", "-j", "1"]
    assert main(argv) == 0
    out = capsys.readouterr().out
    assert "rewritten" in out and "3 modules: 2 rewritten, 1 cached" in out
    assert main(argv + ["-q"]) == 0
    assert capsys.readouterr().out.startswith("3 modules: 3 cached")
    assert main(["prewarm", str(prog_with_lib["uses_gone"]), "--store", str(root), "--no-default-manifest"]) == 1
    assert "not found   libgone.so" in capsys.readouterr().out
    assert main(["prewarm", str(prog_with_lib["uses_lib"]), "--store", str(root), "--manifest", "nope"]) == 2


def test_rewrite_with_prewarm(prog_with_lib, cfi_runtime, tmp_path, capsys):
    """`bincfi rewrite` says which modules the copy would load uninstrumented; with --prewarm
    it rewrites them into the store (not the program itself: its copy is the output)."""
    root = tmp_path / "store"
    shutil.copytree(cfi_runtime.store, root)  # libc
    prog, out = prog_with_lib["uses_lib"], tmp_path / "uses_lib.cfi"
    argv = ["rewrite", str(prog), "-o", str(out), "-q", "--store", str(root), "--loader", "/x/ld"]
    assert main(argv) == 0
    err = capsys.readouterr().err
    assert ": lib.so; the copy runs only among rewritten modules (rewrite with --prewarm" in err, err
    assert main([*argv, "--prewarm", "--no-default-manifest", "-j", "1"]) == 0
    assert store.lookup(root, prog_with_lib["lib"]) is not None
    assert store.lookup(root, prog) is None
    capsys.readouterr()
    assert main(argv) == 0
    assert "uninstrumented" not in capsys.readouterr().err
    assert _interp(out) == "/x/ld"


# -- static programs -----------------------------------------------------------------------

STATIC_SOURCE = r"""
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    char self[4096] = {0};
    readlink("/proc/self/exe", self, sizeof self - 1);
    printf("%zu %s\n", strlen(argv[0]), self);  /* strlen: an IFUNC, resolved by apply_irel */
    return 0;
}
"""


@pytest.fixture
def static_prog(tmp_path) -> Path:
    if not Path("/usr/lib/x86_64-linux-gnu/libc.a").exists():
        pytest.skip("needs libc.a (libc6-dev)")
    (tmp_path / "st.c").write_text(STATIC_SOURCE)
    subprocess.run(["gcc", "-static", "-O2", "-o", tmp_path / "st", tmp_path / "st.c"], check=True)
    return tmp_path / "st"


def test_rewritten_static_program_runs_on_its_own(static_prog, tmp_path):
    """docs/cases.md TGT-7: a static glibc program's start-up calls its IFUNC resolvers
    through pointers listed in .rela.iplt, so they are CALL-class targets."""
    from bincfi.analysis.module import analyze
    from bincfi.analysis.targets import CALL_CLASS
    from bincfi.elf import constants as C

    image = ElfImage.from_path(static_prog)
    resolvers = {r.addend for r in image.relocations if r.type == C.R_X86_64_IRELATIVE}
    assert resolvers and resolvers <= analyze(image).targets.of_class(CALL_CLASS)
    out = tmp_path / "st.cfi"
    assert main(["rewrite", str(static_prog), "-o", str(out), "-q"]) == 0
    assert _interp(out) is None
    r = subprocess.run([out], capture_output=True, check=False)
    assert (r.returncode, r.stdout, r.stderr) == (0, f"{len(str(out))} {out}\n".encode(), b""), r


STATIC_RT_SOURCE = r"""
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <time.h>
extern char _start[];
static volatile int hits;
static void h(int s) { (void)s; hits++; }
static void *thr(void *p) { return (void *)((long)p + 1); }
int main(void) {
    long n = 0;
    for (int i = 0; i < 1000; i++) {
        struct timespec ts;
        n += clock_gettime(CLOCK_MONOTONIC, &ts) == 0;   /* the vDSO */
        n += time(0) > 0;
    }
    struct sigaction sa, old;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = h;
    sigaction(SIGUSR1, &sa, 0);
    raise(SIGUSR1);
    sigaction(SIGUSR1, 0, &old);
    pthread_t t;
    void *r;
    pthread_create(&t, 0, thr, (void *)41);
    pthread_join(t, &r);
    printf("%ld %d %d %ld %d\n", n, hits, old.sa_handler == h, (long)r, getauxval(AT_ENTRY) == (unsigned long)_start);
    return 0;
}
"""


@pytest.mark.parametrize("link", ["-static", "-static-pie"])
def test_static_program_carries_the_runtime(link, tmp_path):
    """docs/cases.md LDR-7: a static program has no loader, so its copy carries the loader's
    runtime and starts in it: the vDSO through trampolines, signal handlers translated,
    AT_ENTRY still the original entry point."""
    from bincfi.elf import constants as C
    from bincfi.rewrite import ldso
    from bincfi.rewrite.emit import FLAG_STATIC

    if not Path("/usr/lib/x86_64-linux-gnu/libc.a").exists():
        pytest.skip("needs libc.a (libc6-dev)")
    (tmp_path / "st.c").write_text(STATIC_RT_SOURCE)
    prog, out = tmp_path / "st", tmp_path / "st.cfi"
    subprocess.run(["gcc", link, "-O2", "-o", prog, tmp_path / "st.c", "-pthread"], check=True)
    assert ldso.is_static_program(ElfImage.from_path(prog))
    assert main(["rewrite", str(prog), "-o", str(out), "-q"]) == 0
    copy = ElfImage.from_path(out)
    hdr = next(s for s in copy.segments if s.type == C.PT_BINCFI)
    assert struct.unpack_from("<I", copy.read(hdr.vaddr + 12, 4))[0] & FLAG_STATIC
    original = ElfImage.from_path(prog)
    assert copy.entry > max(s.vaddr + s.memsz for s in original.load_segments)  # in the runtime
    r = subprocess.run([out], capture_output=True, check=False, env=dict(os.environ, BINCFI_UNINSTRUMENTED="deny"))
    assert (r.returncode, r.stdout, r.stderr) == (0, b"2000 1 1 42 1\n", b""), r


def _bincfi(*argv, env=None) -> subprocess.CompletedProcess:
    import sys

    return subprocess.run([sys.executable, "-c", "import sys; from bincfi.cli import main; sys.exit(main())", *map(str, argv)],
                          capture_output=True, check=False, env=env, timeout=60)


def test_run_static_program(static_prog, cfi_runtime, tmp_path):
    """docs/cases.md LDR-4: glibc's loader re-executes a static program by its path; the
    binCFI loader's execve runs the store copy, or applies the mode."""
    root = tmp_path / "store"
    env = cfi_runtime.env()
    del env["BINCFI_STORE"]
    run = ("run", "--loader", cfi_runtime.loader, "--store", root, static_prog)
    r = _bincfi(*run, env=env)
    assert r.returncode == 0 and r.stdout.endswith(f" {static_prog}\n".encode()), r
    assert b"(static, not in the store)" in r.stderr, r
    r = _bincfi(*run, env=dict(env, BINCFI_UNINSTRUMENTED="deny"))
    assert (r.returncode, r.stdout) == (127, b""), r
    copy = store.put(root, static_prog)
    r = _bincfi(*run, env=dict(env, BINCFI_UNINSTRUMENTED="deny"))
    assert (r.returncode, r.stdout, r.stderr) == (0, f"{len(str(static_prog))} {copy}\n".encode(), b""), r


def test_run_dynamic_program(prog_with_lib, cfi_runtime, tmp_path):
    root = tmp_path / "store"
    shutil.copytree(cfi_runtime.store, root)  # libc
    for m in ("lib", "uses_lib"):
        store.put(root, prog_with_lib[m])
    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny")
    r = _bincfi("run", "--loader", cfi_runtime.loader, "--store", root, prog_with_lib["uses_lib"], env=env)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"2\n", b""), r


def test_install_loader_if_stale(tmp_path):
    """`install-loader --if-stale` (what the apt hook runs) rewrites a loader made from
    another build (or by an older binCFI) and leaves a current one alone."""
    import shutil

    dest = tmp_path / "ld"
    shutil.copy("/usr/bin/false", dest)  # stands in for a loader made from another build
    r = _bincfi("install-loader", "--if-stale", "--source", "/usr/bin/true", "--dest", dest)
    assert r.returncode == 0 and b"installed" in r.stdout, r
    assert deploy.loader_is_current(dest, Path("/usr/bin/true"))
    before = dest.read_bytes()
    r = _bincfi("install-loader", "--if-stale", "--source", "/usr/bin/true", "--dest", dest)
    assert r.returncode == 0 and b"is current" in r.stdout, r
    assert dest.read_bytes() == before
    shutil.copy("/usr/bin/true", dest)  # the right build, not rewritten
    assert not deploy.loader_is_current(dest, Path("/usr/bin/true"))


def test_apt_hook_text():
    text = deploy.apt_hook_text(Path("/opt/bincfi/bin/bincfi"))
    assert 'DPkg::Post-Invoke { "if [ -x /opt/bincfi/bin/bincfi ]; then /opt/bincfi/bin/bincfi install-loader --if-stale || true; fi"; };' in text
    for bad in ("bincfi", "/opt/my bincfi/bin/bincfi", '/opt/x";rm/bincfi'):
        with pytest.raises(ValueError):
            deploy.apt_hook_text(Path(bad))


def test_apt_hook_needs_a_root_owned_install(tmp_path):
    """apt runs the hook as root: an installation the user can change (this virtualenv, the
    source tree) must not be put there."""
    import os
    import shutil

    if os.geteuid() == 0:
        pytest.skip("runs as root")
    assert deploy.untrusted_paths(Path("/usr/bin/ls")) == []
    assert deploy.untrusted_paths(tmp_path)
    dest = tmp_path / "ld"
    shutil.copy("/usr/bin/true", dest)
    hook = tmp_path / "hook"
    r = _bincfi("install-loader", "--if-stale", "--apt-hook", "--apt-hook-file", hook, "--source", "/usr/bin/true", "--dest", dest)
    assert r.returncode == 2 and b"not root's" in r.stderr, r
    assert not hook.exists()

# SPDX-License-Identifier: BSD-2-Clause
"""M3 pieces outside the loader: the store, the ld.so runtime build, IFUNC exports, the CLI."""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import time
from pathlib import Path

import pytest
from tests.system import gcc_builds, static_lib, system_lib, system_prog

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
    assert store.path_for(tmp_path, "44900829b3") == tmp_path / "f10" / "44" / "900829b3"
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
    # its loading system calls, its execve, which re-executes a static program (docs/cases.md
    # LDR-4; glibc before 2.34 has none but RHEL 8's 2.28: it crashes on a static program), and
    # its rseq registration for the main thread (glibc 2.35 and later, LDR-25).
    assert set(hooks.values()) - {ldso.GENERIC} == set(ldso.HOOKED.values())
    numbers = ldso.syscall_numbers(a)
    assert {numbers[s] for s, h in hooks.items() if h == ldso.GENERIC} <= {59, 334}


@pytest.mark.skipif(not system_lib("libc.so.6").exists(), reason="needs glibc")
def test_libc_followed_syscall_sites():
    """M5: libc's execve, execveat, readlink(at), openat, mmap, mprotect, pkey_mprotect and
    munmap sites are hooked, and those whose number is not a constant; since the side plan
    also rt_sigaction and rt_sigreturn (docs/cases.md LDR-6); since M5c exit (the thread's
    shadow-stack ring) and arch_prctl (ARCH_SET_GS); since M5e part 2 prctl (syscall user
    dispatch, docs/cases.md LDR-22), personality (READ_IMPLIES_EXEC, LDR-23) and rseq (the
    threads' registration, glibc 2.35 and later; RSEQ_SIG only, LDR-25). read
    (`xor %eax,%eax`) and the many other constant sites are not. clone, clone3 and vfork are
    inline (BINCFI_CLONE), not hooked."""
    from bincfi.analysis.module import analyze
    from bincfi.rewrite import ldso

    a = analyze(ElfImage.from_path(system_lib("libc.so.6")))
    numbers = ldso.syscall_numbers(a)
    hooked = ldso.followed_syscalls(a)
    expected = {59, 322, 89, 267, 257, 9, 10, 329, 11, 13, 15, 60, 158, 157, 135, 334}
    known = {numbers[s] for s in hooked} - {None}
    assert known <= expected
    if not any(i.imms == (0x53053053,) for i in a.dis.insns):
        expected -= {334}  # glibc before 2.35 registers no rseq area (no RSEQ_SIG in libc)
    # glibc 2.28's sigaction loads its number into another register first (`mov $0xd,%ecx; ...;
    # mov %ecx,%eax; syscall`): not a constant here, and hooked as such. The runtime dispatches
    # on the number at run time, so the site is handled as an rt_sigaction site would be.
    insns = a.dis.insns
    index = {insn.addr: k for k, insn in enumerate(insns)}
    for nr in expected - known:
        assert any(numbers[s] is None and any(p.mnemonic == "mov" and p.imms == (nr,) for p in insns[index[s] - 8:index[s]])
                   for s in hooked), nr
    # read and the many other sites with a constant number binCFI does not follow: most of
    # libc's sites, none hooked (a ratio of hooked sites would depend on the build: Debian 13's
    # libc has 423 sites, Ubuntu 24.04's 565)
    others = {s for s, nr in numbers.items() if nr is not None and nr not in expected}
    assert 0 in numbers.values() and len(others) > len(numbers) // 2 and not others & set(hooked)


@needs_gcc
def test_runtime_source_is_self_contained():
    from bincfi.rewrite import ldso

    src = ldso.runtime_source()
    assert "__bincfi_rt_start:" in src and "rt_dispatch:" in src
    for bad in (".section", ".data", ".bss", "@PLT", "@GOTPCREL", ".globl"):
        assert bad not in src, bad
    assert ".Lrt_" in src  # gcc's local labels were renamed apart from the module's


@needs_gcc
def test_runtime_source_is_c11():
    """docs/cases.md TC-6: rt.c is compiled by each system's gcc (7 to 16) with -std=gnu11.
    GCC 13 and later accept C23 forms there, such as a declaration right after a case label,
    which GCC 9 rejects. -Wc11-c2x-compat (GCC 13 and later) reports them on the host."""
    from bincfi.rewrite import ldso

    gcc = shutil.which("gcc")
    probe = subprocess.run([gcc, "-Wc11-c2x-compat", "-x", "c", "-fsyntax-only", "-"], input="", capture_output=True, text=True)
    if probe.returncode != 0:
        pytest.skip("this gcc has no -Wc11-c2x-compat")
    rt = Path(ldso.__file__).parent.parent / "runtime" / "ldso" / "rt.c"
    r = subprocess.run([gcc, *ldso._cflags(gcc), "-Wc11-c2x-compat", "-DSTATE_SIZE=65536", "-fsyntax-only", str(rt)], capture_output=True, text=True)
    assert r.returncode == 0 and "warning" not in r.stderr, r.stderr


def test_runtime_handles_every_hooked_number():
    # rt.s makes every system call whose number is not in rt.c's rt_followed itself, without
    # rt_syscall (docs/cases.md LDR-18): a number the rewriter hooks for the runtime to handle
    # must be in it, or its handling is skipped (an exec not followed).
    import re

    from bincfi.rewrite import ldso

    rt = (Path(ldso.__file__).parent.parent / "runtime" / "ldso" / "rt.c").read_text()
    numbers = {name: int(nr) for name, nr in re.findall(r"\b(SYS_\w+) = (\d+)", rt)}
    block = rt[rt.index("#define FOLLOWED_WORD") : rt.index("HID const u64 rt_followed")]
    followed = {numbers[name] for name in re.findall(r"FOLLOWED_BIT\((SYS_\w+), w\)", block)}
    assert followed | {15} == set(ldso.FOLLOWED)  # 15, rt_sigreturn: rt.s's own path
    assert max(followed) < 384  # rt.s checks the number against 6 words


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


NSS_MODULE = """
    .text
    .globl {name}
    .type {name},@function
{name}:
    ret
    .size {name},.-{name}
"""


@pytest.mark.parametrize("files_is_a_stub", [True, False], ids=["glibc-2.34-and-later", "before-2.34"])
def test_default_manifest_reads_nsswitch(tmp_path, assemble, files_is_a_stub):
    """docs/cases.md DEP-1, DEP-3: libnss_files and libnss_dns are listed only where they are
    real modules (before glibc 2.34), not the stubs later versions ship."""
    import shutil

    from bincfi import deploy

    libs = tmp_path / "lib"
    libs.mkdir()
    for name in ("libgcc_s.so.1", "libnss_systemd.so.2", "libnss_ldap.so.2"):
        (libs / name).write_bytes(b"")
    files = "unrelated_function" if files_is_a_stub else "_nss_files_getpwnam_r"
    shutil.copy(assemble(NSS_MODULE.format(name=files)), libs / "libnss_files.so.2")
    shutil.copy(assemble(NSS_MODULE.format(name="_nss_dns_gethostbyname4_r")), libs / "libnss_dns.so.2")
    conf = tmp_path / "nsswitch.conf"
    conf.write_text(
        "# comment: passwd: nis\n"
        "passwd:   files systemd\n"
        "hosts:    files [NOTFOUND=return] dns ldap mdns4_minimal\n"
        "netgroup: nis\n"
    )
    got = deploy.default_manifest(conf, [libs])
    # nis and mdns4_minimal are not installed here.
    expected = ["libgcc_s.so.1", "libnss_dns.so.2", "libnss_ldap.so.2", "libnss_systemd.so.2"]
    if not files_is_a_stub:
        expected.insert(2, "libnss_files.so.2")
    assert got == [libs / n for n in expected]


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
    # DEP-6: every plugin BFD would load from its directories, LLVMgold included
    binutils = set(deploy.read_manifest("binutils"))
    for d in ("/usr/lib/bfd-plugins", "/usr/lib64/bfd-plugins", "/usr/lib/x86_64-linux-gnu/bfd-plugins"):
        assert {p for p in Path(d).glob("*.so") if p.is_file()} <= binutils, d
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


def test_prewarm_modules_needed_by_soname_of_a_sibling(tmp_path):
    """DEP-4: a plugin that needs its sibling by soname alone (no path, no RUNPATH) is
    satisfied by the sibling when the manifest has it, as the loader satisfies it from the
    already loaded object; without the sibling it is still reported as not found."""
    from bincfi import deploy

    (tmp_path / "pkg" / "test").mkdir(parents=True)
    (tmp_path / "s.c").write_text("int sib(void) { return 1; }\n")
    (tmp_path / "p.c").write_text("int sib(void); int plug(void) { return sib() + 1; }\n")
    sib, plug = tmp_path / "pkg" / "_sib.so", tmp_path / "pkg" / "test" / "_plug.so"
    subprocess.run(["gcc", "-shared", "-fPIC", "-o", sib, tmp_path / "s.c", "-Wl,-soname,_sib.so"], check=True)
    subprocess.run(["gcc", "-shared", "-fPIC", "-o", plug, tmp_path / "p.c", sib], check=True)
    assert ElfImage.from_path(plug).needed[0] == "_sib.so"
    got = deploy.prewarm_modules([], [sib, plug])
    assert ("_sib.so", None) not in got and {n for n, _ in got} >= {"_sib.so", "_plug.so"}, got
    assert ("_sib.so", None) in deploy.prewarm_modules([], [plug])


def test_rewrite_memory():
    """The estimate stays above what rewrites were measured to use (deploy.REWRITE_BASE)."""
    from bincfi import deploy

    libc = deploy.rewrite_memory(system_lib("libc.so.6"))
    assert 0.48e9 < libc < 1.2e9, libc
    assert deploy.rewrite_memory(Path("/nonexistent")) == deploy.REWRITE_MEMORY


def test_put_parallel_memory_budget(monkeypatch, tmp_path):
    """Rewrites run in processes of their own, as many at once as fit the memory budget: one
    too large for it runs alone; a process that dies (the OOM killer) fails only its module."""
    from bincfi import deploy

    sizes = {"big": 100, "s1": 40, "s2": 40, "s3": 40, "dies": 10}

    def fake_put(root, path, options):
        if path.name == "dies":
            os.kill(os.getpid(), 9)
        t0 = time.monotonic()
        time.sleep(0.4)
        return path, 0.0, f"{t0} {time.monotonic()} {Path('/proc/self/oom_score_adj').read_text().strip()}"

    monkeypatch.setattr(deploy, "rewrite_memory", lambda p: sizes[p.name])
    monkeypatch.setattr(deploy, "_put", fake_put)
    work = [[deploy.PrewarmEntry(n, tmp_path / n, "rewritten")] for n in sizes]
    done = {}
    deploy._put_parallel(tmp_path, work, {}, 4, lambda g, r: done.setdefault(g[0].name, r), budget=100)
    assert done["dies"][0] is None and done["dies"][2] == "killed by signal 9 (out of memory?)", done
    spans = {n: tuple(map(float, r[2].split()[:2])) for n, r in done.items() if n != "dies"}
    assert {r[2].split()[2] for n, r in done.items() if n != "dies"} == {"1000"}

    def overlap(a, b):
        return spans[a][0] < spans[b][1] and spans[b][0] < spans[a][1]

    assert not any(overlap("big", n) for n in ("s1", "s2", "s3")), spans
    smalls = [("s1", "s2"), ("s1", "s3"), ("s2", "s3")]
    assert any(overlap(a, b) for a, b in smalls) and not all(overlap(a, b) for a, b in smalls), spans


def test_prewarm(prog_with_lib, cfi_runtime, tmp_path):
    from bincfi import deploy

    root = tmp_path / "store"
    libc = system_lib("libc.so.6")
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
    argv = ["prewarm", str(prog_with_lib["uses_lib"]), "--store", str(root), "--no-default-manifest", "--no-discover", "-j", "1"]
    assert main(argv) == 0
    out = capsys.readouterr().out
    assert "rewritten" in out and "3 modules: 2 rewritten, 1 cached" in out
    assert main(argv + ["-q"]) == 0
    assert capsys.readouterr().out.startswith("3 modules: 3 cached")
    assert main(["prewarm", str(prog_with_lib["uses_gone"]), "--store", str(root), "--no-default-manifest", "--no-discover"]) == 1
    assert "not found   libgone.so" in capsys.readouterr().out
    assert main(["prewarm", str(prog_with_lib["uses_lib"]), "--store", str(root), "--manifest", "nope"]) == 2


def test_program_names_from_path(prog_with_lib, cfi_runtime, tmp_path, monkeypatch, capsys):
    """`prewarm` and `audit` take a program's name, as `run` does: looked up in PATH."""
    root = tmp_path / "store"
    shutil.copytree(cfi_runtime.store, root)  # libc
    bindir = tmp_path / "path-dir"
    bindir.mkdir()
    (bindir / "uses-lib").symlink_to(prog_with_lib["uses_lib"])
    monkeypatch.setenv("PATH", str(bindir))
    monkeypatch.chdir(tmp_path)
    argv = ["--store", str(root), "--no-default-manifest", "--no-discover", "-j", "1"]
    assert main(["prewarm", "uses-lib", *argv, "-n"]) == 0
    out = capsys.readouterr().out
    assert f"to rewrite  {bindir}/uses-lib" in out and "to rewrite  " + str(prog_with_lib["lib"]) in out, out
    assert main(["audit", "uses-lib", "--store", str(root)]) in (0, 1)  # 1: the loader is not installed
    out = capsys.readouterr().out
    assert out.startswith("uses-lib ") and "lib.so " in out, out
    # The JIT opt-in record is keyed by the program's real path: a name finds it too.
    from bincfi import store

    store.write_jit(root, bindir / "uses-lib", ["pcre2"])
    assert main(["audit", "uses-lib", "--store", str(root)]) in (0, 1)
    assert "JIT engines enabled: pcre2 (bincfi jit status uses-lib)" in capsys.readouterr().out
    assert main(["audit", "no-such-program", "--store", str(root)]) == 2
    assert "no-such-program: no such file, nor a program in PATH" in capsys.readouterr().err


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
    assert main([*argv, "--prewarm", "--no-default-manifest", "--no-discover", "-j", "1"]) == 0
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
    if not static_lib("libc.a").exists():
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


HOLE_SOURCE = r"""
    .text
    .globl _start
_start:
    xor %edi, %edi
    lea buf(%rip), %rsi
    mov $1, %edx
    xor %eax, %eax
    syscall                     # read(0, buf, 1): waits until the test closes stdin
    mov $60, %eax
    xor %edi, %edi
    syscall
    .data
buf: .quad 0
"""


def _unmapped_pages(pid: int, path: Path) -> list[int]:
    """Pages inside the span of `path`'s mappings in process `pid` that nothing maps."""
    spans = []
    image = []
    for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
        fields = line.split()
        lo, hi = (int(x, 16) for x in fields[0].split("-"))
        spans.append((lo, hi))
        if len(fields) >= 6 and fields[5] == str(path):
            image.append((lo, hi))
    lo, hi = min(a for a, _ in image), max(b for _, b in image)
    covered = sorted((max(a, lo), min(b, hi)) for a, b in spans if a < hi and lo < b)
    holes, at = [], lo
    for a, b in covered:
        holes += range(at, a, 4096)
        at = max(at, b)
    return holes + list(range(at, hi, 4096))


def test_kernel_mapped_image_holes_are_reserved(assemble, tmp_path):
    """docs/cases.md LDR-9: the kernel leaves the holes between the PT_LOAD segments of an
    image it maps itself (here a static program; also the loader and a directly started
    program) unmapped; the runtime reserves them, as glibc's loader does for libraries, so
    no later mmap lands inside a module's range."""
    original = assemble(HOLE_SOURCE, kind="static-pie", ldflags=("--section-start=.data=0x40000",))
    out = tmp_path / "hole.cfi"
    assert main(["rewrite", str(original), "-o", str(out), "-q"]) == 0
    p = subprocess.Popen([out], stdin=subprocess.PIPE)
    try:
        for _ in range(500):  # until it waits in read(): rt_init has run
            if Path(f"/proc/{p.pid}/stat").read_text().split(") ")[1].startswith("S"):
                break
            time.sleep(0.01)
        assert _unmapped_pages(p.pid, out) == []
    finally:
        p.stdin.close()
        assert p.wait(timeout=10) == 0


PADDED_SOURCE = HOLE_SOURCE + r"""
    .section .pad,"",@progbits  # not loaded: the file ends far past the image
    .fill 0x100000, 1, 0x55
"""


def _table_address_from_header(path: Path) -> tuple[int, int]:
    """(first PT_LOAD's vaddr - offset + e_phoff, vaddr of the PT_LOAD bytes at e_phoff)."""
    data = path.read_bytes()
    phoff, phnum = struct.unpack_from("<Q", data, 32)[0], struct.unpack_from("<H", data, 56)[0]
    loads = [struct.unpack_from("<IIQQQQQQ", data, phoff + i * 56) for i in range(phnum)]
    loads = [ph for ph in loads if ph[0] == 1]
    first = loads[0]
    cover = next(ph for ph in loads if ph[2] <= phoff < ph[2] + ph[5])
    return first[3] - first[2] + phoff, cover[3] + phoff - cover[2]


@pytest.mark.parametrize("source", [HOLE_SOURCE, PADDED_SOURCE], ids=["segment-gap", "file-longer-than-image"])
def test_program_headers_are_found_from_the_elf_header(assemble, tmp_path, source):
    """docs/cases.md LDR-10: the new segments keep the first PT_LOAD's vaddr - offset, so the
    ELF header plus e_phoff is where the moved program header table is in memory, as glibc's
    ld.so assumes for itself (and kernels before 5.18 for AT_PHDR): RHEL and Fedora keep
    ld.so's .symtab, so its file is far longer than its image."""
    original = assemble(source, kind="static-pie", ldflags=("--section-start=.data=0x40000",))
    out = tmp_path / "copy.cfi"
    assert main(["rewrite", str(original), "-o", str(out), "-q"]) == 0
    from_header, actual = _table_address_from_header(out)
    assert from_header == actual
    r = subprocess.run([out], input=b"", capture_output=True, timeout=30)
    assert r.returncode == 0, r


VDSO_IN_HOLE_SOURCE = r"""
#include <stdio.h>
#include <string.h>
#include <time.h>
__asm__(".section .pad,\"\",@progbits\n.fill 0x100000,1,0x55\n.previous");
int main(int argc, char **argv) {
    char line[512], self[512] = "";
    unsigned long lo = ~0UL, hi = 0, vdso = 0;
    FILE *f = fopen("/proc/self/maps", "r");
    while (f && fgets(line, sizeof line, f)) {
        unsigned long a, b;
        char path[400] = "";
        if (sscanf(line, "%lx-%lx %*s %*s %*s %*s %399s", &a, &b, path) < 2) continue;
        if (!*self && *path == '/') strcpy(self, path);
        if (*self && !strcmp(path, self)) { if (a < lo) lo = a; if (b > hi) hi = b; }
        if (!strcmp(path, "[vdso]")) vdso = a;
    }
    struct timespec ts;
    long n = 0;
    for (int i = 0; i < 1000; i++) n += clock_gettime(CLOCK_MONOTONIC, &ts) == 0;
    printf("%ld %s\n", n, lo < vdso && vdso < hi ? "inside" : "outside");
    return 0;
}
"""


def test_vdso_in_a_hole_of_a_static_program(tmp_path):
    """docs/cases.md LDR-11: the kernel maps the vDSO after the image of a static-pie, top
    down, so it can land in a gap of the image (here: the new segments placed past the end
    of a long file). Calls to it must reach the dispatcher, not fail the module's own table."""
    if not static_lib("libc.a").exists() or not gcc_builds("-static-pie"):
        pytest.skip("needs libc.a (libc6-dev) and gcc -static-pie (GCC 8 and later)")
    (tmp_path / "v.c").write_text(VDSO_IN_HOLE_SOURCE)
    # -fPIE: RHEL's gcc does not build PIE code by default
    subprocess.run(["gcc", "-static-pie", "-fPIE", "-O2", "-o", tmp_path / "v", tmp_path / "v.c"], check=True)
    out = tmp_path / "v.cfi"
    assert main(["rewrite", str(tmp_path / "v"), "-o", str(out), "-q"]) == 0
    inside = 0
    for _ in range(20):  # where the vDSO goes depends on ASLR: about one run in three here
        r = subprocess.run([out], capture_output=True, timeout=30)
        assert r.returncode == 0 and r.stdout.split()[0] == b"1000", r
        inside += r.stdout.split()[1] == b"inside"
        if inside >= 2:
            break
    if not inside:
        pytest.skip("the vDSO never landed inside the image: the case was not exercised")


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

    if not static_lib("libc.a").exists() or not gcc_builds(link):
        pytest.skip(f"needs libc.a (libc6-dev) and gcc {link} (-static-pie: GCC 8 and later)")
    (tmp_path / "st.c").write_text(STATIC_RT_SOURCE)
    prog, out = tmp_path / "st", tmp_path / "st.cfi"
    pie = ["-fPIE"] if link == "-static-pie" else []  # RHEL's gcc does not build PIE code by default
    subprocess.run(["gcc", link, *pie, "-O2", "-o", prog, tmp_path / "st.c", "-pthread"], check=True)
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
    """docs/cases.md LDR-4, LDR-15: `bincfi run` with a static program runs its store copy, or
    applies the mode, on every glibc (the system's ld.so crashes on one before 2.34)."""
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


def test_loader_gives_a_static_program_its_arguments(cfi_runtime, tmp_path):
    """docs/cases.md LDR-15: the binCFI loader runs a static program's copy with the
    program's arguments, its environment and, with --argv0, that argv[0]; ld.so's own
    arguments do not reach it."""
    if not static_lib("libc.a").exists():
        pytest.skip("needs libc.a (libc6-dev)")
    src = tmp_path / "args.c"
    src.write_text('#include <stdio.h>\n#include <stdlib.h>\nint main(int c, char **v) {\n'
                   '  for (int i = 0; i < c; i++) printf("[%s]", v[i]);\n'
                   '  printf(" %s\\n", getenv("ARGS_TEST") ? getenv("ARGS_TEST") : "-"); return 0; }\n')
    prog = tmp_path / "args"
    subprocess.run(["gcc", "-static", "-O2", "-o", prog, src], check=True)
    cfi_runtime.put(prog)
    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny", ARGS_TEST="kept")
    r = cfi_runtime.run([prog, "a", "b c", ""], env=env)
    assert (r.returncode, r.stdout, r.stderr) == (0, f"[{prog}][a][b c][] kept\n".encode(), b""), r
    r = cfi_runtime.run(["--argv0", "name", prog, "x"], env=env)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"[name][x] kept\n", b""), r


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
    shutil.copy(system_prog("false"), dest)  # stands in for a loader made from another build
    r = _bincfi("install-loader", "--if-stale", "--source", system_prog("true"), "--dest", dest)
    assert r.returncode == 0 and b"installed" in r.stdout, r
    assert deploy.loader_is_current(dest, system_prog("true"))
    before = dest.read_bytes()
    r = _bincfi("install-loader", "--if-stale", "--source", system_prog("true"), "--dest", dest)
    assert r.returncode == 0 and b"is current" in r.stdout, r
    assert dest.read_bytes() == before
    shutil.copy(system_prog("true"), dest)  # the right build, not rewritten
    assert not deploy.loader_is_current(dest, system_prog("true"))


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
    assert deploy.untrusted_paths(system_prog("ls")) == []
    assert deploy.untrusted_paths(tmp_path)
    dest = tmp_path / "ld"
    shutil.copy(system_prog("true"), dest)
    hook = tmp_path / "hook"
    r = _bincfi("install-loader", "--if-stale", "--apt-hook", "--apt-hook-file", hook, "--source", system_prog("true"), "--dest", dest)
    assert r.returncode == 2 and b"not root's" in r.stderr, r
    assert not hook.exists()


def test_jit_commands(built, tmp_path, capsys):
    """`bincfi jit enable/disable/status`: a record keyed by the program's path, and the
    word in its store copy's header (rewrite/jit.py, store.py)."""
    from bincfi.rewrite.emit import HEADER_JIT_ENGINES
    from bincfi.rewrite.sites import RewrittenModule

    root, prog = tmp_path / "store", built["prog"]
    bid = ElfImage.from_path(prog).build_id

    def word() -> int:
        return RewrittenModule.from_path(store.path_for(root, bid)).header_u32(HEADER_JIT_ENGINES)

    # It loads no engine: one must be named.
    assert main(["jit", "enable", str(prog), "--store", str(root)]) == 2
    assert "loads no JIT engine" in capsys.readouterr().err
    assert main(["jit", "enable", str(prog), "bogus", "--store", str(root)]) == 2
    assert "no JIT engine 'bogus'" in capsys.readouterr().err
    assert main(["jit", "enable", str(built["lib"]), "pcre2", "--store", str(root)]) == 2
    assert "not a dynamically linked program" in capsys.readouterr().err
    assert store.jit_records(root) == {}

    # Recorded before the copy exists; `put` applies it.
    assert main(["jit", "enable", str(prog), "pcre2", "--store", str(root)]) == 0
    assert "none yet" in capsys.readouterr().out
    assert store.read_jit(root, prog) == ["pcre2"]
    assert main(["store", "put", str(prog), "--store", str(root)]) == 0
    assert word() == 1

    # Changed with a copy: patched in place (by rename).
    assert main(["jit", "enable", str(prog), "cpython-perf", "--store", str(root)]) == 0
    assert "updated" in capsys.readouterr().out
    assert word() == 3
    assert main(["jit", "status", "--store", str(root)]) == 0
    assert capsys.readouterr().out == f"{os.path.realpath(prog)}: cpython-perf, pcre2 (store copy enabled)\n"

    # Another path to the same file shares the copy: its rewrite keeps the opt-in.
    twin = tmp_path / "twin"
    shutil.copy(prog, twin)
    assert main(["store", "put", str(twin), "--force", "--store", str(root)]) == 0
    assert word() == 3

    # A copy made outside the store carries it too; another program's does not.
    out = tmp_path / "prog.cfi"
    assert main(["rewrite", str(prog), "-o", str(out), "--loader", "/tmp/ld", "--store", str(root)]) in (0, 1)
    assert "JIT engines enabled" in capsys.readouterr().out
    assert RewrittenModule.from_path(out).header_u32(HEADER_JIT_ENGINES) == 3
    other = tmp_path / "other.c"
    other.write_text("int main(void) { return 0; }\n")
    subprocess.run(["gcc", "-o", tmp_path / "other", other], check=True)
    assert main(["rewrite", str(tmp_path / "other"), "-o", str(out), "--loader", "/tmp/ld", "--store", str(root)]) in (0, 1)
    assert RewrittenModule.from_path(out).header_u32(HEADER_JIT_ENGINES) == 0

    assert main(["jit", "disable", str(prog), "pcre2", "--store", str(root)]) == 0
    assert word() == 2
    assert main(["jit", "disable", str(prog), "--store", str(root)]) == 0
    assert word() == 0 and store.jit_records(root) == {}


def test_jit_notes(built, tmp_path):
    """Programs known to need an engine get a note until they are opted in."""
    root = tmp_path / "store"
    haproxy = tmp_path / "haproxy"
    shutil.copy(built["prog"], haproxy)
    (note,) = deploy.jit_notes([haproxy, built["prog"]], root)
    assert note.startswith(f"note: {haproxy} uses the pcre2 JIT engine; unless `bincfi jit enable {haproxy}`")
    store.write_jit(root, haproxy, ["pcre2"])
    assert deploy.jit_notes([haproxy], root) == []

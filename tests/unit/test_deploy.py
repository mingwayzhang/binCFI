"""M3 pieces outside the loader: the store, the ld.so runtime build, IFUNC exports, the CLI."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from bincfi import store
from bincfi.cli import main
from bincfi.elf import ElfImage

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
    assert store.path_for(tmp_path, "44900829b3") == tmp_path / "f3" / "44" / "900829b3"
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
    hooks = ldso.syscall_hooks(analyze(image))
    assert set(hooks.values()) == set(ldso.HOOKED.values())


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
    assert main(["rewrite", str(built["prog"]), "-o", str(out), "-q", "--keep-interp"]) == 0
    assert _interp(out) == _interp(built["prog"])
    assert main(["rewrite", str(built["prog"]), "-o", str(out), "-q", "--loader", "/x/ld"]) == 0
    assert _interp(out) == "/x/ld"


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


def test_sites_and_override_commands(built, tmp_path, capsys):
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
    assert subprocess.run([copy], capture_output=True, check=False).stdout == b"hi\n"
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
    assert main(["rewrite", str(prog), "-o", str(out), "--keep-interp", "--relax", hex(site), "-q"]) == 0
    assert RewrittenModule.from_path(out).site(site).relaxed

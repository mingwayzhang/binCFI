# SPDX-License-Identifier: BSD-2-Clause
"""Proactive prewarm (docs/cases.md DEP-7): what discovery finds a program may load with
dlopen or start with exec, beyond its dependency list and the manifests."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from bincfi import deploy, discover
from bincfi.cli import main
from tests.system import system_lib


def _cc(out: Path, source: str, *flags: str) -> Path:
    src = out.with_suffix(".c")
    src.write_text(source)
    subprocess.run(["gcc", "-O0", "-o", out, src, *flags], check=True)
    return out


def _lib(out: Path, *strings: str, flags: tuple[str, ...] = ()) -> Path:
    """A shared library whose read-only data holds `strings`."""
    items = ", ".join('"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"' for s in strings) or '""'
    return _cc(out, f"__attribute__((used)) const char *const names[] = {{{items}}};\nint f(void) {{ return 1; }}\n",
               "-shared", "-fPIC", *flags)


@pytest.fixture
def tree(tmp_path) -> dict[str, Path]:
    """prefix/lib/libmain.so names, by each source: a library by name (next to it), a pattern,
    a plugin directory (a library and a program in it), a program and a script by absolute
    path, a directory relative to its install prefix, and a private RUNPATH directory; plus
    names that must find nothing."""
    pre = tmp_path / "prefix"
    lib, plugins, private, rel, bindir = pre / "lib", pre / "lib" / "plugins", pre / "private", pre / "lib" / "relplug", pre / "bin"
    for d in (lib, plugins, private, rel, bindir):
        d.mkdir(parents=True)
    t = {
        "byname": _lib(lib / "libbyname.so"),
        "pat": _lib(lib / "libpat_x.so"),
        "plugin": _lib(plugins / "plug1.so", str(lib / "libdeep.so")),  # names a library found only through it
        "deep": _lib(lib / "libdeep.so"),
        "helper": _cc(bindir / "helper", "int main(void) { return 0; }\n"),
        "relplug": _lib(rel / "r.so"),
        "priv": _lib(private / "libpriv.so"),
        "nobid": _lib(plugins / "nobid.so", flags=("-Wl,--build-id=none",)),
    }
    shutil.copy(t["helper"], plugins / "phelper")
    script = bindir / "run.sh"
    script.write_text("#!/bin/sh\necho hi\n")
    script.chmod(0o755)
    t["script"] = script
    t["main"] = _lib(
        lib / "libmain.so",
        "libbyname.so", "libpat_%s.so", str(plugins), str(t["helper"]), str(script), "lib/relplug",
        # nothing: a missing library, OpenSSL's every-library pattern, a system directory, /proc
        "libnothere.so", "lib%s.so", "/usr/lib/x86_64-linux-gnu", "/proc/self/exe", "/usr/bin",
        flags=(f"-Wl,-rpath,{private}",),
    )
    return t


def test_module_candidates(tree):
    """Named (given to prewarm), a module's private RUNPATH directory is a plugin directory;
    otherwise only the names it holds are looked up there."""
    got = {os.path.realpath(p): why for p, why in discover.module_candidates(tree["main"], named=True)}
    want = {k: tree[k] for k in ("byname", "pat", "plugin", "nobid", "helper", "relplug", "priv")}
    for k, p in want.items():
        assert os.path.realpath(p) in got, (k, got)
    plugins = tree["plugin"].parent
    assert got[os.path.realpath(plugins / "phelper")] == f'"{plugins}" in libmain.so'
    assert got[os.path.realpath(tree["pat"])] == '"libpat_%s.so" in libmain.so'
    assert got[os.path.realpath(tree["priv"])].startswith("RUNPATH ")
    assert got[os.path.realpath(tree["helper"])] == f'"{tree["helper"]}" in libmain.so'
    sh = os.path.realpath("/bin/sh")
    assert sh in got  # the script's interpreter
    assert os.path.realpath(tree["deep"]) not in got  # named only by the plugin: found when it is scanned
    extra = set(got) - {os.path.realpath(p) for p in want.values()} - {sh, os.path.realpath(plugins / "phelper")}
    assert not extra, extra  # nothing from the names that must find nothing
    unnamed = {os.path.realpath(p) for p, _ in discover.module_candidates(tree["main"])}
    assert unnamed == set(got) - {os.path.realpath(tree["priv"])}


def test_prewarm_modules_discovers_transitively(tree):
    found: dict[str, str] = {}
    mods = deploy.prewarm_modules([tree["main"]], discover=True, found=found)
    paths = {os.path.realpath(p) for _, p in mods if p is not None}
    deep = os.path.realpath(tree["deep"])
    assert deep in paths and found[deep] == f'"{tree["deep"]}" in plug1.so'
    assert os.path.realpath(tree["main"]) not in found  # given, not found
    plain = deploy.prewarm_modules([tree["main"]])
    assert deep not in {os.path.realpath(p) for _, p in plain if p is not None}


def test_auto_manifests():
    triggers = deploy.manifest_triggers()
    assert set(triggers) == {"perl", "python3", "binutils", "gconv"}
    assert deploy.auto_manifests(["libc.so.6", "libperl.so.5.38", "ls"]) == {"perl": "libperl.so.5.38", "gconv": "libc.so.6"}
    assert deploy.auto_manifests(["python3.12"]) == {"python3": "python3.12"}


def test_siblings_of_a_named_program(tmp_path):
    """A program prewarm is given may run programs next to it by a bare name (tshark's dumpcap):
    taken for named programs only."""
    d = tmp_path / "bin"
    d.mkdir()
    _cc(d / "companion", "int main(void) { return 0; }\n")
    main_prog = _cc(d / "prog", '__attribute__((used)) const char *n = "companion";\nint main(void) { return 0; }\n')
    named = {os.path.realpath(p) for p, _ in discover.module_candidates(main_prog, named=True)}
    assert os.path.realpath(d / "companion") in named
    assert os.path.realpath(d / "companion") not in {os.path.realpath(p) for p, _ in discover.module_candidates(main_prog)}


def test_trace(tmp_path):
    """--trace: every program and library a run's processes load, children included, even a
    library whose name the program computes."""
    lib = _lib(tmp_path / "libcomputed.so")
    prog = _cc(tmp_path / "opener", """#include <dlfcn.h>
#include <stdlib.h>
int main(int argc, char **argv) { return dlopen(getenv("WHICH"), RTLD_NOW) ? 0 : 1; }
""", "-ldl")
    os.environ["WHICH"] = str(lib)
    try:
        rc, seen = discover.trace(["sh", "-c", f"{prog}"])
    finally:
        del os.environ["WHICH"]
    real = {os.path.realpath(p) for p in seen}
    assert rc == 0
    assert {os.path.realpath(lib), os.path.realpath(prog), os.path.realpath("/bin/sh"), os.path.realpath(system_lib("libc.so.6"))} <= real


def test_prewarm_command_discovers(tree, cfi_runtime, tmp_path, capsys):
    """`bincfi prewarm` discovers by default and says why; a module only discovery wanted that
    cannot be rewritten (no build-id) does not fail the command; --no-discover, --exclude and
    --dry-run."""
    root = tmp_path / "store"
    shutil.copytree(cfi_runtime.store, root)  # libc
    base = ["prewarm", str(tree["main"]), "--store", str(root), "--no-default-manifest", "-j", "2"]
    assert main([*base, "-n"]) == 0
    out = capsys.readouterr().out
    assert f"to rewrite  {tree['plugin'].parent}/plug1.so  [\"{tree['plugin'].parent}\" in libmain.so]" in out, out
    assert "no build-id " + str(tree["nobid"]) in out and "to rewrite  " + str(tree["deep"]) in out, out
    assert main([*base, "-n", "--no-discover"]) == 0
    assert "plug1.so" not in capsys.readouterr().out
    assert main([*base, "-n", "--exclude", "*/plugins/*"]) == 0
    out = capsys.readouterr().out
    assert "plug1.so" not in out and "libdeep.so" not in out and "libbyname.so" in out, out
    system = [a for d in ("/usr/*", "/lib/*", "/lib64/*", "/bin/*") for a in ("--exclude", d)]  # rewrite the tree only
    assert main([*base, *system, "--exclude", "*/prefix/bin/*"]) == 0
    out = capsys.readouterr().out
    assert "note: 1 modules discovery found could not be rewritten" in out, out
    assert deploy.store.lookup(root, tree["deep"]) is not None


@pytest.mark.parametrize(
    "module, wants",
    [
        ("/usr/lib/x86_64-linux-gnu/libsasl2.so.2", ["/usr/lib/x86_64-linux-gnu/sasl2/"]),
        ("/usr/bin/gdb", ["/libthread_db.so.1"]),
        ("/usr/lib/x86_64-linux-gnu/libnss3.so", ["/libsoftokn3.so"]),
    ],
)
def test_system_modules(module, wants):
    """What the cases in DEP-7 load, found on this system (when installed)."""
    if not Path(module).exists():
        pytest.skip(f"{module} is not installed")
    got = [str(p) for p, _ in discover.module_candidates(module)]
    for w in wants:
        assert any(w in p for p in got), (w, got)

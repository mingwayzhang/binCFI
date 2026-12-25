# SPDX-License-Identifier: BSD-2-Clause
"""Programs started as execve and execvp start them (docs/cases.md DEP-5): `#!` scripts under
`bincfi run`, `prewarm` and `audit`, and programs named by a relative path."""

from __future__ import annotations

import errno
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from bincfi import deploy
from bincfi.cli import main

ARGV_C = r"""
#include <stdio.h>
int main(int argc, char **argv) {
    for (int i = 0; i < argc; i++) { fputs(argv[i], stdout); putchar(0); }
    return 0;
}
"""


@pytest.fixture(scope="module")
def showargs(tmp_path_factory) -> Path:
    """A program that prints its argv, NUL-separated: the interpreter of the scripts below."""
    d = tmp_path_factory.mktemp("showargs")
    (d / "a.c").write_text(ARGV_C)
    subprocess.run(["gcc", "-O1", "-o", d / "showargs", d / "a.c"], check=True)
    return d / "showargs"


def _script(path: Path, text: bytes, mode: int = 0o755) -> Path:
    path.write_bytes(text)
    path.chmod(mode)
    return path


# First lines, {i} the interpreter: blanks around words, one argument with blanks in it, a NUL,
# no newline at all, an argument cut at 256 bytes, a relative interpreter.
LINES = [
    b"#!{i}\n",
    b"#! {i}  -x  \n",
    b"#!{i}\t-a b\t\n",
    b"#!{i} a\0b\n",
    b"#!{i}",
    b"#!{i} " + b"y" * 300,
    b"#!\t{i}\n",
    b"#!./showargs -r\n",
]


@pytest.mark.parametrize("line", LINES, ids=range(len(LINES)))
def test_scripts_run_as_the_kernel_runs_them(showargs, line):
    """exec_plan gives the interpreter the argv the kernel gives it."""
    d = showargs.parent
    s = _script(d / "s", line.replace(b"{i}", bytes(showargs)))
    args = ["p1", "p 2", ""]
    kernel = subprocess.run([str(s), *args], capture_output=True, check=True, cwd=d).stdout.split(b"\0")[:-1]
    cwd = os.getcwd()
    os.chdir(d)
    try:
        file, argv = deploy.exec_plan(str(s), args)
    finally:
        os.chdir(cwd)
    assert [os.fsencode(a) for a in argv] == kernel
    assert os.path.samefile(d / file, showargs)


def test_nested_interpreters(showargs, tmp_path):
    """An interpreter that is a script itself is followed, as by the kernel; one that names
    itself loops (ELOOP)."""
    inner = _script(tmp_path / "inner", b"#!" + bytes(showargs) + b" -i\n")
    outer = _script(tmp_path / "outer", b"#!" + bytes(inner) + b" -o\n")
    kernel = subprocess.run([outer, "a"], capture_output=True, check=True).stdout.split(b"\0")[:-1]
    file, argv = deploy.exec_plan(str(outer), ["a"])
    assert ([os.fsencode(a) for a in argv], file) == (kernel, str(showargs))
    assert argv == [str(showargs), "-i", str(inner), "-o", str(outer), "a"]
    loop = tmp_path / "loop"
    _script(loop, b"#!" + bytes(loop) + b"\n")
    with pytest.raises(OSError) as e:
        deploy.exec_plan(str(loop), [])
    assert e.value.errno == errno.ELOOP


def test_exec_plan_errors_and_the_shell_fallback(showargs, tmp_path):
    """The kernel's errors (a missing or CRLF interpreter: ENOENT; no execute permission:
    EACCES); a file that is neither ELF nor `#!` runs under /bin/sh, as execvp runs it, but
    only if it may be executed: a data file is refused, as a shell refuses it."""
    cases = {
        "missing": (b"#!/nonexistent/x\n", 0o755, errno.ENOENT, "/nonexistent/x"),
        "crlf": (b"#!" + bytes(showargs) + b"\r\n", 0o755, errno.ENOENT, f"{showargs}\r"),
        "noexec": (b"#!" + bytes(showargs) + b"\n", 0o644, errno.EACCES, None),
        "data": (b"echo hi\n", 0o644, errno.EACCES, None),
    }
    for name, (text, mode, err, filename) in cases.items():
        s = _script(tmp_path / name, text, mode)
        with pytest.raises(OSError) as e:
            deploy.exec_plan(str(s), [])
        assert e.value.errno == err, name
        assert e.value.filename == (filename or str(s)), name
    shell = subprocess.run([deploy.SHELL, "-c", f'"{tmp_path / "data"}"'], capture_output=True, check=False)
    assert shell.returncode == 126, shell  # what a shell does with the data file: not run
    plain = _script(tmp_path / "plain", b"echo hi\n")
    file, argv = deploy.exec_plan(str(plain), ["x"])
    sh = deploy.exec_plan(deploy.SHELL, [])[0]
    assert (file, argv) == (sh, [deploy.SHELL, str(plain), "x"])
    with pytest.raises(FileNotFoundError):
        deploy.exec_plan(str(tmp_path / "absent"), [])


def test_launch_argv(showargs, tmp_path):
    """The loader opens a path it cannot mistake for a library name or an option; argv[0] is
    what the user typed, through --argv0 when it differs."""
    loader, root = Path("/x/ld.so"), tmp_path
    assert deploy.launch(showargs, ["a"], loader, root)[1] == [str(loader), str(showargs), "a"]
    cwd = os.getcwd()
    os.chdir(showargs.parent)
    try:
        assert deploy.launch("./showargs", [], loader, root)[1] == [str(loader), "./showargs"]
        assert deploy.launch(str(showargs), [], loader, root, argv0="sa")[1] == [str(loader), "--argv0", "sa", str(showargs)]
        s = _script(showargs.parent / "rel", b"#!showargs -q\n")
        assert deploy.launch(str(s), ["z"], loader, root)[1] == [str(loader), "--argv0", "showargs", "./showargs", "-q", str(s), "z"]
    finally:
        os.chdir(cwd)


def test_script_programs(showargs, tmp_path):
    """What prewarm and audit take a script for: its interpreter and, for env, env's command."""
    assert deploy.script_programs(showargs) == []
    assert deploy.script_programs(tmp_path / "absent") == []
    s = _script(tmp_path / "s", b"#!" + bytes(showargs) + b" -x\n")
    assert deploy.script_programs(s) == [showargs]
    env, py = Path("/usr/bin/env"), shutil.which("python3")
    if env.exists() and py:
        e = _script(tmp_path / "e", b"#!/usr/bin/env -S python3 -I\n")
        assert deploy.script_programs(e) == [env, Path(py)]
        assert deploy._env_command(["-u", "X", "A=1", "-i", "python3", "-u"]) == "python3"
    names = {name for name, _ in deploy.prewarm_modules([s])}
    assert "showargs" in names and "libc.so.6" in names and "s" not in names


def _bincfi(*argv, env=None, cwd=None) -> subprocess.CompletedProcess:
    code = "import sys; from bincfi.cli import main; sys.exit(main())"
    return subprocess.run([sys.executable, "-c", code, *map(str, argv)], capture_output=True, check=False, env=env, cwd=cwd, timeout=60)


def test_run_scripts_and_relative_programs(cfi_runtime, tmp_path):
    """`bincfi run ./script` runs the script's interpreter protected (it sees the loader in its
    own maps), with the kernel's argv; `bincfi run ./prog` runs a program in the current
    directory (the loader used to get `prog`, a library name to it). Deny mode, so nothing
    runs unprotected."""
    sh = Path(os.path.realpath("/bin/sh"))
    cfi_runtime.put(sh)
    cfi_runtime.put_dependencies(sh)
    _script(tmp_path / "s.sh", b"""#!/bin/sh
echo "args: $0 $*"
while read -r line; do case "$line" in *"$LDR"*) echo protected; break;; esac; done < /proc/$$/maps
""")
    shutil.copy(sh, tmp_path / "mysh")
    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny", LDR=os.path.realpath(cfi_runtime.loader))
    run = ("run", "--loader", cfi_runtime.loader)
    r = _bincfi(*run, "./s.sh", "a", "b c", env=env, cwd=tmp_path)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"args: ./s.sh a b c\nprotected\n", b""), r
    r = _bincfi(*run, "./mysh", "-c", 'echo "$0 ok"', env=env, cwd=tmp_path)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"./mysh ok\n", b""), r
    _script(tmp_path / "bad.sh", b"#!/nonexistent/sh\n")
    r = _bincfi(*run, "./bad.sh", env=env, cwd=tmp_path)
    assert (r.returncode, r.stderr) == (127, b"bincfi: ./bad.sh: /nonexistent/sh: bad interpreter: No such file or directory\n"), r


def test_prewarm_and_audit_a_script(showargs, cfi_runtime, tmp_path, capsys):
    root = tmp_path / "store"
    shutil.copytree(cfi_runtime.store, root)  # libc
    s = _script(tmp_path / "s", b"#!" + bytes(showargs) + b"\n")
    assert main(["prewarm", str(s), "--store", str(root), "--no-default-manifest", "--no-discover", "-j", "1"]) == 0
    out = capsys.readouterr().out
    assert f"script      {s}: run by {showargs}" in out and "rewritten   " + str(showargs) in out, out
    assert main(["audit", str(s), "--store", str(root)]) in (0, 1)  # 1: the loader is not installed
    out = capsys.readouterr().out
    assert out.startswith(f"{s}: a script, run by {showargs}\n") and "showargs" in out and "missing" not in out, out

# SPDX-License-Identifier: BSD-2-Clause
"""The instrumented loader's module check (docs/design.md, "Modules that aren't instrumented"):
store lookups when ld.so opens a module, the GTT kept up to date across dlopen/dlclose, a
warning for each original module when it is mapped (or none, or a stop before its code runs),
and the cases where a store file must not be used.

A rewritten module's original code is not executable, so the first native entry of an
original module into one (plugin c's constructor calling libc, a return into its caller)
faults: in warn and quiet mode the process fails closed after the warning.

Every process here is the binCFI loader running a program (`ld.so.cfi prog args`), with
libc rewritten in the store (the `cfi_runtime` fixture); the host program and plugins a and
b are put in the store too, plugin c never is.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path

import pytest
from tests.system import CF_PROTECTION, DL_LIBS, GLIBC_COMPANIONS, LIBC, system_lib

from bincfi import store
from bincfi.rewrite.rewriter import rewrite
from tests.conftest import SYSTEM_LOADER

HOST = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>

static volatile int offset = 4; /* past plugin_fn's endbr64, computed at run time */

static void *load(const char *path) {
    void *h = dlopen(path, RTLD_NOW);
    if (!h) printf("dlopen: %s\n", dlerror());
    return h;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) return 2;
    if (!strcmp(argv[1], "reload")) {          /* dlopen, call, dlclose each argument in turn */
        for (int i = 2; i < argc; i++) {
            void *h = load(argv[i]);
            if (!h) return 1;
            int (*f)(int) = (int (*)(int))dlsym(h, "plugin_fn");
            printf("%s: %d\n", strrchr(argv[i], '/') + 1, f(i));
            dlclose(h);
        }
        return 0;
    }
    if (!strcmp(argv[1], "body")) {            /* call into a plugin function's body */
        void *h = load(argv[2]);
        if (!h) return 1;
        int (*f)(int) = (int (*)(int))((char *)dlsym(h, "plugin_fn") + offset);
        printf("body: %d\n", f(4));
        return 0;
    }
    if (!strcmp(argv[1], "pw")) {              /* NSS: a miss in "files" dlopens the next service */
        struct passwd *p = getpwnam(argv[2]);
        printf("%s\n", p ? p->pw_name : "none");
        return 0;
    }
    return 2;
}
"""

PLUGIN = r"""
#include <string.h>
#include <unistd.h>

static void say(const char *s) { ssize_t n = write(1, s, strlen(s)); (void)n; }
__attribute__((constructor)) static void ctor(void) { say("plugin " NAME " loaded\n"); }
__attribute__((noinline)) static int helper(int x) { return x * MUL; }
__attribute__((noinline, used)) static int plugin_body(int x) { return helper(x) + 1; }

/* plugin_fn starts with a 4-byte endbr64 whatever the compiler (GCC 7 emits none: docs/cases.md
 * TC-4): the host's "body" call goes to plugin_fn+4. */
__asm__(
    "    .text\n"
    "    .globl plugin_fn\n"
    "    .type plugin_fn, @function\n"
    "plugin_fn:\n"
    "    .cfi_startproc\n"
    "    .byte 0xf3, 0x0f, 0x1e, 0xfa\n"  /* endbr64 */
    "    jmp plugin_body\n"
    "    .cfi_endproc\n"
    "    .size plugin_fn, .-plugin_fn\n");
"""

FLAGS = ["-O2", *CF_PROTECTION, "-fno-stack-protector"]
WARN_ORIGINAL = re.compile(rb"^binCFI: WARNING: not instrumented, CFI not enforced: (.*)$", re.M)


class Programs:
    def __init__(self, d: Path):
        self.dir = d
        self.host = d / "host"
        self.plugins = {n: d / f"libplug_{n}.so" for n in "abc"}

    def __getattr__(self, name: str) -> Path:
        if name in ("a", "b", "c"):
            return self.plugins[name]
        raise AttributeError(name)


@pytest.fixture(scope="module")
def progs(tmp_path_factory: pytest.TempPathFactory, cfi_runtime) -> Programs:
    if shutil.which("gcc") is None:
        pytest.skip("gcc not installed")
    d = tmp_path_factory.mktemp("modcheck")
    (d / "host.c").write_text(HOST)
    (d / "plugin.c").write_text(PLUGIN)
    p = Programs(d)
    subprocess.run(["gcc", *FLAGS, "-fPIE", "-pie", "-o", p.host, d / "host.c", *DL_LIBS], check=True)
    for i, (name, path) in enumerate(p.plugins.items()):
        subprocess.run(
            ["gcc", *FLAGS, "-fPIC", "-shared", f'-DNAME="{name}"', f"-DMUL={i + 2}", "-o", path, d / "plugin.c"], check=True
        )
    for path in (p.host, p.a, p.b):
        cfi_runtime.put(path)
    return p


def original(*argv, env=None) -> subprocess.CompletedProcess:
    return subprocess.run([str(a) for a in argv], capture_output=True, timeout=60, check=False, env=env)


def warned(stderr: bytes) -> list[bytes]:
    return WARN_ORIGINAL.findall(stderr)


def faulted(r: subprocess.CompletedProcess) -> bool:
    return r.returncode == -signal.SIGSEGV


def test_dlopen_dlclose_rewritten_plugins(progs, cfi_runtime):
    """a, a again, then b: each dlclose removes the module from the GTT, and the next module
    (often mapped at the same address) is looked up through its own tables."""
    argv = [progs.host, "reload", progs.a, progs.a, progs.b]
    before = original(*argv)
    after = cfi_runtime.run(argv)
    assert before.returncode == 0 and b"libplug_b.so: 13" in before.stdout, before
    assert (after.returncode, after.stdout, after.stderr) == (0, before.stdout, b""), after


def test_original_plugin_is_reported_then_faults(progs, cfi_runtime):
    after = cfi_runtime.run([progs.host, "reload", progs.a, progs.c])
    assert faulted(after), after
    assert after.stdout == original(progs.host, "reload", progs.a).stdout  # not "plugin c loaded"
    assert warned(after.stderr) == [str(progs.c).encode()], after.stderr


def test_quiet_mode_says_nothing(progs, cfi_runtime):
    after = cfi_runtime.run([progs.host, "reload", progs.c], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="quiet"))
    assert faulted(after) and after.stderr == b"", after


def test_deny_stops_before_the_constructor(progs, cfi_runtime):
    after = cfi_runtime.run([progs.host, "reload", progs.a, progs.c], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert after.returncode == 127, after
    assert b"plugin a loaded" in after.stdout
    assert b"plugin c loaded" not in after.stdout
    assert after.stderr == f"binCFI: denied: not instrumented: {progs.c}\n".encode()


def test_deny_allows_a_fully_instrumented_process(progs, cfi_runtime):
    after = cfi_runtime.run([progs.host, "reload", progs.a, progs.b], env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert (after.returncode, after.stderr) == (0, b""), after


def test_log_file(progs, cfi_runtime, tmp_path):
    log = tmp_path / "bincfi.log"
    after = cfi_runtime.run([progs.host, "reload", progs.c], env=cfi_runtime.env(BINCFI_LOG=str(log)))
    assert faulted(after) and after.stderr == b"", after
    assert re.findall(rb"^binCFI: WARNING: not instrumented, CFI not enforced: (.*) \(pid \d+\)$", log.read_bytes(), re.M) == [str(progs.c).encode()]


WARN_C = "WARNING: not instrumented, CFI not enforced: {}"


def test_messages_stay_off_a_pipe(progs, cfi_runtime, fake_syslog):
    """By default (BINCFI_LOG unset) a warning goes to stderr only when it is a terminal: a
    pipe there may be a protocol the program's parent reads (docs/cases.md LDR-29). It goes
    to syslog instead, as `<12>binCFI[pid]: ...` (user.warning). A message that ends the
    process goes to stderr as well (user.err)."""
    env = cfi_runtime.env(BINCFI_LOG="", BINCFI_SYSLOG=str(fake_syslog.path))
    after = cfi_runtime.run([progs.host, "reload", progs.c], env=env)
    assert faulted(after) and after.stderr == b"", after
    [msg] = fake_syslog.messages()
    assert re.fullmatch(rb"<12>binCFI\[\d+\]: " + re.escape(WARN_C.format(progs.c).encode()), msg), msg
    after = cfi_runtime.run([progs.host, "reload", progs.c], env={**env, "BINCFI_UNINSTRUMENTED": "deny"})
    denied = f"denied: not instrumented: {progs.c}"
    assert (after.returncode, after.stderr) == (127, f"binCFI: {denied}\n".encode()), after
    assert [re.sub(rb"\[\d+\]", b"[]", m) for m in fake_syslog.messages()] == [f"<11>binCFI[]: {denied}".encode()]
    # BINCFI_LOG=syslog: syslog, whatever fd 2 is. No syslog: dropped, the pipe still clean.
    after = cfi_runtime.run([progs.host, "reload", progs.c], env={**env, "BINCFI_LOG": "syslog"})
    assert after.stderr == b"" and len(fake_syslog.messages()) == 1, after
    after = cfi_runtime.run([progs.host, "reload", progs.c], env={**env, "BINCFI_SYSLOG": str(fake_syslog.dir / "none")})
    assert faulted(after) and after.stderr == b"", after


def test_messages_on_a_terminal(progs, cfi_runtime, fake_syslog):
    """On a terminal the warning is for the user, and syslog gets nothing."""
    import pty

    leader, follower = pty.openpty()
    try:
        env = cfi_runtime.env(BINCFI_LOG="", BINCFI_SYSLOG=str(fake_syslog.path))
        argv = [cfi_runtime.loader, progs.host, "reload", progs.c]
        after = subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=follower, timeout=60, check=False)
        os.set_blocking(leader, False)
        seen = os.read(leader, 65536)
    finally:
        os.close(follower)
        os.close(leader)
    assert faulted(after), after
    assert f"binCFI: {WARN_C.format(progs.c)}".encode() in seen, seen
    assert fake_syslog.messages() == []


def test_messages_to_a_stream_syslog(progs, cfi_runtime):
    """Some syslog daemons listen on a stream socket: one NUL-terminated message per
    connection, as syslog(3) sends."""
    from tests.conftest import FakeSyslog

    log = FakeSyslog(stream=True)
    try:
        after = cfi_runtime.run([progs.host, "reload", progs.c], env=cfi_runtime.env(BINCFI_LOG="syslog", BINCFI_SYSLOG=str(log.path)))
        assert faulted(after) and after.stderr == b"", after
        [msg] = log.messages()
    finally:
        log.close()
    assert msg.startswith(b"<12>binCFI[") and msg.endswith(WARN_C.format(progs.c).encode()), msg


@pytest.mark.parametrize("stream", [False, True], ids=["datagram", "stream"])
def test_messages_to_a_syslog_that_is_not_reading(progs, cfi_runtime, stream):
    """A syslog daemon that stops reading (its datagram queue or listen backlog full) costs
    the message, never a hang: the runtime writes messages in vfork children and under ld.so's
    load lock (docs/cases.md LDR-29). A blocking send would wait here until the timeout."""
    import socket

    from tests.conftest import FakeSyslog

    log = FakeSyslog(stream=stream)
    fillers = []
    try:
        # Fill the daemon's datagram queue or listen backlog. A sender's own buffer can fill
        # first, so it is full only when a fresh socket cannot send or connect at all.
        for _ in range(4096):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM)
            s.setblocking(False)
            fillers.append(s)
            sent = 0
            try:
                if stream:
                    s.connect(str(log.path))
                else:
                    while True:
                        s.sendto(b"x", str(log.path))
                        sent += 1
            except BlockingIOError:
                if stream or sent == 0:
                    break
        else:
            pytest.fail("the fake syslog's queue never filled")
        env = cfi_runtime.env(BINCFI_LOG="syslog", BINCFI_SYSLOG=str(log.path))
        after = cfi_runtime.run([progs.host, "reload", progs.c], env=env, timeout=20)
        assert faulted(after) and after.stderr == b"", after
    finally:
        for s in fillers:
            s.close()
        log.close()


def test_call_into_a_plugin_body_is_stopped(progs, cfi_runtime):
    """The target is in a module that was dlopen'ed: the loader registered it in the GTT."""
    before = original(progs.host, "body", progs.a)
    assert (before.returncode, before.stdout) == (0, b"plugin a loaded\nbody: 9\n"), before
    after = cfi_runtime.run([progs.host, "body", progs.a])
    assert after.returncode == -signal.SIGABRT, after
    assert after.stderr.startswith(b"binCFI: CFI violation: icall at 0x"), after.stderr
    assert b"body:" not in after.stdout


def test_ld_preload(progs, cfi_runtime):
    after = cfi_runtime.run([progs.host, "reload", progs.b], env=cfi_runtime.env(LD_PRELOAD=str(progs.a)))
    assert after.returncode == 0 and after.stdout.startswith(b"plugin a loaded\n"), after
    assert warned(after.stderr) == [], after.stderr
    after = cfi_runtime.run([progs.host, "reload", progs.b], env=cfi_runtime.env(LD_PRELOAD=str(progs.c)))
    assert faulted(after) and after.stdout == b"", after  # c's constructor, before main
    assert warned(after.stderr) == [str(progs.c).encode()], after.stderr


@pytest.fixture
def own_store(progs, cfi_runtime, tmp_path):
    """A store of this test's own (libc and its companions, host, a, b copied from the shared
    one), to damage."""
    from tests.conftest import SYSTEM_LIBC, CfiRuntime

    rt = CfiRuntime(cfi_runtime.loader, tmp_path / "store", cfi_runtime.short_loader)
    for orig in (SYSTEM_LIBC, *GLIBC_COMPANIONS, progs.host, progs.a, progs.b):
        src = store.lookup(cfi_runtime.store, orig)
        dst = store.path_for(rt.store, _bid(orig))
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return rt


def _bid(path: Path) -> str:
    from bincfi.elf import ElfImage

    return ElfImage.from_path(path).build_id


def test_nss_module_loaded_by_dlopen_is_reported(progs, own_store):
    """In a store without NSS modules (the session store may have them: tests/e2e)."""
    nss = system_lib("libnss_systemd.so.2")
    conf = Path("/etc/nsswitch.conf")
    if not nss.exists() or not conf.exists() or not re.search(r"^passwd:.*\bsystemd\b", conf.read_text(), re.M):
        pytest.skip("needs passwd: ... systemd in /etc/nsswitch.conf")
    after = own_store.run([progs.host, "pw", "bincfi-no-such-user"])
    assert faulted(after), after
    # The first NSS module loaded is reported: before glibc 2.34, libnss_files (DEP-3).
    assert any(re.search(rb"/libnss_\w+\.so\.2$", w) for w in warned(after.stderr)), after.stderr


def test_stale_store_file_is_not_used(progs, own_store):
    """A store file whose binCFI header names another build-id (here: b's copy at a's name)."""
    a_copy = store.path_for(own_store.store, _bid(progs.a))
    shutil.copy2(store.path_for(own_store.store, _bid(progs.b)), a_copy)
    after = own_store.run([progs.host, "reload", progs.a])
    assert faulted(after) and b"plugin a loaded" not in after.stdout, after
    assert f"binCFI: WARNING: stale store file ignored (build-id differs): {a_copy}\n".encode() in after.stderr
    assert warned(after.stderr) == [str(progs.a).encode()]


@pytest.mark.parametrize("mode", [0o775, 0o757])
def test_store_file_writable_by_others_is_not_used(progs, own_store, mode):
    a_copy = store.path_for(own_store.store, _bid(progs.a))
    os.chmod(a_copy, mode)
    after = own_store.run([progs.host, "reload", progs.a])
    assert faulted(after), after
    assert b"binCFI: WARNING: unsafe store file ignored" in after.stderr
    assert warned(after.stderr) == [str(progs.a).encode()]


def test_empty_store_reports_every_module(progs, cfi_runtime, tmp_path):
    """BINCFI_STORE pointing at an empty directory: nothing is found, every module but the
    loader is original (and the first return into the loader faults)."""
    empty = tmp_path / "empty"
    empty.mkdir()
    after = cfi_runtime.run([progs.host, "reload", progs.a], env=cfi_runtime.env(BINCFI_STORE=str(empty)))
    assert faulted(after), after
    names = {Path(w.decode()).name for w in warned(after.stderr)}
    assert {"host", "libc.so.6"} <= names, after.stderr


def test_wrong_loader_fails_closed(progs, cfi_runtime, tmp_path):
    """A rewritten program run by the system loader stops before any of its code runs: the
    loader jumps to the original entry point, which is not executable in the copy."""
    copy = tmp_path / "host.cfi"
    rewrite(progs.host, copy)
    after = original(SYSTEM_LOADER, copy, "reload", progs.a, progs.b)
    assert (after.returncode, after.stdout) == (-signal.SIGSEGV, b""), after


def test_stale_loader_is_reported(progs, cfi_runtime):
    """The loader compares the build-id it was made from with the system ld.so's at start-up
    (docs/design.md, "Known gaps": after a glibc upgrade it is stale until reinstalled).
    BINCFI_SYSTEM_LOADER stands in another file (libc) for the upgraded system ld.so."""
    args = [progs.host, "reload", progs.a, progs.b]
    expected = original(*args).stdout
    stale = f"binCFI: WARNING: the binCFI loader is stale (made from another build than {LIBC})"
    for mode in ("warn", "wait"):
        r = cfi_runtime.run(args, env=cfi_runtime.env(BINCFI_SYSTEM_LOADER=str(LIBC), BINCFI_UNINSTRUMENTED=mode))
        assert (r.returncode, r.stdout) == (0, expected), r
        assert r.stderr.decode().count(stale) == 1, r.stderr
    r = cfi_runtime.run(args, env=cfi_runtime.env(BINCFI_SYSTEM_LOADER=str(LIBC), BINCFI_UNINSTRUMENTED="quiet"))
    assert (r.returncode, r.stdout, r.stderr) == (0, expected, b""), r
    r = cfi_runtime.run(args, env=cfi_runtime.env(BINCFI_SYSTEM_LOADER=str(LIBC), BINCFI_UNINSTRUMENTED="deny"))
    assert r.returncode == 127 and r.stdout == b"", r
    assert b"binCFI: denied: the binCFI loader is stale" in r.stderr, r.stderr
    # The real system loader: current, nothing said.
    r = cfi_runtime.run(args, env=cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny"))
    assert (r.returncode, r.stdout, r.stderr) == (0, expected, b""), r


@pytest.fixture
def short_loader_path(cfi_runtime):
    """The loader under a path short enough for an in-place PT_INTERP edit (a test stand-in
    for /lib64/ld-bincfi64.so.2)."""
    d = Path(tempfile.mkdtemp(prefix="bc", dir="/tmp"))
    link = d / "ld"
    link.symlink_to(cfi_runtime.loader)
    yield link
    shutil.rmtree(d)


def test_kernel_loaded_program(progs, cfi_runtime, short_loader_path, tmp_path):
    """PT_INTERP names the binCFI loader: the kernel maps the program, and the loader
    registers it from AT_PHDR at start-up."""
    exe = tmp_path / "host.cfi"
    rewrite(progs.host, exe, interp=str(short_loader_path))
    argv = [exe, "reload", progs.a, progs.b]
    after = original(*argv, env=cfi_runtime.env())
    assert (after.returncode, after.stderr) == (0, b""), after
    assert after.stdout == original(progs.host, "reload", progs.a, progs.b).stdout
    hijack = original(exe, "body", progs.a, env=cfi_runtime.env())
    assert hijack.returncode == -signal.SIGABRT, hijack
    assert hijack.stderr.startswith(b"binCFI: CFI violation: icall at 0x"), hijack.stderr


def test_kernel_loaded_original_program_is_reported(progs, cfi_runtime, short_loader_path, tmp_path):
    """An original program whose PT_INTERP was pointed at the loader (no rewrite): it was
    mapped by the kernel, so it can only be reported."""
    exe = tmp_path / "host.orig"
    data = bytearray(progs.host.read_bytes())
    interp = b"/lib64/ld-linux-x86-64.so.2"
    i = data.index(interp)
    data[i : i + len(interp)] = str(short_loader_path).encode().ljust(len(interp), b"\0")
    exe.write_bytes(bytes(data))
    exe.chmod(0o755)
    after = original(exe, "reload", progs.a, env=cfi_runtime.env())
    assert faulted(after), after
    assert warned(after.stderr) == [str(exe).encode()], after.stderr


def test_rewritten_program_runs_as_it_is(progs, cfi_runtime, short_loader_path, tmp_path):
    """`./host.cfi` with nothing in front and no BINCFI_* variable: the kernel starts the
    binCFI loader named by PT_INTERP, which finds the store where it does for `bincfi run`
    (here $XDG_CACHE_HOME/bincfi/store standing in for ~/.cache). An empty stderr means
    every module came from the store (a module that did not would be warned about). The
    same file also runs through the loader, and a store copy of the program runs on its own."""
    cache = tmp_path / "cache"
    (cache / "bincfi").mkdir(parents=True)
    own_store = cache / "bincfi" / "store"
    shutil.copytree(cfi_runtime.store, own_store)  # libc, plugins a and b
    env = {k: v for k, v in os.environ.items() if not k.startswith("BINCFI_")}
    env["XDG_CACHE_HOME"] = str(cache)
    args = ["reload", progs.a, progs.b]
    expected = original(progs.host, *args).stdout

    exe = tmp_path / "host.cfi"
    rewrite(progs.host, exe, interp=str(short_loader_path))
    for how, r in (
        ("directly", original(exe, *args, env=env)),
        ("through the loader", cfi_runtime.run([exe, *args], env=env)),
    ):
        assert (r.returncode, r.stdout, r.stderr) == (0, expected, b""), (how, r)

    copy = store.put(own_store, progs.host, loader=short_loader_path)
    r = subprocess.run([str(progs.host), *map(str, args)], executable=copy, capture_output=True, timeout=60, env=env)
    assert (r.returncode, r.stdout, r.stderr) == (0, expected, b""), r
    deny = dict(env, BINCFI_UNINSTRUMENTED="deny")
    hijack = subprocess.run([str(progs.host), "body", str(progs.a)], executable=copy, capture_output=True, env=deny)
    assert hijack.returncode == -signal.SIGABRT, hijack
    assert hijack.stderr.startswith(b"binCFI: CFI violation: icall at 0x"), hijack.stderr


# Prints the pages inside the program's own span that nothing maps, and VmSize. A section
# that is not loaded makes the file far longer than the image, so the copy's appended
# segments (at the same offset from the image as in the file, docs/cases.md LDR-10) leave a
# 4 MiB hole after the original segments.
SPAN_MAIN = r"""
#include <stdio.h>
#include <string.h>
__asm__(".section .pad,\"\",@progbits\n.fill 0x400000,1,0x55\n.previous");
int main(void) {
    char line[512], self[512] = "";
    unsigned long lo = ~0UL, hi = 0, at = 0, unmapped = 0, span[512][2];
    int n = 0;
    FILE *f = fopen("/proc/self/maps", "r");
    while (f && n < 512 && fgets(line, sizeof line, f)) {
        char path[400] = "";
        if (sscanf(line, "%lx-%lx %*s %*s %*s %*s %399s", &span[n][0], &span[n][1], path) < 2) continue;
        if (!*self && *path == '/') strcpy(self, path);
        if (*self && !strcmp(path, self)) { if (span[n][0] < lo) lo = span[n][0]; if (span[n][1] > hi) hi = span[n][1]; }
        n++;
    }
    for (int i = 0, first = 1; i < n; i++) {
        if (span[i][1] <= lo || span[i][0] >= hi) continue;
        if (first) at = lo, first = 0;
        if (span[i][0] > at) unmapped += span[i][0] - at;
        if (span[i][1] > at) at = span[i][1];
    }
    if (at < hi) unmapped += hi - at;
    long vm = 0;
    FILE *st = fopen("/proc/self/status", "r");
    while (st && fgets(line, sizeof line, st)) sscanf(line, "VmSize: %ld", &vm);
    printf("unmapped %lu vm %ld\n", unmapped / 4096, vm);
    return 0;
}
"""


@pytest.mark.parametrize("pie", ["-no-pie", "-pie"])
def test_both_launches_reserve_a_programs_holes(cfi_runtime, short_loader_path, tmp_path, pie):
    """docs/cases.md LDR-9, LDR-26: no page inside the program's span is left unmapped, and
    both launches use the same address space: the kernel's (rt_init reserves the holes) and
    ld.so's, which reserves an ET_DYN image's holes itself but maps a non-PIE program segment
    by segment (the runtime reserves them). coreutils' dd/no-allocate measures `ulimit -v`
    through one launch and runs the program through the other."""
    if shutil.which("gcc") is None:
        pytest.skip("needs gcc")
    (tmp_path / "span.c").write_text(SPAN_MAIN)
    prog = tmp_path / "span"
    pic = ["-fPIE"] if pie == "-pie" else []  # RHEL's gcc does not build PIE code by default
    subprocess.run(["gcc", pie, *pic, "-O2", "-o", prog, tmp_path / "span.c"], check=True, capture_output=True)
    cfi_runtime.put(prog)
    exe = tmp_path / "span.cfi"
    rewrite(prog, exe, interp=str(short_loader_path))
    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny")
    out = {}
    for how, r in (("kernel", original(exe, env=env)), ("loader", cfi_runtime.run([prog], env=env))):
        assert r.returncode == 0 and r.stderr == b"", (how, r)
        _, unmapped, _, vm = r.stdout.split()
        out[how] = int(unmapped), int(vm)
    assert out["kernel"][0] == out["loader"][0] == 0, out
    assert abs(out["kernel"][1] - out["loader"][1]) < 1024, out  # KiB; the hole is 4 MiB


def test_installed_loader(progs, cfi_runtime, tmp_path):
    """With /lib64/ld-bincfi64.so.2 installed (`sudo bincfi install-loader`), a `bincfi
    rewrite` output with its default interpreter runs as `./host.cfi`."""
    from bincfi import deploy

    if not deploy.LOADER.exists():
        pytest.skip(f"{deploy.LOADER} is not installed (sudo .venv/bin/bincfi install-loader)")
    if not deploy.loader_is_current():
        pytest.skip(f"{deploy.LOADER} was made from another glibc or by an older binCFI: install it again")
    cache = tmp_path / "cache"
    (cache / "bincfi").mkdir(parents=True)
    shutil.copytree(cfi_runtime.store, cache / "bincfi" / "store")
    env = {k: v for k, v in os.environ.items() if not k.startswith("BINCFI_")}
    env["XDG_CACHE_HOME"] = str(cache)
    exe = tmp_path / "host.cfi"
    rewrite(progs.host, exe, interp=str(deploy.LOADER))
    args = ["reload", progs.a, progs.b]
    r = original(exe, *args, env=env)
    assert (r.returncode, r.stdout, r.stderr) == (0, original(progs.host, *args).stdout, b""), r

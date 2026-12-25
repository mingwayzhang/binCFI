# SPDX-License-Identifier: BSD-2-Clause
"""M5: special system calls (docs/design.md, "Special system calls").

A protected process's children run protected (exec following, BINCFI_FOLLOW_EXEC), whatever
starts them: system, popen, posix_spawn, vfork + execve, execvp, `#!` scripts. Children
binCFI cannot protect (no store copy, static without one, set-id) run as they are, in every
mode, with a warning unless quiet: following is best effort. Under `ld.so prog`,
/proc/self/exe names the program. Executable memory the program makes itself is
reported, or refused in deny mode.

Every process is the binCFI loader running a program (`cfi_runtime`), mostly in deny mode,
so that an unprotected child would fail loudly. The child program says whether it runs
protected: whether its mappings include the store.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path

import pytest

from bincfi import deploy
from bincfi.rewrite.rewriter import rewrite

PARENT = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <pthread.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

/* Executable memory made and unmapped (GTT updates), not run: its `ret` would return
   natively into the program's original code, which is not executable in the copy. */
static void *jit_loop(void *arg) {
    long sum = 0;
    for (int i = 0; i < 300; i++) {
        unsigned char code[] = {0xb8, 7, 0, 0, 0, 0xc3};
        void *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        memcpy(p, code, sizeof code);
        if (mprotect(p, 4096, PROT_READ | PROT_EXEC)) return (void *)-1L;
        sum += ((volatile unsigned char *)p)[1];
        munmap(p, 4096);
    }
    return (void *)sum;
}

static volatile int stop;

static void *jit_forever(void *arg) {
    long n = 0;
    while (!stop) n += (long)jit_loop(0) > 0;
    return (void *)n;
}

static int status(int st) { return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st); }

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) return 2;
    const char *how = argv[1];
    if (!strcmp(how, "system")) {
        printf("system: %d\n", status(system(argv[2])));
    } else if (!strcmp(how, "popen")) {
        FILE *f = popen(argv[2], "r");
        char line[512];
        while (fgets(line, sizeof line, f)) printf("popen> %s", line);
        printf("popen: %d\n", status(pclose(f)));
    } else if (!strcmp(how, "spawn")) {
        pid_t pid;
        int e = posix_spawn(&pid, argv[2], NULL, NULL, argv + 2, environ);
        if (e) { printf("spawn: error %d\n", e); return 0; }
        int st;
        waitpid(pid, &st, 0);
        printf("spawn: %d\n", status(st));
    } else if (!strcmp(how, "vfork")) {
        pid_t pid = vfork();
        if (pid == 0) {
            execv(argv[2], argv + 2);
            _exit(100 + errno);
        }
        int st;
        waitpid(pid, &st, 0);
        printf("vfork: %d\n", status(st));
    } else if (!strcmp(how, "execvp")) {
        execvp(argv[2], argv + 2);
        printf("execvp: error %d\n", errno);
    } else if (!strcmp(how, "cleared")) { /* as `env -i`: an empty environment */
        char *none[] = {NULL};
        execve(argv[2], argv + 2, none);
        printf("cleared: error %d\n", errno);
    } else if (!strcmp(how, "exe")) {
        char buf[512];
        ssize_t n = readlink("/proc/self/exe", buf, sizeof buf - 1);
        buf[n > 0 ? n : 0] = 0;
        char magic[4] = {0};
        int fd = open("/proc/self/exe", O_RDONLY);
        if (fd >= 0 && read(fd, magic, 4) == 4) close(fd);
        printf("exe: %s %s\n", buf, memcmp(magic, "\177ELF", 4) ? "not-elf" : "elf");
        if (argc == 2) {
            execl("/proc/self/exe", argv[0], "exe", "again", (char *)0);
            printf("reexec: error %d\n", errno);
        }
    } else if (!strcmp(how, "jit")) {
        unsigned char code[] = {0xb8, 42, 0, 0, 0, 0xc3}; /* mov $42,%eax; ret */
        void *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        memcpy(p, code, sizeof code);
        if (mprotect(p, 4096, PROT_READ | PROT_EXEC)) { printf("jit: error %d\n", errno); return 0; }
        printf("jit: %d\n", ((int (*)(void))p)());
    } else if (!strcmp(how, "jitthreads")) {
        pthread_t th[8];
        long total = 0;
        for (int i = 0; i < 8; i++) pthread_create(&th[i], NULL, jit_loop, NULL);
        for (int i = 0; i < 8; i++) {
            void *r;
            pthread_join(th[i], &r);
            total += (long)r;
        }
        printf("jitthreads: %ld\n", total);
    } else if (!strcmp(how, "jitfork")) {
        /* fork while other threads update the GTT: a child must not inherit a held lock */
        pthread_t th[8];
        int bad = 0;
        for (int i = 0; i < 8; i++) pthread_create(&th[i], NULL, jit_forever, NULL);
        for (int i = 0; i < 300; i++) {
            pid_t pid = fork();
            if (pid == 0) { alarm(20); _exit(jit_loop(0) == (void *)2100L ? 0 : 1); }
            int st;
            waitpid(pid, &st, 0);
            bad += status(st) != 0;
        }
        stop = 1;
        for (int i = 0; i < 8; i++) pthread_join(th[i], NULL);
        printf("jitfork: %d bad\n", bad);
    }
    return 0;
}
"""

CHILD = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef CACHED
__attribute__((used)) static const char tag[] = "another build";
#endif

int main(int argc, char **argv) {
    /* The store, from the environment or, for a child with an empty one, `--store DIR` */
    const char *store = argc > 2 && !strcmp(argv[1], "--store") ? argv[2] : getenv("BINCFI_STORE");
    FILE *f = fopen("/proc/self/maps", "r");
    char line[1024];
    int protected = 0;
    while (store && *store && fgets(line, sizeof line, f)) protected |= strstr(line, store) != NULL;
    printf("child %s:", protected ? "protected" : "unprotected");
    for (int i = 0; i < argc; i++) printf(" %s", argv[i]);
    printf("\n");
    return 0;
}
"""

FLAGS = ["-O2", "-fno-stack-protector"]


class Programs:
    def __init__(self, d: Path):
        self.dir = d
        self.parent = d / "parent"
        self.child = d / "child"
        self.static = d / "static_child"
        self.static_cached = d / "static_cached"
        self.stranger = d / "stranger"  # dynamic, never put in the store


@pytest.fixture(scope="module")
def progs(tmp_path_factory: pytest.TempPathFactory, cfi_runtime) -> Programs:
    if shutil.which("gcc") is None:
        pytest.skip("gcc not installed")
    d = tmp_path_factory.mktemp("syscalls")
    (d / "parent.c").write_text(PARENT)
    (d / "child.c").write_text(CHILD)
    p = Programs(d)
    subprocess.run(["gcc", *FLAGS, "-pthread", "-o", p.parent, d / "parent.c"], check=True)
    subprocess.run(["gcc", *FLAGS, "-o", p.child, d / "child.c"], check=True)
    subprocess.run(["gcc", *FLAGS, "-static", "-o", p.static, d / "child.c"], check=True)
    # Another static build (a different build-id), put in the store.
    subprocess.run(["gcc", *FLAGS, "-static", "-DCACHED", "-o", p.static_cached, d / "child.c"], check=True)
    subprocess.run(["gcc", *FLAGS, "-DCACHED", "-o", p.stranger, d / "child.c"], check=True)
    for prog in (p.parent, p.child, p.static_cached, Path("/bin/sh"), Path("/usr/bin/env")):
        cfi_runtime.put(prog)
    # RHEL's /bin/sh is bash: it links libtinfo and looks the user up (NSS modules).
    cfi_runtime.put_dependencies(Path("/bin/sh"), deploy.default_manifest())
    cfi_runtime.put_dependencies(Path("/usr/bin/env"))
    return p


def run(cfi_runtime, *argv, mode="deny", timeout=60, **env):
    return cfi_runtime.run(argv, env=cfi_runtime.env(BINCFI_UNINSTRUMENTED=mode, **env), timeout=timeout)


@pytest.mark.parametrize("how", ["system", "popen", "spawn", "vfork", "execvp"])
def test_children_run_protected(progs, cfi_runtime, how):
    child = str(progs.child)
    if how in ("system", "popen"):
        argv = [how, f"{child} a b"]  # through /bin/sh
    elif how == "execvp":
        argv = [how, "child", "a", "b"]
    else:
        argv = [how, child, "a", "b"]
    r = run(cfi_runtime, progs.parent, *argv, PATH=f"{progs.dir}:/usr/bin:/bin")
    out = r.stdout.decode()
    assert r.returncode == 0 and r.stderr == b"", r
    assert "child protected:" in out and out.rstrip().endswith(("a b", f"{how}: 0")), out
    assert "unprotected" not in out
    # The original parent, for comparison: the same children, unprotected.
    orig = subprocess.run([progs.parent, *argv], capture_output=True, env={**os.environ, "PATH": f"{progs.dir}:/usr/bin:/bin"})
    assert orig.stdout.decode().replace("unprotected", "protected") == out.replace("unprotected", "protected")


def test_child_keeps_its_argv0(progs, cfi_runtime):
    """The loader runs the child as `loader --argv0 ARGV0 PROGRAM`: the child sees its own argv."""
    r = run(cfi_runtime, progs.parent, "spawn", str(progs.child), "x")
    assert f"child protected: {progs.child} x\n" in r.stdout.decode(), r


def test_scripts_are_followed(progs, cfi_runtime, tmp_path):
    """`#!/bin/sh` (the interpreter runs protected, then the child it starts) and
    `#!/usr/bin/env NAME` (env, then the program it looks up)."""
    sh = tmp_path / "run.sh"
    sh.write_text(f'#!/bin/sh\nexec {progs.child} from-sh "$@"\n')
    envs = tmp_path / "run.env"
    envs.write_text("#!/usr/bin/env child\n")
    for f in (sh, envs):
        f.chmod(0o755)
    r = run(cfi_runtime, progs.parent, "spawn", str(sh), "arg", PATH=f"{progs.dir}:/usr/bin:/bin")
    assert (r.returncode, r.stderr) == (0, b""), r
    assert f"child protected: {progs.child} from-sh arg\n" in r.stdout.decode(), r
    r = run(cfi_runtime, progs.parent, "spawn", str(envs), "arg", PATH=f"{progs.dir}:/usr/bin:/bin")
    assert (r.returncode, r.stderr) == (0, b""), r
    assert f"child protected: child {envs} arg\n" in r.stdout.decode(), r


def test_follow_off_and_warn(progs, cfi_runtime):
    r = run(cfi_runtime, progs.parent, "spawn", str(progs.child), mode="deny", BINCFI_FOLLOW_EXEC="off")
    assert (r.returncode, r.stderr) == (0, b""), r
    assert "child unprotected:" in r.stdout.decode()
    r = run(cfi_runtime, progs.parent, "spawn", str(progs.child), mode="warn", BINCFI_FOLLOW_EXEC="warn")
    assert "child unprotected:" in r.stdout.decode()
    assert r.stderr.decode().count("exec not followed (BINCFI_FOLLOW_EXEC=warn)") == 1, r.stderr


def test_children_without_a_store_copy_run_as_they_are(progs, cfi_runtime):
    """A child that is not ready for CFI runs as the original program, with the system loader
    and original libraries, in every mode (under the binCFI loader it would be an original
    among rewritten libraries, and its first call into one would fault)."""
    for mode in ("deny", "warn"):
        r = run(cfi_runtime, progs.parent, "spawn", str(progs.stranger), "x", mode=mode)
        assert r.returncode == 0 and f"child unprotected: {progs.stranger} x\n" in r.stdout.decode(), r
        assert r.stderr == f"binCFI: WARNING: exec not followed, CFI not enforced: {progs.stranger} (not in the store)\n".encode()
    r = run(cfi_runtime, progs.parent, "spawn", str(progs.stranger), mode="quiet")
    assert (r.returncode, r.stderr) == (0, b""), r
    # Through /bin/sh, which is in the store: the shell runs protected, its child as it is.
    r = run(cfi_runtime, progs.parent, "system", f"{progs.stranger} y; {progs.child} z")
    out = r.stdout.decode()
    assert f"child unprotected: {progs.stranger} y\n" in out and f"child protected: {progs.child} z\n" in out, r


def test_unprotected_child_warning_stays_off_its_pipe(progs, cfi_runtime, fake_syslog):
    """Wireshark's shape (docs/cases.md LDR-29): a child puts a pipe its parent reads as a
    protocol on fd 2 (dumpcap's sync pipe) and execs a program binCFI cannot follow. The
    warning, written at that exec, used to land in the pipe. By default it goes to syslog,
    since fd 2 is not a terminal; with BINCFI_LOG=stderr it is where it was."""
    cmd = f"{progs.stranger} x 2>&1 | while IFS= read -r l; do echo \"got: $l\"; done"
    clean = f"got: child unprotected: {progs.stranger} x\n"
    r = run(cfi_runtime, progs.parent, "system", cmd, BINCFI_LOG="", BINCFI_SYSLOG=str(fake_syslog.path))
    assert (r.returncode, r.stdout.decode().splitlines(True)[0], r.stderr) == (0, clean, b""), r
    warning = f"WARNING: exec not followed, CFI not enforced: {progs.stranger} (not in the store)"
    assert [m.split(b": ", 1)[1] for m in fake_syslog.messages()] == [warning.encode()]
    r = run(cfi_runtime, progs.parent, "system", cmd, BINCFI_LOG="stderr")
    assert r.stdout.decode().startswith(f"got: binCFI: {warning}\n{clean}"), r



def test_no_warning_for_an_exec_that_fails(progs, cfi_runtime, tmp_path):
    """A child the process may not execute never runs, so nothing runs unprotected: no
    warning (dumpcap, mode 0750 group wireshark, for a user outside the group; LDR-29)."""
    noexec = tmp_path / "noexec"
    shutil.copy(progs.stranger, noexec)
    noexec.chmod(0o644)
    r = run(cfi_runtime, progs.parent, "system", f"{noexec} x; echo status $?")
    assert "status 126" in r.stdout.decode() and b"binCFI" not in r.stderr, r


def test_static_children(progs, cfi_runtime):
    """A static child runs as its store copy; without one, as it is, in every mode."""
    r = run(cfi_runtime, progs.parent, "spawn", str(progs.static_cached))
    assert (r.returncode, r.stderr) == (0, b""), r
    assert "child protected:" in r.stdout.decode()
    for mode in ("deny", "warn"):
        r = run(cfi_runtime, progs.parent, "spawn", str(progs.static), mode=mode)
        assert r.returncode == 0 and "child unprotected:" in r.stdout.decode(), r
        assert b"WARNING: exec not followed, CFI not enforced: " in r.stderr and b"(static, not in the store)" in r.stderr


def test_setid_children_are_not_redirected(progs, cfi_runtime, tmp_path):
    """Running a set-id program through the loader would drop its privileges: it runs as it
    is, in every mode (setuid to oneself is enough to test it)."""
    suid = tmp_path / "suid_child"
    shutil.copy(progs.child, suid)
    suid.chmod(0o4755)
    for mode in ("deny", "warn"):
        r = run(cfi_runtime, progs.parent, "vfork", str(suid), mode=mode)
        assert "child unprotected:" in r.stdout.decode() and "vfork: 0" in r.stdout.decode(), r
        assert b"(set-id or capabilities)" in r.stderr


def test_proc_self_exe(progs, cfi_runtime):
    """Under `ld.so prog`, /proc/self/exe names the program (readlink, open, and a re-exec of
    itself), not the loader."""
    r = run(cfi_runtime, progs.parent, "exe")
    assert (r.returncode, r.stderr) == (0, b""), r
    assert r.stdout.decode() == f"exe: {progs.parent} elf\nexe: {progs.parent} elf\n"


def test_executable_memory(progs, cfi_runtime):
    # Warn mode reports the region; the generated code's `ret` into the program's original
    # code then faults (JIT code is not supported).
    r = run(cfi_runtime, progs.parent, "jit", mode="warn")
    assert (r.returncode, r.stdout) == (-signal.SIGSEGV, b""), r
    assert r.stderr.decode().count("executable memory outside any module") == 1
    r = run(cfi_runtime, progs.parent, "jit", mode="deny")
    assert (r.returncode, r.stdout) == (0, b"jit: error 13\n"), r
    assert b"denied: executable memory outside any module" in r.stderr


def test_executable_memory_from_many_threads(progs, cfi_runtime):
    """Since M5 any thread's mmap/mprotect/munmap updates the GTT: updates are serialised."""
    r = run(cfi_runtime, progs.parent, "jitthreads", mode="warn")
    assert (r.returncode, r.stdout) == (0, b"jitthreads: 16800\n"), r


def test_fork_during_executable_memory_updates(progs, cfi_runtime):
    """A child forked while another thread holds the update lock takes it over (the owner is
    not one of its threads) and repairs the table; it must neither hang nor fail."""
    r = run(cfi_runtime, progs.parent, "jitfork", mode="quiet", timeout=120)
    assert (r.returncode, r.stdout) == (0, b"jitfork: 0 bad\n"), r


@pytest.mark.parametrize("which", ["original", "copy"])
def test_child_with_a_cleared_environment(progs, cfi_runtime, which):
    """docs/cases.md LDR-16: a child started with an empty environment (`env -i`, coreutils'
    env/env-null) is redirected because the parent's store has its copy; the parent tells its
    loader that store, so its modules come from there although its environment names none.
    The same for a rewritten copy started directly (its interpreter, the binCFI loader, is
    not installed in roots: this loader runs it)."""
    from bincfi import store as bstore

    store = str(cfi_runtime.store)
    child = progs.child if which == "original" else bstore.lookup(store, progs.child)
    r = run(cfi_runtime, progs.parent, "cleared", child, "--store", store)
    assert (r.returncode, r.stdout, r.stderr) == (0, f"child protected: {child} --store {store}\n".encode(), b""), r


def test_ldso_runs_static_program_from_the_store(progs, cfi_runtime):
    """docs/cases.md LDR-4, LDR-15: the binCFI loader runs a static program's store copy when
    it opens the program, on every glibc (2.34 and later execute it again by its path, earlier
    ones crash on it); without one, deny stops it and warn runs it as it is."""
    r = run(cfi_runtime, progs.static_cached, "x")
    assert (r.returncode, r.stderr) == (0, b""), r
    assert r.stdout.decode().startswith("child protected:"), r
    # Without one, deny mode stops already when the loader opens the program.
    r = run(cfi_runtime, progs.static, "x")
    assert (r.returncode, r.stdout) == (127, b""), r
    assert f"binCFI: denied: not instrumented: {progs.static}".encode() in r.stderr
    r = run(cfi_runtime, progs.static, "x", mode="warn")
    assert r.stdout.decode().startswith("child unprotected:"), r
    assert b"(static, not in the store)" in r.stderr


@pytest.fixture
def short_loader(cfi_runtime):
    d = Path(tempfile.mkdtemp(prefix="bc", dir="/tmp"))
    link = d / "ld"
    link.symlink_to(cfi_runtime.loader)
    yield link
    shutil.rmtree(d)


def test_directly_launched_parent_follows(progs, cfi_runtime, short_loader, tmp_path):
    """A rewritten program started by the kernel (PT_INTERP) follows exec with the loader
    named there."""
    exe = tmp_path / "parent.cfi"
    rewrite(progs.parent, exe, interp=str(short_loader))
    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny")
    r = subprocess.run([exe, "spawn", str(progs.child), "y"], capture_output=True, env=env)
    assert (r.returncode, r.stderr) == (0, b""), r
    assert "child protected:" in r.stdout.decode(), r

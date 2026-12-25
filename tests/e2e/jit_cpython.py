# SPDX-License-Identifier: BSD-2-Clause
"""CPython's perf trampolines at work, for tests/e2e/test_jit_system.py.

Run by the system's python3.1x (`-X perf`, PYTHONPERFSUPPORT=1) or by an embedder of
libpython3.1x.so. With trampolines on, CPython calls each Python function through a
trampoline it copies into memory it makes executable (perf_trampoline.c), and the trampoline
calls _PyEval_EvalFrameDefault: binCFI's cpython-perf engine. Prints the same lines natively
and under binCFI; the perf map files it makes (/tmp/perf-PID.map) are checked, then removed.

`--activate`: turns the trampolines on at run time (sys.activate_stack_trampoline), as an
embedder would. `--modules`: prints the extension modules it loads, and nothing else; also
those that printing an unraisable exception loads, as a refused activation does (3.15:
traceback, pathlib, so grp and fcntl).
"""

import os
import signal
import sys
import threading


def fib(n):
    return n if n < 2 else fib(n - 1) + fib(n - 2)


def gen(n):
    for i in range(n):
        yield i * i


class Shape:
    def __init__(self, k):
        self.k = k

    def area(self):
        return self.k * self.k

    def __repr__(self):
        return f"Shape({self.k})"


def deep(n):
    if n == 0:
        raise ValueError("bottom")
    return deep(n - 1)


def caught():
    try:
        deep(200)
    except ValueError as e:
        return str(e)


def decorated(f):
    def wrapper(*a):
        return f(*a) + 1

    return wrapper


@decorated
def plus(a, b):
    return a + b


def own_map(pid):
    path = f"/tmp/perf-{pid}.map"
    if not os.path.exists(path):  # trampolines refused
        return []
    with open(path) as f:
        names = [line.split(maxsplit=2)[2] for line in f if line.count(" ") >= 2]
    os.unlink(path)
    return names


def activate():
    try:
        sys.activate_stack_trampoline("perf")
    except Exception:  # no JIT memory: CPython 3.12 reports its PermissionError as unraisable, then raises SystemError
        print("activate refused")


def main():
    if "--activate" in sys.argv:
        activate()
    print("trampolines", sys.is_stack_trampoline_active())
    print("fib", fib(20))
    print("gen", sum(gen(1000)), [x for x in gen(5)])
    print("shapes", sorted((Shape(k) for k in (3, 1, 2)), key=lambda s: s.k), sum(s.area() for s in map(Shape, range(10))))
    print("caught", caught(), "plus", plus(2, 3), "lambda", (lambda x: x * 3)(14))

    # more code objects than one trampoline arena holds: more arenas, each made R|X
    space = {}
    exec("\n".join(f"def f{i}(x): return x + {i}" for i in range(5000)), space)
    print("functions", sum(space[f"f{i}"](1) for i in range(5000)))

    results = [0] * 4

    def work(k):
        results[k] = sum(fib(15) for _ in range(5)) + k

    threads = [threading.Thread(target=work, args=(k,)) for k in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print("threads", results)

    ticks = [0]
    signal.signal(signal.SIGALRM, lambda s, f: ticks.__setitem__(0, ticks[0] + 1))
    signal.setitimer(signal.ITIMER_REAL, 0.0005, 0.0005)
    rounds = total = 0
    while ticks[0] < 20 and rounds < 1_000_000:  # until 20 handler calls, however fast it runs
        total += fib(12)
        rounds += 1
    signal.setitimer(signal.ITIMER_REAL, 0)
    print("signals", ticks[0] >= 20, total == 144 * rounds)

    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:  # the child keeps its parent's trampolines, and writes a map of its own
        os.close(r)
        os.write(w, f"{fib(16)} {sys.is_stack_trampoline_active()}".encode())
        own_map(os.getpid())
        os._exit(0)
    os.close(w)
    print("fork", os.read(r, 100).decode(), os.waitpid(pid, 0)[1])

    # Not turned on again: CPython 3.13.12+, 3.14.3+ and 3.15 crash natively at exit after
    # deactivate, activate and a call (Init registers a second code watcher while the first
    # still counts the old trampolines, so the arenas are freed while in use). Activating again
    # adds nothing for binCFI: new_code_arena makes each arena R|X from the same site.
    sys.deactivate_stack_trampoline()
    print("off", sys.is_stack_trampoline_active(), fib(12))

    names = own_map(os.getpid())
    print("perf map", any(n.startswith("py::fib:") for n in names), any(n.startswith("py::f4999:") for n in names))


if __name__ == "__main__":
    if "--modules" in sys.argv:

        class Probe:
            def __del__(self):
                raise PermissionError(13, "an unraisable exception")

        Probe()
        print("\n".join(sorted({m.__file__ for m in list(sys.modules.values()) if (getattr(m, "__file__", None) or "").endswith(".so")})))
    else:
        main()

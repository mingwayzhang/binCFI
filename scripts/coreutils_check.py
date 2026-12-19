#!/usr/bin/env python3
"""Run GNU coreutils' own test suite against rewritten coreutils programs.

    uv run scripts/coreutils_check.py [--jobs N] [--workdir DIR] [--keep-going]

1. Downloads the coreutils release tarball (checked against a pinned SHA-256) into
   WORKDIR (default ~/.cache/bincfi/coreutils), outside the repository.
2. Builds it in WORKDIR/orig.
3. Copies the build tree to WORKDIR/cfi and replaces every program in cfi/src with its
   rewritten version (`bincfi rewrite orig/src/X -o cfi/src/X`; the originals are only read).
   Shared libraries (libstdbuf.so) stay original until M4.
4. Runs `make check` in both trees and compares the per-test results (the .trs files of
   automake's parallel test driver).

Exit status 0 when every test has the same result in both trees.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

VERSION = "9.4"  # what Ubuntu 24.04 ships
URL = f"https://ftp.gnu.org/gnu/coreutils/coreutils-{VERSION}.tar.xz"
SHA256 = "ea613a4cf44612326e917201bbbcdfbd301de21ffc3b59b6e5c07e040b275e52"
REPO = Path(__file__).resolve().parent.parent

# Tests whose result is expected to differ, and why.
KNOWN = {
    # These set a gdb breakpoint on a source line of the program under test. The rewritten
    # program runs translated code, so the breakpoint on the original address is never hit
    # and the test skips itself. (gdb support through .bincfi.map is planned for M7.)
    "tests/rm/r-root": "gdb breakpoint in rm",
    "tests/tail/inotify-race": "gdb breakpoint in tail",
    "tests/tail/inotify-race2": "gdb breakpoint in tail",
}


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def fetch(workdir: Path) -> Path:
    tarball = workdir / f"coreutils-{VERSION}.tar.xz"
    if not tarball.exists():
        log(f"downloading {URL}")
        tmp = tarball.with_suffix(".part")
        with urllib.request.urlopen(URL, timeout=60) as resp, open(tmp, "wb") as f:
            shutil.copyfileobj(resp, f)
        tmp.rename(tarball)
    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
    if digest != SHA256:
        tarball.unlink()
        sys.exit(f"SHA-256 mismatch for {tarball.name}: got {digest}, expected {SHA256}")
    return tarball


def build(workdir: Path, tarball: Path, jobs: int) -> Path:
    orig = workdir / "orig"
    if (orig / "src" / "ls").exists():
        return orig
    shutil.rmtree(orig, ignore_errors=True)
    extract = workdir / "extract"
    shutil.rmtree(extract, ignore_errors=True)
    extract.mkdir()
    with tarfile.open(tarball) as tf:
        tf.extractall(extract, filter="data")
    (extract / f"coreutils-{VERSION}").rename(orig)
    extract.rmdir()
    log("configure")
    subprocess.run(["./configure", "--quiet", "--disable-nls"], cwd=orig, check=True)
    log("make")
    subprocess.run(["make", f"-j{jobs}", "--quiet"], cwd=orig, check=True, stdout=subprocess.DEVNULL)
    return orig


def programs(src: Path) -> list[Path]:
    out = []
    for p in sorted(src.iterdir()):
        if p.is_file() and not p.is_symlink() and os.access(p, os.X_OK) and p.suffix != ".so":
            with open(p, "rb") as f:
                if f.read(4) == b"\x7fELF":
                    out.append(p)
    return out


def make_cfi_tree(workdir: Path, orig: Path, original_code: str) -> tuple[Path, list[str]]:
    cfi = workdir / "cfi"
    shutil.rmtree(cfi, ignore_errors=True)
    log("copying the build tree")
    subprocess.run(["cp", "-a", str(orig), str(cfi)], check=True)
    sys.path.insert(0, str(REPO / "src"))
    from bincfi.rewrite.rewriter import rewrite

    failed = []
    progs = programs(orig / "src")
    log(f"rewriting {len(progs)} programs")
    for p in progs:
        dst = cfi / "src" / p.name
        try:
            rewrite(p, dst, original_code=original_code)
        except Exception as exc:  # report and keep the original in the copy
            failed.append(f"{p.name}: {type(exc).__name__}: {exc}")
            shutil.copy2(p, dst)
    return cfi, failed


def run_check(tree: Path, jobs: int) -> dict[str, str]:
    log(f"make check in {tree.name}")
    t = time.monotonic()
    subprocess.run(
        ["make", f"-j{jobs}", "check", "VERBOSE=no"],
        cwd=tree,
        stdout=open(tree / "check.out", "w"),
        stderr=subprocess.STDOUT,
        check=False,
    )
    log(f"  {time.monotonic() - t:.0f}s")
    results = {}
    for trs in tree.rglob("*.trs"):
        for line in trs.read_text(errors="replace").splitlines():
            if line.startswith(":test-result:"):
                results[str(trs.relative_to(tree).with_suffix(""))] = line.split(":", 2)[2].strip()
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workdir", type=Path, default=Path.home() / ".cache" / "bincfi" / "coreutils")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--original-code", choices=("int3", "keep"), default="int3", help="passed to bincfi rewrite")
    args = ap.parse_args()
    args.workdir.mkdir(parents=True, exist_ok=True)

    tarball = fetch(args.workdir)
    orig = build(args.workdir, tarball, args.jobs)
    cfi, failed = make_cfi_tree(args.workdir, orig, args.original_code)
    for f in failed:
        log(f"REWRITE FAILED {f}")
    before = run_check(orig, args.jobs)
    after = run_check(cfi, args.jobs)

    def counts(r: dict[str, str]) -> str:
        c: dict[str, int] = {}
        for v in r.values():
            c[v] = c.get(v, 0) + 1
        return ", ".join(f"{k} {v}" for k, v in sorted(c.items()))

    log(f"original:  {counts(before)}")
    log(f"rewritten: {counts(after)}")
    diffs = sorted(t for t in before.keys() | after.keys() if before.get(t) != after.get(t))
    unexpected = [t for t in diffs if not (t in KNOWN and after.get(t) == "SKIP")]
    for t in diffs:
        note = f" (known: {KNOWN[t]})" if t not in unexpected else ""
        log(f"DIFFERS {t}: original {before.get(t)}, rewritten {after.get(t)}{note}")
    log(f"{len(diffs)} tests differ, {len(unexpected)} unexpectedly; logs in {orig}/tests and {cfi}/tests")
    return 1 if unexpected or failed else 0


if __name__ == "__main__":
    sys.exit(main())

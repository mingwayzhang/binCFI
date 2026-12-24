#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Distribution roots: binCFI on every glibc from 2.28 to the current one (M5e, docs/compat.md).

    uv run scripts/roots.py list [--tier 0|1|2|all] [--json]
    uv run scripts/roots.py fetch NAME... | --tier 1|2|all
    uv run scripts/roots.py extras NAME... | --tier 1|2|all
    uv run scripts/roots.py venv            (BINCFI_ROOTS_VENV: where; default BINCFI_ROOTS/_venv)
    uv run scripts/roots.py run NAME [--corpus-from OTHER] [-- CMD...]
    uv run scripts/roots.py pytest NAME [--corpus-from OTHER] [PYTEST ARGS...]

A root is the file system of a distribution release, unpacked from its official container
image into BINCFI_ROOTS (default ~/.cache/bincfi/roots, outside the repository), with that
release's compilers installed from its own repositories:

- `fetch` pulls the image from its registry (the OCI distribution API, stdlib only; layer
  digests checked), unpacks it as untrusted data (paths resolved as a chroot would, so
  nothing lands outside the root; device nodes skipped), installs the toolchain with the
  release's package manager inside the root, and records the image digest and the glibc,
  GCC, binutils and clang versions in NAME.json.
- `extras` installs what the opt-in suites need (the app suite's programs, coreutils'
  `make check`, the locale sources libstdc++'s tests build), one package at a time: a
  package the release does not have is reported and skipped, and its scenarios skip.
  Only `fetch`, `extras` and `venv` use the network.
- `run` runs a command inside the root: a user namespace (uid 0 inside = the caller) and
  chroot, with /dev, /proc and /sys mounted. No container runtime or root privilege needed.
- `venv` makes a Python environment that runs on any glibc >= 2.17 (uv's standalone CPython
  3.12, capstone's manylinux wheel, binCFI installed editable from this checkout).
- `pytest` runs the test suite inside the root with that environment: binCFI and the tests
  see the release's loader, libc, gcc and binutils, as on that system. The checkout, the
  environment and the Python installation are mounted at their own paths; the corpus is
  built per root (NAME.work/corpus-build over tests/corpus/build).

Tier 1 is the releases users run (each with its own glibc patches, GCC and build flags);
tier 2 is Fedora 29-44, one release per glibc version from 2.28 (with fedora45 in tier 1).
Build roots (tier 0, fetched by name only) only build programs for the others to run:
manylinux2014 (CentOS 7's glibc 2.17 headers, GCC 10 from devtoolset, the toolchain already
in the image; its PATH comes from the image's configuration). `--corpus-from OTHER` mounts
OTHER's corpus build instead of the root's own: programs built against an older glibc, by
an older compiler, rewritten and run on a newer one (M5e, old-built programs).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
UA = "bincfi-roots/1"
APT = "gcc g++ make binutils clang python3 perl strace file libffi-dev"
DNF = "gcc gcc-c++ make binutils clang python3 perl-interpreter strace file findutils diffutils which glibc-static libstdc++-static coreutils libffi-devel"
ZYPPER = "gcc gcc-c++ make binutils clang python3 perl strace file glibc-devel-static libffi-devel"
# The opt-in suites' packages (`extras`): tests/apps SCENARIOS, coreutils' make check (perl,
# python3), libstdc++'s named locales (localedef needs the locale sources).
EXTRAS = {
    "apt": "bash dash perl python3 vim git curl lynx openssl openssh-client poppler-utils binutils gdb apt "
           "groff-base icu-devtools gdisk locales xz-utils",
    "dnf": "bash dash perl python3 vim-enhanced git curl lynx openssl openssh-clients poppler-utils binutils gdb "
           "groff-base groff icu gdisk glibc-locale-source xz",
    "zypper": "bash dash perl python3 vim git curl lynx openssl openssh-clients poppler-tools binutils gdb "
              "groff icu gptfdisk glibc-locale glibc-i18ndata xz",
}


@dataclass(frozen=True)
class Root:
    name: str
    image: str
    pm: str  # apt, dnf, zypper, or none (a build root whose image has its toolchain)
    tier: int
    repos: tuple[str, ...] = ()  # extra repositories to enable (dnf)
    archive: str = ""  # mirror for an end-of-life release, used when the normal one fails
    notes: dict = field(default_factory=dict, compare=False)


FEDORA_ARCHIVE = "https://archives.fedoraproject.org/pub/archive/fedora/linux"
ROOTS = [
    Root("rocky8", "docker.io/rockylinux/rockylinux:8", "dnf", 1, ("powertools",)),
    Root("rocky9", "docker.io/rockylinux/rockylinux:9", "dnf", 1, ("crb",)),
    Root("rocky10", "docker.io/rockylinux/rockylinux:10", "dnf", 1, ("crb",)),
    Root("debian11", "docker.io/library/debian:11", "apt", 1, archive="http://archive.debian.org/debian"),
    Root("debian12", "docker.io/library/debian:12", "apt", 1),
    Root("debian13", "docker.io/library/debian:13", "apt", 1),
    Root("ubuntu20.04", "docker.io/library/ubuntu:20.04", "apt", 1),
    Root("ubuntu22.04", "docker.io/library/ubuntu:22.04", "apt", 1),
    Root("ubuntu24.04", "docker.io/library/ubuntu:24.04", "apt", 1),
    Root("ubuntu26.04", "docker.io/library/ubuntu:26.04", "apt", 1),
    Root("al2023", "docker.io/library/amazonlinux:2023", "dnf", 1),
    Root("leap15.6", "docker.io/opensuse/leap:15.6", "zypper", 1),
    Root("fedora45", "docker.io/library/fedora:45", "dnf", 1),
    *[Root(f"fedora{v}", f"docker.io/library/fedora:{v}", "dnf", 2, archive=FEDORA_ARCHIVE) for v in range(29, 45)],
    Root("manylinux2014", "quay.io/pypa/manylinux2014_x86_64:latest", "none", 0),
]
BY_NAME = {r.name: r for r in ROOTS}


def roots_dir() -> Path:
    if os.environ.get("BINCFI_ROOTS"):
        return Path(os.environ["BINCFI_ROOTS"])
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg and xdg.startswith("/") else Path.home() / ".cache"
    return base / "bincfi" / "roots"


def root_path(name: str) -> Path:
    return roots_dir() / name


def record_path(name: str) -> Path:
    return roots_dir() / f"{name}.json"


def venv_path() -> Path:
    """BINCFI_ROOTS_VENV, or _venv beside the roots. An environment is made from one checkout
    (editable): a copy of the checkout, run while the original changes, needs its own."""
    return Path(os.environ.get("BINCFI_ROOTS_VENV") or roots_dir() / "_venv")


# -- registry ---------------------------------------------------------------------------------

ACCEPT_INDEX = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)
GZIP_LAYERS = {"application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.docker.image.rootfs.diff.tar.gzip"}
PLAIN_LAYERS = {"application/vnd.oci.image.layer.v1.tar", "application/vnd.docker.image.rootfs.diff.tar"}


class Registry:
    """Anonymous pulls from an OCI registry (Docker Hub, quay.io, ...)."""

    def __init__(self, host: str, repo: str):
        self.host = "registry-1.docker.io" if host == "docker.io" else host
        self.repo = repo
        self.token: str | None = None

    def open(self, path: str, accept: str | None = None):
        url = f"https://{self.host}/v2/{self.repo}/{path}"
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        if accept:
            req.add_header("Accept", accept)
        if self.token:
            # Not sent on redirects: blobs redirect to a CDN that rejects a second credential.
            req.add_unredirected_header("Authorization", f"Bearer {self.token}")
        try:
            return urllib.request.urlopen(req, timeout=120)
        except urllib.error.HTTPError as e:
            if e.code == 401 and self.token is None:
                self.token = self._token(e.headers.get("WWW-Authenticate", ""))
                return self.open(path, accept)
            raise

    def _token(self, challenge: str) -> str:
        params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        if "realm" not in params:
            raise RuntimeError(f"{self.host}: unexpected authentication challenge {challenge!r}")
        query = urllib.parse.urlencode({k: params[k] for k in ("service", "scope") if k in params})
        req = urllib.request.Request(f"{params['realm']}?{query}", headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=60) as r:
            body = json.load(r)
        return body.get("token") or body["access_token"]

    def manifest(self, ref: str) -> tuple[dict, str]:
        """The linux/amd64 image manifest for a tag or digest, and its digest."""
        with self.open(f"manifests/{ref}", ACCEPT_INDEX) as r:
            digest = r.headers.get("Docker-Content-Digest", "")
            body = json.load(r)
        if "manifests" in body:  # an index: pick the platform
            for m in body["manifests"]:
                p = m.get("platform", {})
                if p.get("os") == "linux" and p.get("architecture") == "amd64" and not p.get("variant"):
                    return self.manifest(m["digest"])
            raise RuntimeError(f"{self.repo}:{ref}: no linux/amd64 image")
        return body, digest

    def blob(self, digest: str, dest: Path) -> Path:
        """Download a blob into `dest` (once), checking its digest."""
        if dest.is_file():
            return dest
        algo, want = digest.split(":", 1)
        if algo != "sha256":
            raise RuntimeError(f"unsupported digest {digest}")
        h = hashlib.sha256()
        tmp = dest.with_suffix(".part")
        with self.open(f"blobs/{digest}") as r, open(tmp, "wb") as f:
            while chunk := r.read(1 << 20):
                h.update(chunk)
                f.write(chunk)
        if h.hexdigest() != want:
            tmp.unlink()
            raise RuntimeError(f"blob {digest}: digest mismatch")
        tmp.rename(dest)
        return dest


def parse_image(image: str) -> tuple[str, str, str]:
    host, _, rest = image.partition("/")
    repo, _, tag = rest.rpartition(":")
    return host, repo, tag


# -- unpacking --------------------------------------------------------------------------------


def resolve(root: Path, rel: str, follow_last: bool = True) -> Path:
    """`rel` inside `root`, following symbolic links as a chroot to `root` would: absolute
    targets restart at `root` and `..` stops there, so the result never leaves `root`."""
    queue = [p for p in rel.split("/") if p not in ("", ".")]
    cur: list[str] = []
    hops = 0
    while queue:
        part = queue.pop(0)
        if part == "..":
            if cur:
                cur.pop()
            continue
        p = root.joinpath(*cur, part)
        if p.is_symlink() and (follow_last or queue):
            hops += 1
            if hops > 64:
                raise RuntimeError(f"{rel}: too many symbolic links")
            target = os.readlink(p)
            if target.startswith("/"):
                cur = []
            queue = [x for x in target.split("/") if x not in ("", ".")] + queue
            continue
        cur.append(part)
    return root.joinpath(*cur)


def _remove(p: Path) -> None:
    if p.is_symlink() or p.is_file():
        p.unlink()
    elif p.is_dir():
        shutil.rmtree(p)
    elif os.path.lexists(p):
        p.unlink()


def _members(blob: Path, media_type: str):
    if media_type in GZIP_LAYERS:
        return tarfile.open(fileobj=gzip.open(blob, "rb"), mode="r|")
    if media_type in PLAIN_LAYERS:
        return tarfile.open(blob, mode="r|")
    raise RuntimeError(f"unsupported layer type {media_type}")


def unpack_layer(root: Path, blob: Path, media_type: str) -> None:
    """Apply one image layer to `root`: whiteouts first (they hide only lower layers), then
    the layer's own entries. Ownership is not kept (everything belongs to the caller, uid 0
    inside the root's user namespace); set-id bits are dropped; owner rw(x) is added so
    later layers and the package manager can replace files."""
    with _members(blob, media_type) as tar:
        for m in tar:
            base = os.path.basename(m.name.rstrip("/"))
            if not base.startswith(".wh."):
                continue
            parent = resolve(root, os.path.dirname(m.name.strip("/")))
            if base == ".wh..wh..opq":
                if parent.is_dir():
                    for child in parent.iterdir():
                        _remove(child)
            elif base[4:] not in ("", ".", ".."):
                _remove(parent / base[4:])
    dirs: list[tuple[Path, int]] = []
    with _members(blob, media_type) as tar:
        for m in tar:
            name = m.name.strip("/")
            base = os.path.basename(name)
            if not name or base.startswith(".wh.") or base in (".", ".."):
                continue
            parent = resolve(root, os.path.dirname(name))
            parent.mkdir(parents=True, exist_ok=True)
            dest = parent / base
            mode = m.mode & 0o777
            if m.isdir():
                if os.path.lexists(dest) and not dest.is_dir():
                    _remove(dest)
                dest.mkdir(exist_ok=True)
                os.chmod(dest, mode | 0o700)
                dirs.append((dest, m.mtime))
                continue
            if os.path.lexists(dest):
                _remove(dest)
            if m.isreg():
                src = tar.extractfile(m)
                fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as f:
                    shutil.copyfileobj(src, f)
                os.chmod(dest, mode | 0o600)
            elif m.issym():
                os.symlink(m.linkname, dest)
            elif m.islnk():
                target = resolve(root, m.linkname.strip("/"), follow_last=False)
                if target.is_file() and not target.is_symlink():
                    os.link(target, dest)
                else:
                    continue
            else:  # device nodes and fifos: /dev is mounted from the host
                continue
            os.utime(dest, (m.mtime, m.mtime), follow_symlinks=False)
    for d, mtime in reversed(dirs):
        os.utime(d, (mtime, mtime))


# -- running inside a root ----------------------------------------------------------------------

ROOT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def run_in_root(
    name: str,
    argv: list[str],
    binds: list[tuple[Path, Path]] = (),
    env: dict[str, str] | None = None,
    cwd: str = "/",
    check: bool = False,
    capture: bool = False,
) -> subprocess.CompletedProcess:
    """Run `argv` inside root `name`: a new user (uid 0 = the caller), mount and pid namespace,
    the host's /dev and /sys and a fresh /proc mounted into the root, `binds` (host path,
    path inside) mounted, then chroot. The environment is `env` only, plus PATH and HOME."""
    root = root_path(name)
    if not root.is_dir():
        raise SystemExit(f"{name}: not fetched (scripts/roots.py fetch {name})")
    q = lambda s: "'" + str(s).replace("'", "'\\''") + "'"  # noqa: E731
    lines = ["set -e", f"R={q(root)}"]
    for d in ("dev", "proc", "sys", "tmp"):
        lines.append(f'mkdir -p "$R/{d}"')
    lines += ['mount --rbind /dev "$R/dev"', 'mount -t proc proc "$R/proc"', 'mount --rbind /sys "$R/sys"']
    for src, dst in binds:
        lines.append(f'mkdir -p "$R"{q(dst)}')
        lines.append(f'mount --rbind {q(src)} "$R"{q(dst)}')
    full_env = {"PATH": ROOT_PATH, "HOME": "/root", "LANG": "C.UTF-8", "TERM": os.environ.get("TERM", "dumb")}
    full_env.update(env or {})
    env_args = " ".join(q(f"{k}={v}") for k, v in full_env.items())
    lines.append(f'exec chroot "$R" /usr/bin/env -i {env_args} /bin/sh -c \'cd "$0" && exec "$@"\' {q(cwd)} "$@"')
    cmd = ["unshare", "--user", "--map-root-user", "--mount", "--pid", "--fork", "--kill-child", "/bin/sh", "-c", "\n".join(lines), "sh", *argv]
    return subprocess.run(cmd, check=check, capture_output=capture, text=capture)


def shell_in_root(name: str, script: str, **kw) -> subprocess.CompletedProcess:
    return run_in_root(name, ["/bin/sh", "-c", script], **kw)


# -- fetching ------------------------------------------------------------------------------------


# Only uid and gid 0 are mapped inside a root, so a chown to any other id fails with EINVAL, and
# rpm aborts a package that gives a file another owner (gcc-toolset's var/spool/mail, group mail).
# During package installs this preload takes such a chown as done, leaving root as the owner, as
# rootless podman's ignore_chown_errors does. Freestanding (raw system calls; only
# __errno_location from libc), so one build works with every root's glibc.
IGNORE_CHOWN_SOURCE = r"""
extern int *__errno_location(void);
static long sys5(long n, long a, long b, long c, long d, long e) {
    long r;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
    return r;
}
static int done(long r) {
    if (r == -22) return 0; /* EINVAL: the id is not mapped in this namespace */
    if (r < 0) { *__errno_location() = (int)-r; return -1; }
    return (int)r;
}
int chown(const char *p, unsigned u, unsigned g) { return done(sys5(92, (long)p, u, g, 0, 0)); }
int fchown(int fd, unsigned u, unsigned g) { return done(sys5(93, fd, u, g, 0, 0)); }
int lchown(const char *p, unsigned u, unsigned g) { return done(sys5(94, (long)p, u, g, 0, 0)); }
int fchownat(int fd, const char *p, unsigned u, unsigned g, int fl) { return done(sys5(260, fd, (long)p, u, g, fl)); }
"""
IGNORE_CHOWN = "/tmp/.bincfi-ignore-chown.so"  # inside the root, during installs only


def put_ignore_chown(root: Path) -> None:
    out = roots_dir() / "_ignore_chown.so"
    if not out.exists():
        src = out.with_suffix(".c")
        src.write_text(IGNORE_CHOWN_SOURCE)
        subprocess.run(["gcc", "-shared", "-fPIC", "-nostdlib", "-O2", "-fno-stack-protector", "-o", out, src], check=True)
    shutil.copyfile(out, root / IGNORE_CHOWN.lstrip("/"))


def install_script(r: Root, use_archive: bool) -> str:
    if r.pm == "apt":
        prep = ""
        if use_archive and r.archive:
            prep = (
                "for f in /etc/apt/sources.list /etc/apt/sources.list.d/*; do [ -f \"$f\" ] && "
                f"sed -i -E 's#https?://(deb|security)\\.debian\\.org/debian(-security)?#{r.archive}\\2#g' \"$f\"; done; "
                "sed -i '/-updates/d' /etc/apt/sources.list 2>/dev/null || true; "
            )
        return (
            "echo 'APT::Sandbox::User \"root\";' > /etc/apt/apt.conf.d/99bincfi-sandbox && "
            + prep
            + "apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "
            + APT
        )
    if r.pm == "dnf":
        prep = ""
        if use_archive and r.archive:
            prep = (
                "for f in /etc/yum.repos.d/fedora.repo /etc/yum.repos.d/fedora-updates.repo; do "
                "sed -i -E 's/^metalink=/#metalink=/; s/^#?baseurl=/baseurl=/' \"$f\"; done; "
                f"sed -i -E 's#^baseurl=.*#baseurl={r.archive}/releases/$releasever/Everything/$basearch/os/#' /etc/yum.repos.d/fedora.repo; "
                f"sed -i -E 's#^baseurl=.*#baseurl={r.archive}/updates/$releasever/Everything/$basearch/#' /etc/yum.repos.d/fedora-updates.repo; "
                "rm -f /etc/yum.repos.d/fedora-cisco-openh264.repo /etc/yum.repos.d/fedora-updates-testing*.repo /etc/yum.repos.d/fedora-modular.repo /etc/yum.repos.d/fedora-updates-modular.repo; "
            )
        enable = " ".join(f"--enablerepo={x}" for x in r.repos)
        pm = "dnf"
        # --allowerasing: container images ship coreutils-single, whose programs are scripts
        # (`#!/usr/bin/coreutils --coreutils-prog-shebang=true`); installed systems have coreutils
        return f"{prep}{pm} -y -q --setopt=install_weak_deps=False {enable} install --allowerasing {DNF}"
    if r.pm == "zypper":
        return f"zypper --non-interactive --quiet install --no-recommends {ZYPPER}"
    raise ValueError(r.pm)


def extras_script(r: Root) -> str:
    """Install EXTRAS[r.pm] all at once, or one by one when that fails; print `missing: PKG`
    for each package the release does not have. Mirrors were switched to the archive, if
    needed, when the root was fetched."""
    pkgs = EXTRAS[r.pm]
    if r.pm == "apt":
        update, one = "apt-get update -q", "DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends"
    elif r.pm == "dnf":
        enable = " ".join(f"--enablerepo={x}" for x in r.repos)
        update, one = "true", f"dnf -y -q --setopt=install_weak_deps=False {enable} install"
    else:
        update, one = "zypper --non-interactive --quiet refresh", "zypper --non-interactive --quiet install --no-recommends"
    return (
        f"{update} && {{ {one} {pkgs} || for p in {pkgs}; do {one} $p || echo \"missing: $p\"; done; }}"
    )


VERSIONS = {
    "os": ". /etc/os-release && echo \"$PRETTY_NAME\"",
    "glibc": "getconf GNU_LIBC_VERSION | cut -d' ' -f2",
    "gcc": "gcc -dumpfullversion -dumpversion",
    "binutils": "as --version | head -1",
    "clang": "clang --version | head -1",
}


def fetch(r: Root, keep: bool = False) -> None:
    base = roots_dir()
    blobs = base / "_blobs"
    blobs.mkdir(parents=True, exist_ok=True)
    root = root_path(r.name)
    host, repo, tag = parse_image(r.image)
    reg = Registry(host, repo)
    manifest, digest = reg.manifest(tag)
    print(f"{r.name}: {r.image} {digest}", flush=True)
    if root.exists() and not keep:
        _make_writable(root)
        shutil.rmtree(root)
    if not root.exists():
        root.mkdir(parents=True)
        for layer in manifest["layers"]:
            blob = reg.blob(layer["digest"], blobs / layer["digest"].replace(":", "-"))
            unpack_layer(root, blob, layer["mediaType"])
    resolv = root / "etc" / "resolv.conf"
    if os.path.lexists(resolv):
        resolv.unlink()
    shutil.copyfile("/etc/resolv.conf", resolv)
    (root / "tmp").mkdir(exist_ok=True)
    os.chmod(root / "tmp", 0o1777)
    image_path = ""
    if r.pm == "none":  # a build root: the image has its toolchain, on the image's own PATH
        cfg = manifest["config"]["digest"]
        with open(reg.blob(cfg, blobs / cfg.replace(":", "-"))) as f:
            env = json.load(f).get("config", {}).get("Env") or []
        image_path = next((e[5:] for e in env if e.startswith("PATH=")), "")
    else:
        put_ignore_chown(root)
        preload = {"LD_PRELOAD": IGNORE_CHOWN}
        ok = shell_in_root(r.name, install_script(r, False), env=preload).returncode == 0
        if not ok and r.archive:
            print(f"{r.name}: retrying with the archive mirror", flush=True)
            ok = shell_in_root(r.name, install_script(r, True), env=preload).returncode == 0
        (root / IGNORE_CHOWN.lstrip("/")).unlink()
        if not ok:
            raise SystemExit(f"{r.name}: installing the toolchain failed")
    rec = {"name": r.name, "image": r.image, "digest": digest, "tier": r.tier, "fetched": time.strftime("%Y-%m-%d")}
    if image_path:
        rec["path"] = image_path
    for key, cmd in VERSIONS.items():
        p = shell_in_root(r.name, cmd, capture=True, env={"PATH": image_path or ROOT_PATH})
        rec[key] = p.stdout.strip() if p.returncode == 0 else None
    record_path(r.name).write_text(json.dumps(rec, indent=2) + "\n")
    print(f"{r.name}: glibc {rec['glibc']}, gcc {rec['gcc']}, {rec['binutils']}, {rec['clang']}", flush=True)


def extras(r: Root) -> None:
    root = root_path(r.name)
    if not root.exists():
        raise SystemExit(f"{r.name}: not fetched")
    resolv = root / "etc" / "resolv.conf"
    if os.path.lexists(resolv):
        resolv.unlink()
    shutil.copyfile("/etc/resolv.conf", resolv)
    put_ignore_chown(root)
    try:
        p = shell_in_root(r.name, extras_script(r), env={"LD_PRELOAD": IGNORE_CHOWN}, capture=True)
    finally:
        (root / IGNORE_CHOWN.lstrip("/")).unlink()
    log = roots_dir() / f"{r.name}.extras.log"
    log.write_text(p.stdout + p.stderr)
    missing = re.findall(r"^missing: (\S+)$", p.stdout, re.M)
    rec = json.loads(record_path(r.name).read_text())
    rec["extras"] = {"installed": time.strftime("%Y-%m-%d"), "missing": missing}
    record_path(r.name).write_text(json.dumps(rec, indent=2) + "\n")
    print(f"{r.name}: extras installed" + (f", missing: {' '.join(missing)}" if missing else "") + f" ({log})", flush=True)


def _make_writable(root: Path) -> None:
    for d, dirnames, _ in os.walk(root):
        for x in dirnames:
            p = Path(d) / x
            if not p.is_symlink():
                os.chmod(p, 0o700 | (p.stat().st_mode & 0o777))


# -- the portable environment --------------------------------------------------------------------


def uv() -> str:
    found = shutil.which("uv") or str(Path.home() / ".local" / "bin" / "uv")
    if not Path(found).exists():
        raise SystemExit("needs uv")
    return found


def make_venv() -> Path:
    """uv's standalone CPython 3.12 (built for glibc >= 2.17) and an environment with binCFI
    (editable, from this checkout) and pytest."""
    subprocess.run([uv(), "python", "install", "3.12"], check=True)
    py = subprocess.run([uv(), "python", "find", "--managed-python", "3.12"], check=True, capture_output=True, text=True).stdout.strip()
    venv = venv_path()
    subprocess.run([uv(), "venv", "--clear", "--python", py, str(venv)], check=True)
    subprocess.run([uv(), "pip", "install", "--python", str(venv / "bin" / "python"), "-e", str(REPO), "pytest>=8"], check=True)
    return venv


def python_home(venv: Path) -> Path:
    """The directory of the CPython installation `venv` was made from."""
    cfg = (venv / "pyvenv.cfg").read_text()
    home = Path(re.search(r"^home\s*=\s*(.+)$", cfg, re.M).group(1).strip())
    return home.parent


def root_search_path(name: str) -> str:
    """PATH inside the root: the image's own for a build root, else the usual one."""
    rec = record_path(name)
    return (json.loads(rec.read_text()).get("path") if rec.exists() else None) or ROOT_PATH


def test_binds(name: str, corpus_from: str | None = None) -> list[tuple[Path, Path]]:
    venv = venv_path()
    if not (venv / "bin" / "python").exists():
        raise SystemExit("no environment yet (scripts/roots.py venv)")
    if corpus_from and not root_path(corpus_from).is_dir():
        raise SystemExit(f"{corpus_from}: not fetched")
    work = roots_dir() / f"{corpus_from or name}.work"
    corpus = work / "corpus-build"
    corpus.mkdir(parents=True, exist_ok=True)
    (REPO / "tests" / "corpus" / "build").mkdir(exist_ok=True)
    home = python_home(venv)
    return [(REPO, REPO), (venv, venv), (home, home), (corpus, REPO / "tests" / "corpus" / "build")]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    li = sub.add_parser("list", help="known roots and what is fetched")
    li.add_argument("--tier", choices=["0", "1", "2", "all"], help="only these (all: tiers 1 and 2)")
    li.add_argument("--json", action="store_true", help="their names as a JSON array (the CI matrix)")
    f = sub.add_parser("fetch", help="pull an image, unpack it, install the toolchain")
    f.add_argument("names", nargs="*")
    f.add_argument("--tier", choices=["1", "2", "all"])
    f.add_argument("--keep", action="store_true", help="keep an unpacked root, only reinstall the toolchain")
    e = sub.add_parser("extras", help="install the packages the opt-in suites need")
    e.add_argument("names", nargs="*")
    e.add_argument("--tier", choices=["1", "2", "all"])
    sub.add_parser("venv", help="the portable Python environment for running binCFI inside roots")
    r = sub.add_parser("run", help="run a command inside a root (default: a shell)")
    r.add_argument("name")
    r.add_argument("--corpus-from", metavar="OTHER", help="mount OTHER's corpus build instead of the root's own")
    r.add_argument("argv", nargs=argparse.REMAINDER)
    t = sub.add_parser("pytest", help="run the test suite inside a root")
    t.add_argument("name")
    t.add_argument("--corpus-from", metavar="OTHER", help="mount OTHER's corpus build instead of the root's own")
    t.add_argument("args", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    if a.cmd in ("run", "pytest"):  # after NAME, argparse leaves --corpus-from in the remainder
        rest = a.argv if a.cmd == "run" else a.args
        if rest[:1] == ["--corpus-from"] and len(rest) > 1:
            a.corpus_from, rest = rest[1], rest[2:]
        elif rest[:1] and rest[0].startswith("--corpus-from="):
            a.corpus_from, rest = rest[0].split("=", 1)[1], rest[1:]
        if a.cmd == "run":
            a.argv = rest
        else:
            a.args = rest

    if a.cmd == "list":
        shown = [x for x in ROOTS if not a.tier or (a.tier == "all" and x.tier) or str(x.tier) == a.tier]
        if a.json:
            print(json.dumps([x.name for x in shown]))
            return 0
        for x in shown:
            rec = json.loads(record_path(x.name).read_text()) if record_path(x.name).exists() else None
            state = f"glibc {rec['glibc']}, gcc {rec['gcc']}" if rec else "-"
            print(f"{x.name:12} tier {x.tier}  {x.image:40} {state}")
        return 0
    if a.cmd in ("fetch", "extras"):
        names = list(a.names)
        if a.tier:
            names += [x.name for x in ROOTS if (a.tier == "all" and x.tier) or str(x.tier) == a.tier]
        if not names:
            ap.error("name a root or a tier")
        failed = []
        for n in dict.fromkeys(names):
            if n not in BY_NAME:
                ap.error(f"unknown root {n}")
            try:
                fetch(BY_NAME[n], keep=a.keep) if a.cmd == "fetch" else extras(BY_NAME[n])
            except (Exception, SystemExit) as e:  # one failure must not stop the others
                print(f"{n}: FAILED: {e}", file=sys.stderr, flush=True)
                failed.append(n)
        if failed:
            print(f"failed: {' '.join(failed)}", file=sys.stderr)
        return 1 if failed else 0
    if a.cmd == "venv":
        print(make_venv())
        return 0
    if a.cmd == "run":
        argv = [x for x in a.argv if x != "--"] or ["/bin/sh"]
        binds = test_binds(a.name, a.corpus_from) if venv_path().exists() else []
        return run_in_root(a.name, argv, binds=binds, env={"PATH": f"{venv_path()}/bin:{root_search_path(a.name)}"}).returncode
    if a.cmd == "pytest":
        venv = venv_path()
        args = [x for x in a.args if x != "--"] if a.args[:1] == ["--"] else a.args
        argv = [str(venv / "bin" / "python"), "-m", "pytest", "-p", "no:cacheprovider", *args]
        return run_in_root(a.name, argv, binds=test_binds(a.name, a.corpus_from),
                           env={"PATH": f"{venv}/bin:{root_search_path(a.name)}"}, cwd=str(REPO)).returncode
    return 2


if __name__ == "__main__":
    sys.exit(main())

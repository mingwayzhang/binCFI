# SPDX-License-Identifier: BSD-2-Clause
"""The functionality app suite (docs/design.md, "Functionality app suite"), CLI part: real
programs run as a whole process under the binCFI loader, every module rewritten, in `deny`
mode (a module missing from the store stops the process). Each scenario runs the original
and the protected program in identical scratch directories and compares exit codes, stdout,
stderr and the files they write. The protected program runs twice: through the loader
(`bincfi run`), and directly as its rewritten copy, which the kernel starts with the binCFI
loader from its PT_INTERP (argv[0] stays the original path).

Programs started by a protected process run unprotected until M5 (exec following), so each
step runs the program under test directly; scenarios avoid features that spawn children.

Run with `uv run pytest --apps tests/apps`.
"""

from __future__ import annotations

import http.server
import os
import shutil
import subprocess
import threading
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path

import pytest

from tests.apps.conftest import NM_PLUGIN, SCENARIOS, SYSTEM_PATH, installed, selected

pytestmark = pytest.mark.apps

CORPUS_PROGRAM = Path(__file__).resolve().parents[1] / "corpus" / "build" / "gcc-pie-O2" / "exceptions"


@dataclass
class Scenario:
    name: str
    program: str
    steps: list[list[str]]
    files: dict[str, bytes] = field(default_factory=dict)
    outputs: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    stdin: bytes | None = None
    modes: dict[str, int] = field(default_factory=dict)  # file modes other than 0644


# -- inputs ----------------------------------------------------------------------------------

BASH_SCRIPT = r"""
set -eu
fib() { local a=0 b=1 i t; for ((i = 0; i < $1; i++)); do t=$((a + b)); a=$b; b=$t; done; echo "$a"; }
fib 90
declare -A count
text="the quick brown fox jumps over the lazy dog the end"
for w in $text; do count[$w]=$(( ${count[$w]:-0} + 1 )); done
for w in the fox end cat; do printf '%-5s %d\n' "$w" "${count[$w]:-0}"; done
s="Hello, World"; echo "${s,,} ${s^^} ${s//o/0} ${#s} ${s:7:5}"
if [[ $s =~ ^([A-Z][a-z]+),\ ([A-Z][a-z]+)$ ]]; then echo "${BASH_REMATCH[2]} ${BASH_REMATCH[1]}"; fi
mapfile -t lines <<'EOF'
gamma
alpha
beta
EOF
printf '%s|' "${lines[@]}"; echo
case "${lines[1]}" in a*) echo starts-with-a ;; *) echo other ;; esac
printf '%05.2f %x %o %e\n' 3.14159 255 8 12345.678
{ for i in {1..5}; do echo "line $i"; done; } > out.txt
while IFS= read -r l; do echo "read: $l"; done < out.txt
trap 'echo trapped' USR1; kill -USR1 $$
echo $(( (1 << 40) % 997 ))
"""

# M5: a protected program's children run protected (exec following). check.sh prints
# UNPROTECTED if grep, the last child in its chain, does not have the store mapped; the
# original run has no BINCFI_STORE and prints nothing, so the outputs differ exactly when a
# child escaped.
CHECK_SH = '#!/bin/sh\n[ -z "${BINCFI_STORE:-}" ] || grep -q "$BINCFI_STORE" /proc/self/maps || echo UNPROTECTED\n'
CHILD_SH = '#!/bin/sh\necho "script $*"\n./check.sh\n'
CHILDREN_SCRIPT = r"""
set -eu
printf 'b\na\nc\na\n' | sort | uniq -c | sort -rn | head -2
./check.sh
./child.sh x y
perl -e 'system("sh", "-c", "echo from perl; ./check.sh") == 0 or die'
python3 -I -c 'import subprocess; print(subprocess.run(["tr", "a-z", "A-Z"], input=b"py\n", stdout=subprocess.PIPE).stdout.decode(), end="")'
python3 -I -c 'import subprocess; subprocess.run(["./check.sh"], check=True)'
env LC_ALL=C sh -c 'echo via env; ./check.sh'
echo "$(cat child.sh | wc -l) lines"
"""

PERL_SCRIPT = r"""
use strict; use warnings;
use POSIX qw(floor ceil strftime);
use List::Util qw(sum max first);
use Data::Dumper; $Data::Dumper::Sortkeys = 1; $Data::Dumper::Indent = 1;
use Storable qw(dclone freeze thaw);
use Digest::MD5 qw(md5_hex); use Digest::SHA qw(sha256_hex);
use MIME::Base64; use Encode qw(encode decode);
use Time::Local qw(timegm);
my %h = map { $_ => length } qw(alpha beta gamma delta);
print join(",", map { "$_=$h{$_}" } sort keys %h), "\n";
my $t = "the quick brown fox"; (my $u = $t) =~ s/(\w+)/\u$1/g; print "$u\n";
my @w = sort { length($a) <=> length($b) or $a cmp $b } split / /, $t; print "@w\n";
print sum(1..100), " ", max(3, 9, 4), " ", (first { $_ > 3 } 1..10), "\n";
print floor(-2.5), " ", ceil(2.1), " ", strftime("%Y-%m-%d", gmtime(86400 * 365)), "\n";
print Dumper(dclone({ list => [1, 2, { x => 'y' }], n => 42 }));
print Dumper(thaw(freeze([qw(a b c)])));
print md5_hex("binCFI"), " ", sha256_hex("binCFI"), "\n";
print encode_base64(pack("N n C a4", 1, 2, 3, "abcd"));
my $s = decode("UTF-8", "\xc3\xa9t\xc3\xa9"); print length($s), " ", encode("UTF-8", uc $s), "\n";
print timegm(0, 0, 0, 1, 0, 2000), "\n";
my @fib = (0, 1); push @fib, $fib[-1] + $fib[-2] while @fib < 50; print "$fib[-1]\n";
my $counter = do { my $c = 0; sub { return ++$c } }; $counter->() for 1..4; print $counter->(), "\n";
eval { die { code => 7 } }; print "caught $@->{code}\n";
my @n = ("a1b22c333" =~ /(\d+)/g); print "@n\n";
open(my $fh, ">", "out.txt") or die; printf $fh "%d %.3f\n", $_, sqrt($_) for 1..5; close $fh;
my %m; $m{$_ % 7}++ for 1..1000; print join(" ", map { "$_:$m{$_}" } sort keys %m), "\n";
"""

# `python3 -X perf` (3.12 and later): calls go through trampolines in JIT memory, the
# cpython-perf engine; app_runtime opts python3 in (`bincfi jit enable`). Older Pythons
# ignore the option. The perf map file goes, as it is written outside the scratch directory.
PYTHON_PERF = r"""
import os, sys
def fib(n): return n if n < 2 else fib(n - 1) + fib(n - 2)
print("perf trampoline", getattr(sys, "is_stack_trampoline_active", lambda: None)(), "fib", fib(22))
try:
    os.unlink(f"/tmp/perf-{os.getpid()}.map")
except OSError:
    pass
"""

PYTHON_SCRIPT = r"""
import array, base64, bisect, bz2, collections, csv, ctypes, datetime, decimal, difflib
import fractions, functools, hashlib, heapq, hmac, io, itertools, json, lzma, pickle, re
import sqlite3, ssl, statistics, struct, textwrap, threading, unicodedata, zlib
import xml.etree.ElementTree as ET

out = {}
out["json"] = json.loads(json.dumps({"a": [1, 2.5, None, "x"]}))
out["re"] = re.sub(r"(\w+)@(\w+)", r"\2 at \1", "user@example and admin@host")
out["decimal"] = str(decimal.Decimal(1) / decimal.Decimal(7))
out["fraction"] = str(fractions.Fraction(3, 4) + fractions.Fraction(5, 6))
out["stats"] = [statistics.mean(range(100)), statistics.median([5, 1, 9, 3])]
out["hashes"] = [hashlib.sha256(b"binCFI").hexdigest(), hashlib.blake2b(b"x").hexdigest()[:32],
                 hmac.new(b"k", b"m", "sha1").hexdigest()]
data = b"binCFI " * 1000
out["compress"] = [len(zlib.compress(data)), len(bz2.compress(data)), len(lzma.compress(data))]
assert zlib.decompress(zlib.compress(data)) == data and bz2.decompress(bz2.compress(data)) == data
out["struct"] = base64.b64encode(struct.pack("<IhQd", 1, -2, 3, 4.5)).decode()
out["array"] = array.array("i", range(10)).tobytes().hex()[:40]
out["heap"] = heapq.nsmallest(3, [9, 4, 7, 1, 8])
out["bisect"] = bisect.bisect([1, 3, 5, 7], 4)
out["perm"] = len(list(itertools.permutations(range(6))))
out["counter"] = collections.Counter("abracadabra").most_common(3)
out["unicode"] = [unicodedata.name("é"), unicodedata.normalize("NFD", "é").encode().hex()]
out["date"] = (datetime.date(2024, 2, 29) + datetime.timedelta(days=365)).isoformat()
out["pickle"] = pickle.loads(pickle.dumps({"k": (1, 2)}))["k"]
out["textwrap"] = textwrap.wrap("the quick brown fox jumps over the lazy dog", 12)
out["diff"] = list(difflib.unified_diff(["a", "b", "c"], ["a", "x", "c"], lineterm=""))
root = ET.fromstring("<r><i n='1'>one</i><i n='2'>two</i></r>")
out["xml"] = [(i.get("n"), i.text) for i in root.iter("i")]
f = io.StringIO(); csv.writer(f).writerows([["a", "b,c"], [1, 2]]); out["csv"] = f.getvalue()
db = sqlite3.connect(":memory:")
db.execute("create table t(k integer primary key, v text)")
db.executemany("insert into t(v) values (?)", [(str(i) * 3,) for i in range(500)])
out["sqlite"] = db.execute("select count(*), sum(length(v)), max(v) from t").fetchone()
out["ssl"] = ssl.OPENSSL_VERSION.split()[0]
libc = ctypes.CDLL(None)
out["ctypes"] = [libc.abs(-5), ctypes.sizeof(ctypes.c_long)]
results = []
def work(n):
    results.append(functools.reduce(lambda a, b: a ^ b, range(n * 10000)))
ts = [threading.Thread(target=work, args=(i,)) for i in range(1, 5)]
[t.start() for t in ts]; [t.join() for t in ts]
out["threads"] = sorted(results)
try:
    {}["missing"]
except KeyError as e:
    out["exception"] = repr(e)
with open("out.json", "w") as fh:
    json.dump(out, fh, indent=1, sort_keys=True)
print(len(out), "checks")
"""

VIM_INPUT = b"".join(f"{w} line {i}\n".encode() for i, w in enumerate(
    ["foo", "#comment", "bar", "foo", "baz", "#another", "qux", "foo bar foo"] * 4))

AS_SOURCE = b"""
    .text
    .globl _start
_start:
    lea msg(%rip), %rsi
    mov $1, %edi
    mov $len, %edx
    mov $1, %eax
    syscall
    xor %edi, %edi
    mov $60, %eax
    syscall
    .data
msg: .ascii "assembled and linked\\n"
    .set len, . - msg
"""


def minimal_pdf(lines: list[str]) -> bytes:
    content = "BT /F1 12 Tf 72 720 Td 16 TL " + " ".join(f"({line}) '" for line in lines) + " ET"
    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R"
        " /Resources << /Font << /F1 5 0 R >> >> >>",
        f"<< /Length {len(content)} >>\nstream\n{content}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        "<< /Title (binCFI app suite) /Author (tests) >>",
    ]
    out = b"%PDF-1.4\n"
    offsets = []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n{body}\nendobj\n".encode()
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{off:010d} 00000 n \n".encode() for off in offsets)
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return out


# A man page with a table and an equation, for the groff programs (troff, grotty, tbl, eqn,
# preconv; all C++).
MAN_SOURCE = r""".TH BINCFI 1 "2026-01-01" "binCFI" "Test Commands"
.SH NAME
bincfi \- control-flow integrity for binaries
.SH SYNOPSIS
.B bincfi
.RI [ options ] " command"
.SH DESCRIPTION
\fBbincfi\fP rewrites x86-64 ELF files.  It checks every
.I indirect
branch against the targets the analysis found, Gr\[u00FC]\[u00DF]e.
.TS
box tab(;);
l l n.
Kind;Table;Count
ret;RET;3903
icall;CALL;2050
tail;CALL;267
.TE
.EQ
x sup 2 + y sub i = { a over b } + sqrt { c }
.EN
.SH OPTIONS
.TP
.B \-o file
write the rewritten copy to
.IR file .
.SH "SEE ALSO"
.BR ld.so (8)
""".encode()

PIC_SOURCE = b'.PS\nbox "A"; arrow; circle "B"; arrow; ellipse "C"\n.PE\n'

UCONV_INPUT = "Grüße aus Köln — Ελληνικά, 日本語のテキスト, Привет мир\n".encode()

ICU_BUNDLE = b"""root {
  greeting { "Hello" }
  numbers:intvector { 1, 2, 3 }
  nested { inner { "x" } }
  bin:bin { a1b2c3 }
}
"""

# gdb reads this program's DWARF; its expression errors are C++ exceptions caught by gdb.
GDB_PROGRAM = b"""#include <stdexcept>
#include <string>
#include <vector>
struct shape { virtual ~shape() {} virtual double area() const = 0; std::string name; };
struct square : shape { double side = 2; double area() const override { return side * side; } };
int thrower(int n) { if (n > 2) throw std::runtime_error("too big"); return n; }
int main() { square s; std::vector<int> v{1, 2, 3}; try { thrower(v.size()); } catch (const std::exception&) {}
             return (int)s.area() - 4; }
"""

GDB_COMMANDS = ["print 6*7", "print 1 +", "python print(sum(range(10)))", "file prog", "info functions thrower",
                "ptype struct square", "info line thrower", "print nosuchvar", "info scope main",
                "python import gdb; print(gdb.lookup_type('square').sizeof)"]

SGDISK_CREATE = ["-o", "-U", "11111111-2222-3333-4444-555555555555",
                 "-n", "1:2048:+1M", "-u", "1:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "-t", "1:8300", "-c", "1:binCFI",
                 "-n", "2:0:+512K", "-u", "2:aaaaaaaa-bbbb-cccc-dddd-ffffffffffff", "-t", "2:ef00", "disk.img"]

LYNX_PAGE = """<!DOCTYPE html>
<html><head><title>binCFI &amp; lynx</title><meta charset="utf-8"><base href="http://example.invalid/docs/"></head>
<body>
<h1>Control-flow integrity</h1>
<h2>Entities &mdash; &copy; &lt;tag&gt; caf&eacute; &#x263A;</h2>
<p>A <em>paragraph</em> with <strong>bold</strong> text, a <a href="page.txt">relative link</a>
and an <a href="http://example.invalid/x?a=1&amp;b=2">absolute one</a>.</p>
<ul><li>one</li><li>two<ol><li>nested a</li><li>nested b</li></ol></li></ul>
<table border="1"><tr><th>name</th><th>calls</th></tr>
<tr><td>libc</td><td>13974</td></tr><tr><td>libstdc++</td><td>20046</td></tr></table>
<pre>  preformatted
    text</pre>
<form action="/s"><input type="text" name="q" value="query"><input type="submit" value="Go"></form>
<dl><dt>term</dt><dd>definition</dd></dl>
</body></html>
""".encode()

TEXT = b"".join(f"{i:04d} the quick brown fox jumps over the lazy dog\n".encode() for i in range(300))

GIT_ENV = {
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_AUTHOR_NAME": "binCFI tests",
    "GIT_AUTHOR_EMAIL": "tests@example.invalid",
    "GIT_COMMITTER_NAME": "binCFI tests",
    "GIT_COMMITTER_EMAIL": "tests@example.invalid",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}


@pytest.fixture(scope="module")
def keys(tmp_path_factory) -> dict[str, bytes]:
    """Keys made once by the original tools, read by both runs (signing is deterministic)."""
    d = tmp_path_factory.mktemp("keys")
    out = {}
    if shutil.which("openssl"):
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", d / "key.pem"], check=True, capture_output=True)
        out["key.pem"] = (d / "key.pem").read_bytes()
    if shutil.which("ssh-keygen"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "tests", "-f", d / "id"], check=True)
        out["id"], out["id.pub"] = (d / "id").read_bytes(), (d / "id.pub").read_bytes()
        # SSHSIG (-Y sign) is OpenSSH 8.1 and later (RHEL 8 has 8.0).
        (d / "probe").write_bytes(b"x")
        if subprocess.run(["ssh-keygen", "-Y", "sign", "-f", d / "id", "-n", "file", d / "probe"],
                          capture_output=True).returncode == 0:
            out["sshsig"] = b"yes"
    return out


@pytest.fixture(scope="module")
def made(tmp_path_factory) -> dict[str, bytes]:
    """Inputs made once by the original tools (a program with DWARF, troff output, a compiled
    ICU bundle), read by both runs."""
    d = tmp_path_factory.mktemp("made")
    out = {}
    (d / "prog.cc").write_bytes(GDB_PROGRAM)
    if shutil.which("g++") and subprocess.run(["g++", "-g", "-O0", "prog.cc", "-o", "prog"], cwd=d).returncode == 0:
        out["prog"] = (d / "prog").read_bytes()
    if shutil.which("troff"):
        env = dict(os.environ, LC_ALL="C.UTF-8")
        out["page.troff"] = subprocess.run(["troff", "-Tutf8", "-mandoc"], input=MAN_SOURCE, env=env,
                                           capture_output=True, check=True).stdout
    if shutil.which("genrb"):
        (d / "root.txt").write_bytes(ICU_BUNDLE)
        subprocess.run(["genrb", "-q", "-d", ".", "root.txt"], cwd=d, check=True)
        out["root.res"] = (d / "root.res").read_bytes()
    return out


@pytest.fixture(scope="module")
def http_url(tmp_path_factory):
    d = tmp_path_factory.mktemp("www")
    (d / "page.txt").write_bytes(TEXT)
    (d / "index.html").write_bytes(b"<html><body><a href='page.txt'>page</a></body></html>\n")

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=str(d)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


PROG = {name: progs[0] for name, (progs, _) in SCENARIOS.items()}


def scenarios(keys: dict[str, bytes], http_url: str, made: dict[str, bytes]) -> list[Scenario]:
    elf = CORPUS_PROGRAM.read_bytes() if CORPUS_PROGRAM.exists() else Path(installed("true")).read_bytes()
    pdf = minimal_pdf([f"line {i} of the binCFI app suite" for i in range(30)])
    return [
        Scenario("bash", PROG["bash"], [["-c", BASH_SCRIPT]], outputs=["out.txt"]),
        Scenario("children", PROG["children"], [["-c", CHILDREN_SCRIPT]], files={"child.sh": CHILD_SH.encode(), "check.sh": CHECK_SH.encode()},
                 modes={"child.sh": 0o755, "check.sh": 0o755}),
        Scenario("perl", PROG["perl"], [["script.pl"]], files={"script.pl": PERL_SCRIPT.encode()},
                 outputs=["out.txt"]),
        Scenario("python3", PROG["python3"], [["-I", "script.py"], ["-I", "-X", "perf", "perf.py"]],
                 files={"script.py": PYTHON_SCRIPT.encode(), "perf.py": PYTHON_PERF.encode()}, outputs=["out.json"]),
        Scenario("vim", PROG["vim"],
                 [["-es", "-u", "NONE", "-i", "NONE", "-N", "-c", "%s/foo/FOO/g", "-c", "g/^#/d", "-c", "sort u",
                   "-c", "2,4t$", "-c", "w out.txt", "-c", "q!", "in.txt"]],
                 files={"in.txt": VIM_INPUT}, outputs=["out.txt"]),
        Scenario("git", PROG["git"], [
            # not `init -b`: git < 2.28 (Ubuntu 20.04) has no -b; older gits ignore this key
            ["-c", "init.defaultBranch=main", "init", "-q", "repo"],
            ["-C", "repo", "add", "a.txt", "b.txt"],
            ["-C", "repo", "commit", "-q", "-m", "first commit"],
            ["-C", "repo", "mv", "b.txt", "c.txt"],
            ["-C", "repo", "commit", "-q", "-m", "rename"],
            ["-C", "repo", "log", "--format=%H %an %s", "--stat"],
            ["-C", "repo", "cat-file", "-p", "HEAD^{tree}"],
            ["-C", "repo", "diff", "HEAD~1", "--stat"],
            ["-C", "repo", "rev-list", "--count", "HEAD"],
        ], files={"repo/a.txt": TEXT, "repo/b.txt": b"second\n"}, env=GIT_ENV),
        Scenario("curl", PROG["curl"], [
            ["-s", "-o", "page.txt", "-w", "%{http_code} %{size_download}\n", f"{http_url}/page.txt"],
            ["-s", f"{http_url}/index.html"],
            ["-s", "-o", "/dev/null", "-w", "%{http_code}\n", f"{http_url}/missing"],
        ], outputs=["page.txt"]),
        # <base href> keeps the references list the same in every scratch directory. Pages
        # fetched over HTTP make lynx run mailcap tests through sh (dash), followed protected.
        Scenario("lynx", PROG["lynx"], [
            ["-dump", "-width=80", "page.html"],
            ["-source", "page.html"],
            ["-dump", "-width=60", f"{http_url}/index.html"],
        ], files={"page.html": LYNX_PAGE}),
        Scenario("openssl", PROG["openssl"], [
            ["dgst", "-sha256", "data.txt"],
            ["dgst", "-sha512", "data.txt"],
            ["dgst", "-sha3-256", "data.txt"],
            ["enc", "-aes-256-cbc", "-pbkdf2", "-pass", "pass:x", "-S", "0011223344556677", "-in", "data.txt", "-a"],
            ["enc", "-chacha20", "-pbkdf2", "-pass", "pass:x", "-S", "0011223344556677", "-in", "data.txt",
             "-out", "data.enc"],
            ["rsa", "-in", "key.pem", "-noout", "-text"],
            ["dgst", "-sha256", "-sign", "key.pem", "-out", "sig.bin", "data.txt"],
            ["base64", "-in", "sig.bin"],
        ], files={"data.txt": TEXT, "key.pem": keys.get("key.pem", b"")}, outputs=["sig.bin", "data.enc"]),
        Scenario("ssh", PROG["ssh"], [["-G", "example.com"], ["-Q", "cipher"], ["-Q", "kex"]]),
        Scenario("ssh-keygen", PROG["ssh-keygen"], [
            ["-l", "-f", "id.pub"],
            ["-y", "-f", "id"],
            *([["-Y", "sign", "-f", "id", "-n", "file", "data.txt"]] if keys.get("sshsig") else []),
        ], files={"id": keys.get("id", b""), "id.pub": keys.get("id.pub", b""), "data.txt": TEXT},
            outputs=["data.txt.sig"] if keys.get("sshsig") else [], modes={"id": 0o600}),
        Scenario("pdftotext", PROG["pdftotext"], [["-layout", "in.pdf", "out.txt"]],
                 files={"in.pdf": minimal_pdf([f"line {i} of the binCFI app suite" for i in range(30)])},
                 outputs=["out.txt"]),
        Scenario("pdfinfo", PROG["pdfinfo"], [["in.pdf"]], files={"in.pdf": minimal_pdf(["one", "two"])}),
        Scenario("objdump", PROG["objdump"], [["-d", "-r", "-w", "prog"], ["-x", "prog"]], files={"prog": elf}),
        Scenario("readelf", PROG["readelf"], [["-aW", "prog"], ["--debug-dump=frames", "prog"]],
                 files={"prog": elf}),
        # --plugin: BFD otherwise loads every plugin it finds, including LLVMgold, whose
        # libLLVM is too large to rewrite yet (src/bincfi/manifests/binutils.txt).
        Scenario("nm", PROG["nm"], [["--plugin", NM_PLUGIN, "-D",
                                         "--defined-only", "prog"]], files={"prog": elf}),
        Scenario("as", PROG["as"], [["-o", "x.o", "x.s"]], files={"x.s": AS_SOURCE},
                 outputs=["x.o"]),
        Scenario("ld", PROG["ld"], [["-o", "x", "x.o"]],
                 files={"x.o": _assembled(AS_SOURCE)}, outputs=["x"]),
        # C++ programs
        Scenario("gdb", PROG["gdb"], [["-nx", "-nh", "-batch", *(a for c in GDB_COMMANDS for a in ("-ex", c))]],
                 files={"prog": made.get("prog", b"")}, env={"DEBUGINFOD_URLS": ""}),
        Scenario("apt-cache", PROG["apt-cache"],
                 [["policy", "coreutils"], ["show", "coreutils"], ["depends", "coreutils"], ["stats"]]),
        Scenario("apt-config", PROG["apt-config"], [["dump"]]),
        Scenario("troff", PROG["troff"], [["-Tutf8", "-mandoc", "page.1"], ["-Tps", "-mandoc", "page.1"]],
                 files={"page.1": MAN_SOURCE}),
        Scenario("grotty", PROG["grotty"], [["page.troff"], ["-c", "page.troff"]],
                 files={"page.troff": made.get("page.troff", b"")}),
        Scenario("tbl", PROG["tbl"], [["page.1"]], files={"page.1": MAN_SOURCE}),
        Scenario("eqn", PROG["eqn"], [["-Tutf8", "page.1"], ["-Tps", "page.1"]], files={"page.1": MAN_SOURCE}),
        Scenario("pic", PROG["pic"], [["in.pic"]], files={"in.pic": PIC_SOURCE}),
        Scenario("preconv", PROG["preconv"], [["page.1"], ["-e", "latin1", "page.1"]], files={"page.1": MAN_SOURCE}),
        Scenario("uconv", PROG["uconv"], [
            ["-f", "utf-8", "-t", "utf-16le", "-o", "out16.txt", "in.txt"],
            ["-f", "utf-8", "-t", "utf-8", "-x", "Any-Latin; Latin-ASCII", "in.txt"],
            ["-f", "utf-8", "-t", "iso-8859-1", "--callback", "substitute", "in.txt"],
        ], files={"in.txt": UCONV_INPUT}, outputs=["out16.txt"]),
        Scenario("genrb", PROG["genrb"], [["-q", "-d", ".", "root.txt"]], files={"root.txt": ICU_BUNDLE},
                 outputs=["root.res"]),
        Scenario("derb", PROG["derb"], [["-c", "root.res"]], files={"root.res": made.get("root.res", b"")}),
        Scenario("sgdisk", PROG["sgdisk"], [SGDISK_CREATE, ["-p", "disk.img"], ["-i", "2", "disk.img"]],
                 files={"disk.img": bytes(4 << 20)}, outputs=["disk.img"]),
        Scenario("pdftoppm", PROG["pdftoppm"], [["-png", "-r", "40", "in.pdf", "page"]], files={"in.pdf": pdf},
                 outputs=["page-1.png"]),
        Scenario("pdftocairo", PROG["pdftocairo"], [["-svg", "in.pdf", "out.svg"]], files={"in.pdf": pdf},
                 outputs=["out.svg"]),
        Scenario("pdffonts", PROG["pdffonts"], [["in.pdf"]], files={"in.pdf": pdf}),
        Scenario("pdftohtml", PROG["pdftohtml"], [["-stdout", "-i", "-noframes", "in.pdf"]], files={"in.pdf": pdf}),
    ]


def _assembled(source: bytes) -> bytes:
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "x.s").write_bytes(source)
        subprocess.run(["as", "-o", Path(d) / "x.o", Path(d) / "x.s"], check=True)
        return (Path(d) / "x.o").read_bytes()


SCENARIO_NAMES = list(SCENARIOS)


def _run(sc: Scenario, workdir: Path, home: Path, launch, env_extra: dict[str, str]):
    """`launch(program, args)` gives the argv and the file to execute (None: argv[0])."""
    workdir.mkdir()
    for name, data in sc.files.items():
        (workdir / name).parent.mkdir(parents=True, exist_ok=True)
        (workdir / name).write_bytes(data)
        (workdir / name).chmod(sc.modes.get(name, 0o644))
    env = {
        "PATH": SYSTEM_PATH,
        "HOME": str(home),
        "USER": os.environ.get("USER", "tests"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "TERM": "dumb",
        **sc.env,
        **env_extra,
    }
    steps = []
    for args in sc.steps:
        argv, executable = launch(sc.program, args)
        p = subprocess.run(argv, executable=executable, cwd=workdir, env=env, input=sc.stdin or b"",
                           capture_output=True, timeout=180, check=False)
        steps.append((args[:3], p.returncode, p.stdout, p.stderr))
    outputs = {n: (workdir / n).read_bytes() if (workdir / n).exists() else None for n in sc.outputs}
    return steps, outputs


@pytest.mark.parametrize("name", SCENARIO_NAMES)
def test_app_behaves_the_same(name, app_runtime, keys, http_url, made, tmp_path):
    if name not in selected():
        pytest.skip("not in BINCFI_APPS")
    (sc,) = [s for s in scenarios(keys, http_url, made) if s.name == name]
    assert sc.program in SCENARIOS[name][0], f"conftest.SCENARIOS[{name!r}] does not list {sc.program}"
    if not Path(sc.program).exists():
        pytest.skip(f"{sc.program} is not installed (tests/apps/README.md)")
    home = tmp_path / "home"
    home.mkdir()
    expected = _run(sc, tmp_path / "original", home, lambda prog, args: ([prog, *args], None), {})
    for args, code, _, err in expected[0]:
        assert code == 0, f"the original fails at {args}: {err.decode(errors='replace')[-500:]}"
    for how, launch in (("through the loader", app_runtime.through_loader), ("directly", app_runtime.directly)):
        actual = _run(sc, tmp_path / how.replace(" ", "-"), home, launch, app_runtime.env({}))
        for (args, *exp), (_, *act) in zip(expected[0], actual[0]):
            assert act == exp, (
                f"{name} {args}, {how}: exit {exp[0]} -> {act[0]}\n"
                f"stderr: {act[2].decode(errors='replace')[-1000:]}"
            )
        assert actual[1] == expected[1], f"{name}, {how}: output files differ"

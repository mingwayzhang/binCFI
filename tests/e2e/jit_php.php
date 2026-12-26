<?php
// SPDX-License-Identifier: BSD-2-Clause
// The system's PHP with opcache's JIT (test_jit_system.py): loops, objects, exceptions,
// closures, generators, sorting, references, dynamic calls, strings and floats, enough for
// the function JIT to compile every function and for the tracing JIT (hot counters 1) to
// trace them. Deterministic; no fibers (their stack switch is not followed: docs/usage.md).
function f($n) { $s = 0; for ($i = 0; $i < $n; $i++) $s += $i * 2; return $s; }
echo "loop ", f(300000), "\n";
class P { public function __construct(public int $x) {} public function d(): int { return $this->x * 2; } }
$t = 0; for ($i = 0; $i < 100000; $i++) $t += (new P($i))->d();
echo "objects ", $t, "\n";
$c = 0; for ($i = 0; $i < 20000; $i++) { try { if ($i % 3 == 0) throw new RuntimeException("e$i"); } catch (Exception $e) { $c++; } }
echo "exceptions ", $c, "\n";
$s = 0; for ($i = 0; $i < 50000; $i++) $s += strlen(str_repeat("ab", $i % 10)) + intdiv($i, 7);
echo "builtins ", $s, " ", md5("x"), "\n";
$a = []; for ($i = 0; $i < 20000; $i++) $a[] = ($i * 7919) % 10007;
usort($a, fn($x, $y) => $x <=> $y);
echo "sort ", $a[0], " ", end($a), "\n";
function gen($n) { for ($i = 0; $i < $n; $i++) yield $i => $i * $i; }
$g = 0; foreach (gen(50000) as $k => $v) $g += $v - $k;
echo "generators ", $g, "\n";
$m = array_map(fn($x) => $x + 1, range(1, 50000));
echo "closures ", array_sum($m), " ", json_encode(["a" => [1, 2], "b" => null]), "\n";
$h = []; for ($i = 0; $i < 50000; $i++) { $h["k" . ($i % 1000)] = ($h["k" . ($i % 1000)] ?? 0) + $i; } ksort($h);
echo "hashes ", count($h), " ", $h["k999"], "\n";
function &r(array &$x) { return $x[0]; } $z = [1]; $q = &r($z); $q = 5; echo "references ", $z[0], "\n";
$fn = 'strtoupper'; $o = ''; for ($i = 0; $i < 20000; $i++) $o = $fn("a$i"); echo "dynamic ", $o, "\n";
$d = 0.0; for ($i = 1; $i < 100000; $i++) $d += sqrt($i) / $i + fmod($i, 7.5); printf("floats %.3f\n", $d);
$st = ''; for ($i = 0; $i < 20000; $i++) { $st .= chr(65 + $i % 26); } echo "strings ", strlen($st), " ", substr_count($st, "ABC"), "\n";
echo "jit ", (function_exists("opcache_get_status") && (opcache_get_status(false)["jit"]["on"] ?? false)) ? "on" : "off", "\n";

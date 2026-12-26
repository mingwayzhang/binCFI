# Exceptional cases

Every code shape that broke an assumption of the analysis, the rewriter, the loader or the
deployment, and what was done about it. One entry per case. Each entry gives:
- **Transfer**: the kind of control transfer involved;
- **Where**: the module and function where it was found;
- **Shape**: the code or data shape;
- **Symptom**: what went wrong;
- **Fix**: what changed, and where;
- **Why**: why the fix is right and not just a patch for one binary;
- **Test**: the test that pins it;
- **Commit**: the commit that holds the fix.

Add a case here whenever a fix is made for a specific binary or code shape. IDs are stable,
so code comments and commit messages can cite them; numbers are never reused.

Policy names: RET table = RA|EH|CK|CC; CALL table = ES|CK|CC. Sites are labelled `ret`, `icall`,
`plt`, `tail` and `jtab` (these check the CALL table), and `ijmp` (CALL, then RET). See
[design.md](design.md), "CFI policy".

| Prefix | Area |
|---|---|
| DIS | Disassembly: instruction boundaries and reachability |
| JT | Jump tables: CC targets and their bounds |
| TGT | Target discovery: the RA, EH, ES and CK classes |
| LBL | Labelling of indirect jumps (policy B) |
| RW | Translated code |
| OVL | Overlay of the original code in the rewritten file (removed: header format 6) |
| LDR | Instrumented loader |
| SS | Shadow stack (M5c, M5d) |
| DEP | Deployment: modules that a process loads |
| TC | Toolchains and distributions: binCFI's build steps and tests on other compilers and distributions (M5e) |
| JIT | JIT engines: which modules are engines, their facts, their entries (design.md, "JIT engines") |

Open cases, and residue that was explained but not changed, are listed at the end.

## Disassembly

### DIS-1 Branch over a `lock` prefix
- **Transfer:** conditional direct branch that lands one byte inside an instruction.
- **Where:** libc, glibc's atomic macros.
- **Shape:** `je 1f; lock; 1: cmpxchg ...`. The branch skips the prefix when the process is
  single-threaded.
- **Symptom:** a branch into the middle of an instruction counts as a disassembly error, and
  the code around it became a gap.
- **Fix:** a branch that skips only legacy prefixes splits the instruction into a `.byte`
  prefix record and the bare instruction (`disasm/insn.py`, `disasm/sweep.py`). The rewriter
  keeps the prefix adjacent, or drops it when it replaces the instruction.
- **Why:** both entry points are real code. Boundaries stay non-overlapping, and GNU as can
  emit a label between the prefix and the instruction.
- **Test:** `test_sweep::test_lock_prefix_skip_is_split_not_an_error`,
  `test_insn::test_prefix_record`, `test_rewrite_shapes::test_branch_over_lock_prefix`.
- **Commit:** b2c3291 (analysis), 11b8a21 (rewrite).

### DIS-2 Signal-frame FDE starts one byte early
- **Transfer:** the kernel returns from a signal handler into `sa_restorer`.
- **Where:** libc `__restore_rt` (`mov $15,%eax; syscall`).
- **Shape:** the FDE (augmentation `S`) starts at `__restore_rt - 1`, inside the preceding
  nop. Unwinders look up pc−1 for return addresses, and a signal frame's pc is not a return
  address.
- **Symptom:** the FDE start used as a disassembly anchor decodes from the wrong byte.
- **Fix:** signal-frame FDEs anchor at start+1 (`analysis/eh.py`).
- **Why:** glibc places the FDE one byte early on purpose. Only `S` FDEs do this.
- **Test:** `test_sweep::test_signal_frame_fde_starts_one_byte_early`. `scripts/fde_truth.py`
  applies the same rule to its ground truth (M5e: without it, every libc showed one boundary
  difference at `__restore_rt`).
- **Commit:** b2c3291.

### DIS-3 Bytes after a noreturn call swallow a branch target (`____longjmp_chk`)
- **Transfer:** conditional direct branch into bytes that the linear decode after
  `call __fortify_fail` (noreturn) read as part of another instruction.
- **Where:** libc `____longjmp_chk`.
- **Shape:** the bytes after a noreturn call are not code. Decoded linearly, they overlap
  the start of a later branch target.
- **Symptom:** the linear decode and the branch target conflict. A ground truth built by
  decoding the symbol linearly is wrong here.
- **Fix:** in error correction, a branch from code reachable from strong anchors wins over
  the linear decode (`disasm/sweep.py`).
- **Why:** reachable code is evidence; bytes after a noreturn call are not.
- **Test:** `test_sweep::test_reachable_branch_into_an_instruction_wins`;
  `test_groundtruth::test_system_library_against_debug_symbols`, which excludes only
  `____longjmp_chk` because its linear decode is wrong.
- **Commit:** b2c3291.

### DIS-4 Direct branch to address 0
- **Transfer:** direct call to an undefined weak function.
- **Where:** static and static-PIE executables.
- **Shape:** `if (fn) fn();` with `fn` weak and undefined. The linker resolves the call to
  address 0, and the guard means it never runs.
- **Symptom:** a direct branch outside the code counts as a disassembly error.
- **Fix:** target 0 is not an error (`disasm/sweep.py`). The rewriter sends every direct
  branch to a non-instruction to `.Lbincfi_bad_direct: ud2` (`rewrite/emit.py`).
- **Why:** this is what the linker does, not corrupt code. If the call ever ran it would
  fault in the original too, and `ud2` keeps that behaviour.
- **Test:** none dedicated.
- **Commit:** b2c3291.

### DIS-5 Gap cascade (libgcrypt)
- **Transfer:** none (disassembly error correction).
- **Where:** libgcrypt (hand-written assembly with data tables in `.text`).
- **Shape:** one correct gap (data) made error correction discard the code after it, round
  after round.
- **Symptom:** 395 KB of real code became gaps.
- **Fix** (`disasm/sweep.py`):
  - gaps never cover anchors;
  - branches from code reachable from strong anchors win over gaps;
  - gap ends also use direct-branch targets from trusted code;
  - undecodable derived anchors are rejected for good.
- **Why:** each round adds an anchor, rejects one, or adds anchor-free gap bytes, so the loop
  terminates and cannot eat anchored code.
- **Test:** `test_sweep::test_data_after_ret_becomes_a_gap`,
  `test_sweep::test_unreachable_branch_into_an_instruction_is_blamed`;
  `scripts/scan_system.py` over the system's ELF files.
- **Commit:** b2c3291.

### DIS-6 Every FDE range is reachable (coreutils `od`)
- **Transfer:** jump-table dispatch whose table was missed.
- **Where:** coreutils `od`.
- **Shape:** the case blocks are reachable only through the table.
- **Symptom:** one missed table hid its case blocks. That lost 39 return addresses and a
  second table behind them.
- **Fix:** every instruction inside an `.eh_frame` range counts as reachable, as well as
  reachability from anchors and targets (`analysis/module.py`).
- **Why:** FDEs are compiler metadata for code, and no gap byte was ever found inside one.
- **Test:** `test_groundtruth::test_coreutils_against_debug_symbols`.
- **Commit:** b2c3291.

### DIS-7 `xbegin` has a fallback target
- **Transfer:** when an RTM transaction aborts, the CPU jumps to the fallback address encoded
  in `xbegin rel32`.
- **Where:** libc lock elision (3 sites).
- **Shape:** `xbegin .Lfallback`.
- **Symptom:** decoded as a plain instruction, the fallback path is neither reached by the
  sweep nor translated, so an abort would land in original code.
- **Fix:** `xbegin` is decoded as a conditional branch with a target (`disasm/insn.py`).
- **Why:** this is its architectural meaning.
- **Test:** `test_insn::test_xbegin_has_a_fallback_target`.
- **Commit:** b2c3291.

### DIS-8 UD1 takes a ModRM byte
- **Transfer:** none: the bytes after a `ud1` (`0F B9 /r`).
- **Where:** librseq and the kernel's rseq selftests: `ud1 0x53053053(%rip), %edi` right
  before every abort handler, the rseq signature being the displacement. Found with the rseq
  test (LDR-25).
- **Shape:** Capstone 5 decodes `0F B9` as a 2-byte `ud1`, without the ModRM byte, SIB and
  displacement the SDM gives it (objdump agrees with the SDM).
- **Symptom:** the operand's bytes decoded as other instructions: here
  `cmp $0x53053053, %eax`, copied with the signature into the translated code, where a forged
  rseq descriptor could have used it.
- **Fix:** the sweep decodes `ud1` with its ModRM byte and continues after it
  (`disasm/insn.py` `decode`). `ud0` and `ud1` translate to `ud2`, which raises the same #UD.
- **Why:** this is the instruction's architectural length.
- **Test:** `test_rseq::test_ud1_takes_a_modrm_byte`; `test_rseq::test_descriptor_is_translated`
  (no signature in the copy's executable segment but the one before the abort handler).
- **Commit:** 49a6947.

## Jump tables

### JT-1 Computed goto across basic blocks (vfprintf)
- **Transfer:** indirect jump, `goto *ptr`.
- **Where:** libc, printf's internal dispatch (`step*_jumps` tables).
- **Shape:** the target is computed in one block and jumped to from another. The base is a
  code label, not the table, and there is no bound check.
- **Symptom:** pattern matching at the jump found nothing, so the case labels were not CC.
- **Fix:** the paper's backward CFG walk (at most 50 instructions per path) to
  `CE2 + *(CE1 + s*Ind)`. Without a bound, entries are read until one is not an instruction
  boundary or the next referenced object begins (`analysis/jumptables.py`).
- **Why:** a general dataflow walk covers what patterns miss. The unbounded scan stops at
  evidence, not at a guess.
- **Test:** `test_targets::test_dispatch_across_basic_blocks`,
  `test_targets::test_unbounded_table_stops_at_the_next_referenced_object`.
- **Commit:** b2c3291. The labelling side is LBL-5.

### JT-2 Index normalised before the bound check
- **Transfer:** jump-table dispatch.
- **Where:** glibc.
- **Shape:** `sub $3,%eax; cmp $N,%eax; ja ...; movslq (base,%rax,4),...`.
- **Symptom:** following the `sub` backwards would shift the table start.
- **Fix:** the scaled index is frozen at the load; later arithmetic on it does not move the
  table.
- **Why:** the load address is what selects the entry.
- **Test:** `test_targets::test_index_normalised_before_the_load`.
- **Commit:** b2c3291.

### JT-3 Index scaled by a separate `lea` (gcc -O0)
- **Transfer:** jump-table dispatch.
- **Where:** gcc `-O0` builds (corpus).
- **Shape:** `lea 0(,%rax,4),%rdx; lea table(%rip),%rax; mov (%rdx,%rax),%eax`.
- **Symptom:** no scaled index appears in the load.
- **Fix:** the index is frozen wherever a scaled register appears in a load address.
- **Why:** it is the same dataflow; only the instruction that scales differs.
- **Test:** `test_groundtruth::test_corpus_against_ground_truth` (gcc-*-O0).
- **Commit:** b2c3291.

### JT-4 32-bit entry sign-extended by `cdqe`
- **Transfer:** jump-table dispatch.
- **Where:** corpus PIE builds.
- **Shape:** `mov (table,%rax,4),%eax; cdqe; add base,%rax` instead of `movslq`.
- **Symptom:** entries read as unsigned give targets 4 GB away.
- **Fix:** `cdqe`/`cltq` after the load makes the entry signed (`analysis/jumptables.py`).
- **Why:** this is what `cdqe` means.
- **Test:** `test_groundtruth::test_corpus_against_ground_truth`.
- **Commit:** b2c3291.

### JT-5 Table base hoisted into a callee-saved register (coreutils)
- **Transfer:** jump-table dispatch.
- **Where:** coreutils `main` functions (getopt loop).
- **Shape:** the table base is loaded once before the loop. At the dispatch it is more than
  50 instructions back.
- **Symptom:** the table base was unknown, so the table was not found.
- **Fix:** registers left at the end of the window are looked up long-range: a register-only
  search up to 2000 steps back, where all definitions must agree on one constant
  (`CONST_SEARCH`).
- **Why:** callee-saved registers survive the loop's calls. Requiring every definition to
  agree keeps the search sound.
- **Test:** `test_groundtruth::test_coreutils_against_debug_symbols`.
- **Commit:** b2c3291.

### JT-6 A field load read as a table in the ELF header
- **Transfer:** indirect tail call through a structure field.
- **Where:** libc `__overflow`, `__woverflow`, `twalk_r`, `xdr_union`.
- **Shape:** `mov 0x18(%rbx),%rax; jmp *%rax`, with `%rbx` unknown. That read as a one-entry
  "table" at 0x18, which is `e_entry` in the ELF header.
- **Symptom:** the sites were labelled `jtab` with a bogus target instead of `tail`.
- **Fix:** a jump-table form's table must lie in an allocated section.
- **Why:** the program cannot read a table that is not mapped as data.
- **Test:** `test_targets::test_jump_labels` (shape `header_load`).
- **Commit:** e3752e6.

### JT-7 Bound checked on a copy of the index (perl)
- **Transfer:** jump-table dispatch.
- **Where:** perl `sv_upgrade`.
- **Shape:** `mov %ebx,%r8d; ...; cmp $0x10,%ebx; ja ...; ... (%rdx,%r8,4)`. Walking back, the
  `cmp` comes before the copy that links `%ebx` to the index. Flag-neutral instructions may
  sit between the `cmp` and the `jcc`.
- **Symptom:** the table had no bound, the scan read too few entries, and perl hit a false
  violation.
- **Fix:** a `cmp` on a register not yet known to hold the index is kept as a candidate until
  a copy links them. The candidate dies on any write to its register. A few flag-neutral
  instructions are allowed before the `jcc`.
- **Why:** it is still the compiler's bound check. A wrong bound shows up as a loud
  violation, never as a silent hole.
- **Test:** `test_targets::test_bound_checked_on_a_copy_of_the_index`.
- **Commit:** 7ad7708.

### JT-8 Table entry spilled to the stack (perl)
- **Transfer:** jump-table dispatch.
- **Where:** perl.
- **Shape:** the entry is loaded at the top of the function, kept in a stack slot, and
  reloaded right before the jump.
- **Symptom:** the dataflow ended at the reload; false violation.
- **Fix:** 8-byte spills to `%rsp`- or `%rbp`-relative slots are followed.
- **Why:** compiler spill slots are not aliased.
- **Test:** `test_targets::test_table_entry_spilled_to_the_stack`.
- **Commit:** 7ad7708.

### JT-9 Jump into code at a fixed stride (libffi)
- **Transfer:** indirect jump to `base + 16*index`; there is no table.
- **Where:** libffi's return-type dispatch (hand-written assembly), reached from python3's
  ctypes.
- **Shape:** the index comes from memory, the check is separated from its `jcc` by
  flag-neutral instructions, and the code blocks are 16 bytes apart.
- **Symptom:** false violation.
- **Fix:** in a table-less form, a scaled register that comes from memory is frozen as the
  index.
- **Why:** it is the same `CE2 + s*Ind` form without the load. The bound check gives the
  count.
- **Test:** `test_targets::test_jump_into_code_at_a_fixed_stride`.
- **Commit:** 7ad7708.

### JT-10 Bound borrowed from a tail caller (std::format)
- **Transfer:** direct jump (a tail call) into a function whose own switch has no range check.
- **Where:** libstdc++ test programs: std::format's `_M_visit` on the `_Arg_t` byte (gcc 13
  headers, inlined into the program). Seen in tests `format_c++23` and `vformat_to`.
- **Shape:** the switch over 21 enum values has no check. One tail caller checks `%dl < 9`
  and jumps in; other callers call it with any value.
- **Symptom:** bound 9 of 21 entries, then a CFI violation.
- **Fix:** the walk back stops at entries that callers it cannot see reach: direct call
  targets, ES and CK (`Walker.entries`, `analysis/module.py`). Cold parts, which are entered
  only by jumps, are still crossed.
- **Why:** a direct jump into a function entry is usually a tail call and says nothing about
  other callers. An entry with no check of its own gets the unbounded scan.
- **Side effect:** two bogus one-entry "tables" in libc disappeared (`twalk_r` 0x128e6e and
  `xdr_union` 0x17b05a, tail calls through a callback register). Their targets are still
  CK/ES.
- **Test:** `test_targets::test_bound_not_borrowed_from_a_tail_caller`,
  `test_targets::test_bound_checked_before_a_jump_to_the_cold_part`;
  `scripts/libstdcxx_check.py`.
- **Commit:** 7ad7708.

### JT-11 A dispatch reached only through another table (libgcc 8 and 10)
- **Transfer:** jump-table dispatch.
- **Where:** `execute_stack_op` (the DWARF expression interpreter) in libgcc_s 8 (RHEL 8) and
  10 (Debian 11): `_Unwind_ForcedUnwind`, so pthread cancellation, evaluates CFA
  expressions through it. Found by the M5e matrix.
- **Shape:** the prologue loads three table bases into callee-saved registers. The main
  opcode switch is found; two smaller ones (binary operators, comparisons) dispatch from
  blocks that are cases of the main switch, reached only through its table.
- **Symptom:** the backward walk from those jumps ended at the case block (no predecessor),
  so the hoisted base was never seen: the jumps stayed `ijmp` with their targets in no table,
  and `test_cancellation_and_backtrace_load_libgcc_s` stopped with a CFI violation.
- **Fix:** sites with no table get another pass in which every table found so far is an
  edge from its jump to its targets (`find_jump_tables`, `Walker.add_table_edges`). Only
  sites left unresolved are walked again, and what they find only adds CC targets: the
  site keeps its label (`JumpTable.through_tables`).
- **Why:** more paths can only make the long-range constant search more conservative (every
  definition must agree), but such walks also cross calls that do not return, which the
  walker takes as falling through. In perl's `Perl_yylex` that gave an already resolved
  switch a second, spurious table, and in glibc 2.28's `__memmove_ssse3` only one of the two
  loops a block jumps to (JT-16 resolves those). So resolved sites are not walked again,
  and a table found this way never makes a site stricter (`ijmp` checks CALL, then RET).
  `compare_analysis.py`:
  libgcc 10 +22 CC, libgcc 8 +17, libc 2.28 +50, libc 2.31 +16, nothing lost, no label
  changed; Ubuntu 24.04's libc, libstdc++, python3.12 and perl unchanged.
- **Test:** `test_targets::test_dispatch_reached_only_through_another_table`; the debian11
  and rocky8 roots (`test_whole_process`).
- **Commit:** 4c74ccc.

### JT-12 A lookup array read from index 1 ended the table before it (clang 7, non-PIE)
- **Transfer:** jump-table dispatch, absolute 8-byte entries.
- **Where:** the corpus `switch` built by clang 7 on Fedora 29, non-PIE `-O2`: `compute()`'s
  14-case table at 0x402010, and right after it `dense()`'s switch turned into an array of
  string pointers for cases 1 to 12, read with `mov 0x402078(,%rbp,8),%rdx`.
- **Shape:** the bound check is made on one copy of the index and the jump uses another,
  computed again from the same register (`mov %ebx,%eax; and $0x7fffffff,%eax` both times),
  so the walk finds no bound. An unbounded table ends where code names the next address,
  and the array's load names 0x402078, 8 bytes before the array: the table's 14th entry.
- **Symptom:** the table had 13 targets; `test_corpus_against_ground_truth` missed one CC
  target. The policy was unchanged: in position-dependent code the entry is also a code
  pointer (CK) found by the data scan, and CK is in both tables. In a PIE build the same
  stop would have dropped the target.
- **Fix:** an indexed load's address ends a table only where a resolved table starts
  (`find_jump_tables`; clang `-O0` loads the entry before the jump: `mov T(,%rax,8),%rcx;
  jmp *%rcx`). Other references, and indexed jumps and calls, still end it.
- **Why:** an indexed displacement is where index 0 would be, and an index that starts
  higher reads nothing there. A first version that dropped all indexed loads let clang
  18's `-O0` tables run into each other (12 to 38 targets). `compare_analysis.py`: this
  build +1 CC; the corpus's non-PIE builds (host clang 18 and gcc 13, Rocky 8, Fedora 29),
  libc, libstdc++, python3.12 and perl unchanged.
- **Test:** `test_targets::test_biased_lookup_does_not_end_an_unbounded_table`; the
  fedora29 root.
- **Commit:** 4c74ccc.

### JT-13 A call that never returns made a reused base register reach the dispatch (perl, GCC 8)
- **Transfer:** jump-table dispatch.
- **Where:** RHEL 8's libperl 5.26 (GCC 8), `Perl_yylex` 0x7b29f: `movslq (%r13,%rax,4),%rax;
  add %r13,%rax; notrack jmp *%rax`. `%r13` gets the table (`lea 0x1ba0f4(%rip),%r13`, 0x76869)
  once before the lexer's loop, about 19 KB earlier; error paths reuse `%r13` and end in `call
  Perl_croak_nocontext@plt`, after which GCC placed blocks that lead back to the loop. Found
  by the app suite in the rocky8 root (perl; poppler's tools had the same shape).
- **Symptom:** "CFI violation: ijmp at …b29f": the long-range search for the base (`_const_reg`)
  crossed the fall-through after `call croak` and met the reused register's other values, so
  the table was not found and its cases were in no table.
- **Fix:** callees that never return are known from the compiler's own output
  (`analysis/noreturn.py`): a call that ends an `.eh_frame` range (padding aside) names one,
  and the jump-table walk does not cross the fall-through after any call to it. Callees are
  keyed by direct target or GOT slot.
- **Why:** a compiler ends a function with a call only when the callee cannot return. The
  evidence needs no list of names and covers a program's own noreturn functions (libperl has
  25; `Perl_croak_nocontext@plt` ends 36 ranges). Only the walk uses it: reachability and
  return addresses are unchanged. A range that ended early in hand-written code would mark a
  returning callee; the effect is limited to the walk's paths.
- **Analysis change** (JT-13 and JT-14 against neither, 50 modules: host libc, libstdc++,
  python3.12, libperl 5.38, ld.so, libgcc_s, libffi 8; libc, libstdc++ and libffi of nine
  roots; corpus): no target lost. libperl 5.26 +1 table (255 targets); RHEL 8's
  libpython3.6 one site `ijmp` → `jtab`, same targets; everything else unchanged.
- **Test:** `test_targets::test_noreturn_call_does_not_fall_through_to_a_dispatch`; the
  rocky8 root's app suite.
- **Commit:** 4c74ccc.

### JT-14 A table and its cases inside the function, after the jump (libffi 3.1)
- **Transfer:** jump-table dispatch in hand-written assembly.
- **Where:** libffi 3.1 (`libffi.so.6`: RHEL 8, Fedora 29 to 35), `ffi_call_unix64` 0x61a0:
  `lea .Lstore_table(%rip),%r11; movslq (%r11,%r10,4),%r10; add %r11,%r10; jmp *%r10`, the
  table (15 entries, index `movzbl %cl`, no bound check) right after the jump, then the stores
  for each return type, reached only through the table. Every ctypes call that returns a
  value takes it. Found by the app suite in the rocky8 root (python3).
- **Symptom:** "CFI violation: ijmp at …61a0 to …6208": the disassembly left table and cases as
  one gap, so no entry was an instruction and the walk's form was dropped.
- **Fix:** for jumps left without a table, `gap_table_targets` enumerates the walk's forms
  accepting targets in a gap inside the jump's own `.eh_frame` range (an unbounded table stops
  at its first entry that is not one); if there are any, `analyze` disassembles again with
  them as anchors. Only the table stays data.
- **Why:** the cases are code of the same function, which its unwind range covers; nothing
  else names them. The second pass runs only for modules with such a jump.
- **Analysis change:** libffi 3.1 (rocky8, fedora29, fedora35) +1 table, 12 more targets;
  no other module of JT-13's comparison has such a jump.
- **Test:** `test_targets::test_table_and_cases_in_a_gap_after_the_jump`; the rocky8 root's
  app suite.
- **Commit:** 4c74ccc.

### JT-15 Table base and index kept across a TLS descriptor call
- **Transfer:** jump table.
- **Where:** Fedora 45 (GCC 16, TLS descriptors: libpython3.15, libsystemd, libdnf5, libmpfr,
  libselinux, libstdc++ and more). Found by python3, gdb (embedded Python) and the children
  scenario in the fedora45 root: a violation at libpython3.15 0x3e6bd8.
- **Shape:** between the bound check and the dispatch, `lea slot@TLSDESC(%rip),%rax`, another
  instruction, `call *(%rax)`; the table base in `%rsi` and the index in `%rdx` are used after
  the call.
- **Symptom:** every call clobbered the caller-saved registers in the walk, so the base and the
  index after the call had no definition: the jump stayed unlabelled and its cases were not
  targets.
- **Fix:** a call `call *(%rax)` whose `%rax` comes, in the straight-line code before it, from
  `lea` of a slot with an R_X86_64_TLSDESC relocation writes only `%rax`
  (`analysis/jumptables.py`, `Walker.tlsdesc`).
- **Why:** the TLS descriptor convention: the resolver preserves every register but `%rax` and
  the flags, and binCFI's translation of `call *(%rax)` keeps them too
  (`test_rewrite_shapes::test_memory_call_keeps_every_register`). The relocation, not the
  shape, says it is one.
- **Analysis change** (with against without, 15 Fedora 45 modules with TLS descriptors plus
  host libc, libstdc++, python3.12 and libperl): no target lost. libpython3.15 +1 table (29
  targets), libdnf5 +2 tables (22); the rest unchanged (modules without TLSDESC slots are
  unchanged by construction).
- **Test:** `test_targets::test_table_base_kept_across_a_tls_descriptor_call` (fails with an
  ordinary indirect call); the fedora45 root's app suite.
- **Commit:** 4c74ccc.

### JT-16 A jump through the register a table set (glibc 2.28 to 2.35's `__memmove_ssse3`)
- **Transfer:** indirect jump inside a function (`tail` without CET, `ijmp` with it).
- **Where:** `__memmove_ssse3`, `__memcpy_ssse3` and their `_chk` entries in glibc 2.28 to 2.35
  (RHEL 8 and 9, AL2023, Debian 11, Ubuntu 20.04 and 22.04, Fedora 29 to 36), and static
  programs linked against them (`ldconfig`). glibc selects them on CPUs without AVX (before
  2011), or with AVX turned off by tunables; 2.36 rewrote them without `shl_table`. Was an
  open case after the M5e static sweep.
- **Shape:** the dispatch `lea shl_table(%rip),%r11; movslq (%r11,%r9,4),%r9; lea
  (%r11,%r9),%r9; jmp *%r9` enters block `L(shl_N)` with `%r9` = the block's own address. The
  block does `lea 0x27(%r9),%r9`, and for a copy larger than half the data cache `lea
  -7(%r9),%r9`, then `jmp *%r9` to one of its two loops (the second starts with a
  `prefetchnta`); each loop ends with `jmp *%r9` back to its start.
- **Symptom:** the walk back from each `jmp *%r9` crossed the table edge (JT-11) and ended in
  the table's form plus the loop offset, enumerated without a bound. Entry 0's block is laid
  out differently, so the enumeration stopped at entry 0 or a few entries later: the
  prefetching loops were in no table, and a copy that took one stopped with a violation
  (`ijmp at … to …` on RHEL 8, `tail call at …` on Debian 11). Found with
  `test_memmove_without_avx` in the debian11 root.
- **Fix:** crossing a table edge from a target T back to a `jmp *%reg` dispatch, the register
  is T itself on that edge, so the walk substitutes the constant
  (`Walker._across_table_edge`): each block's jumps resolve to that block's two loops.
- **Why:** exact, not a heuristic: an edge from a register-indirect jump to T is only taken
  with the register equal to T. It applies only where the walk already crossed table edges
  (sites left without a table, JT-11), and what it finds still only adds CC targets; the site
  keeps its label.
- **Analysis change:** libc 2.28 (RHEL 8), 2.31 (Ubuntu 20.04), 2.32 (Fedora 33), 2.34
  (RHEL 9), 2.35 (Ubuntu 22.04) and RHEL 8's static `ldconfig`: CC +76 -6; Debian 11's libc
  and `ldconfig` (no CET): +106 -2. Every lost target is entry 0's block plus another block's
  loop offset (an instruction inside `L(shl_0)` that no jump reaches); every table that lost
  targets went from all blocks' loops to its own block's two. No label changed. libgcc 8 and
  10 (JT-11's modules) and the host's libc, libstdc++, python3.12 and libperl unchanged.
- **Test:** `test_targets::test_jump_through_the_register_a_table_set` (each jump gets its own
  block's loops); `test_whole_process::test_memmove_without_avx` (every alignment, sizes below
  and above the prefetch threshold, both overlap directions, with AVX off by tunables): fails
  without the fix in the debian11 and rocky8 roots, passes in every root.
- **Commit:** 49a6947.

### JT-17 A bound check reached through its out-of-bounds edge, and two checks in hash order
- **Transfer:** jump table.
- **Where:** readelf 2.38 (Ubuntu 22.04) at 0x495af, the note-type switch of `-a`:
  `mov 0x4(%r15),%eax; cmp $0x12,%eax; ja; mov %eax,%ecx; cmp $1,%eax; ja 0x49598; ...;
  0x49598: cmp $0x12,%eax; ja; lea T(%rip),%r11; movslq (%r11,%rcx,4),%r10; add %r11,%r10;
  notrack jmp *%r10`.
- **Shape:** the bound is checked on %eax, the table is indexed by its copy %rcx, so both
  checks became candidates for %rax, to be applied at the copy. `cmp $1,%eax; ja dispatch`
  was one: the walk back crossed its taken edge, where it says eax > 1, but it was read as
  "at most 2 entries". Of the two candidates, the one applied was the last in the
  frozenset's order, which depends on the string hash seed.
- **Symptom:** with some seeds the table had 2 entries, and case 0x495b3 (the instruction
  after the jump) was in no table: "CFI violation: jump table at 0x...95af to 0x...95b3" in
  the app suite's `readelf -aW` on ubuntu22.04 (whose interpreter happened to draw such a
  seed every time); with others, 19 entries.
- **Fix:** `analysis/jumptables.py`: an unsigned check bounds the index only on its in-bounds
  edge (the fall-through of `ja`/`jae`, the target of `jbe`/`jb`); of several checks that
  hold on the path, the tightest is applied.
- **Why:** the other edge carries a lower bound; every check on the path holds, so the
  smallest is the index's bound, and the result no longer depends on hash order.
- **Test:** `test_targets::test_bound_does_not_depend_on_the_edge_or_hash_order` (both
  shapes, six hash seeds, each in its own interpreter: fails without the fix); the readelf
  scenario on ubuntu22.04. `compare_analysis.py --base HEAD`: libc, ld.so, libstdc++,
  python3.12, perl, bash, git, vim, libcrypto, libbfd, readelf and objdump unchanged; Ubuntu
  22.04's readelf gains the table's 4 cases. The analysis of 13 modules gives the same
  tables, classes, labels and reachable code under four hash seeds.
- **Commit:** b2910dd.

### JT-18 A table base held in a callee-saved register for the whole function (PHP 8.0's VM, RHEL 9)
- **Transfer:** a switch's jump table inside a VM handler (`movslq (%r13,%rax,4),%rax; add
  %r13,%rax; notrack jmp *%rax`), analysis/jumptables.py `Walker._function_constant`.
- **Where:** PHP 8.0.30 on Rocky 9 (`/usr/bin/php`, `execute_ex` at 0x43dc70; the dispatch at
  0x440908): with or without opcache's JIT, the first PHP script that reaches that handler
  stops ("CFI violation: ijmp at … to …"), the run-tests harness included.
- **Shape:** GCC loads the table's base into %r13 once, at the start of the 40 KB function
  (`lea 0x2154f7(%rip),%r13`, twice on two paths), and the dispatch sits in a handler that only
  the VM's own computed goto reaches. %r13 is written nowhere else in the function but by the
  `pop %r13` of its epilogue.
- **Symptom:** the backward walk from the dispatch finds no predecessor (an indirect jump is no
  edge), so no definition of %r13: the table was not resolved, its 8 cases were in no target
  class, and the site was an unlabelled jump whose targets are no CALL or RET target.
- **Fix:** when no backward path finds a register's definition, a callee-saved register that
  the function (its FDE, and the FDEs its direct jumps enter: cold parts) writes only with one
  RIP-relative `lea` or immediate `mov`, apart from a `pop` followed by an epilogue
  (restores, stack adjustments, then `ret` or a tail jump), holds that constant there.
- **Why:** a callee-saved register keeps its value across calls, and nothing in the function
  writes another value into it; the only way into the function's blocks after its start runs
  through the `lea`. `compare_analysis.py`: rocky9's php gains this table (8 targets); libc,
  libstdc++, python3.12, perl, Ubuntu's php8.3 and libgcc 8 (Fedora 29) are unchanged; libgcc
  10 (Debian 11) keeps its targets, and JT-11's second dispatch in `execute_stack_op` (0xfb86,
  0xfbc2) is now resolved directly, so its sites are labelled jtab instead of ijmp. The JT-11
  test gives its base register a second value, to keep testing the walk across a table.
- **Test:** `test_targets::test_table_base_held_for_the_whole_function`.
- **Commit:** the commit "Analysis: a table base held in a callee-saved register for the whole function (JT-18)".

### JT-19 A string instruction between a table's base and its dispatch (Oniguruma)
- **Transfer:** a switch's jump table (`movslq (%rax,%rcx,4),%rcx; add %rax,%rcx; notrack jmp
  *%rcx`), analysis/jumptables.py `_implicit_writes` and `_dest`.
- **Where:** Oniguruma 6.9.9 (`libonig.so.5.4.0`, Ubuntu 24.04; the dispatch at 0x1dd2f in the
  static function at 0x1dc60), the regular expression library of PHP's mbstring (and of jq):
  `mb_ereg*` and `mb_split` paths stop under binCFI ("CFI violation: ijmp at … to …"): 63 of
  the 386 tests of php-src's `ext/mbstring/tests` and `Zend/tests/arginfo_zpp_mismatch*.phpt`
  (PHP 8.3, Ubuntu 24.04), and `arginfo_zpp_mismatch.phpt` on six of the eight roots with PHP
  8 (RHEL 9, Ubuntu 22.04 and 24.04, Debian 12 and 13, Amazon Linux 2023; Leap 15.6 has no
  libonig, and Ubuntu 26.04's build has no such shape).
- **Shape:** GCC loads the table's base with `lea …(%rip),%rax`, then copies a structure with
  `rep movsq`, and dispatches through %rax a few instructions later.
- **Symptom:** the backward walk took every string instruction without a register operand
  (`movs`, `cmps`) to write %rax as well as %rcx, %rsi and %rdi, so `rep movsq` "clobbered" the
  base: the table was not resolved and its 11 cases were in no target class. The model was also
  wrong in the other direction: `stos`, `lods` and `scas` (which name %rax as an operand) wrote
  nothing, and `scas`, a comparison, wrote %rax.
- **Fix:** each string instruction writes its own pointers: `movs` and `cmps` %rsi and %rdi;
  `stos` and `scas` %rdi; `lods` %rsi and %rax; with a `rep` prefix also %rcx. `scas` has no
  destination register. SSE's `movsd`/`cmpsd` (register operands) are not string instructions.
- **Why:** the Intel SDM's definitions of these instructions. `compare_analysis.py`: libonig
  gains this table (11 targets) in RHEL 9, Ubuntu 22.04 and 24.04, Debian 12 and 13 and Amazon
  Linux 2023 (where stores between the bound check and the index load could alias the checked
  slot, the bound is dropped and the table ends at its 11 entries, as before for such tables);
  nothing else changes in libc, libstdc++, python3.12 and libpython3.12, perl and libperl,
  Ubuntu's php8.3 and opcache.so, Ubuntu 26.04's libonig, ld.so, libcrypto, libssl, ICU,
  sqlite, glib, gnutls, libbfd, bash, vim, git, gdb and ssh. Then `ext/mbstring/tests` pass
  under binCFI (with the JIT off and in both JIT modes).
- **Test:** `test_targets::test_string_instruction_between_base_and_dispatch` (`rep movsq`,
  `movsq`, `rep cmpsb`, `repne scasb` failed before; `rep stosq` guards the other direction).
- **Commit:** the commit "Analysis: string instructions write only their own registers (JT-19)".

## Targets

### TGT-1 Pointer to data inside code (corpus `datatext`)
- **Transfer:** none. A code address is loaded and only dereferenced.
- **Where:** corpus `datatext` (a table placed after a `ret`).
- **Shape:** `lea table(%rip),%rax; mov (%rax,%rcx,4),%edx`.
- **Symptom:** the table became a CK target and a reachability root. The overlay would then
  overwrite data the program reads.
- **Fix:** a `lea` or `mov $imm` of a code address whose register is only dereferenced
  (never stored, copied, passed or branched through) is a data pointer, not CK
  (`_points_to_data`, `analysis/targets.py`).
- **Why:** any other use still means a code pointer, so mistakes fall on the safe side.
- **Test:** `test_sweep::test_reachability_excludes_data_that_decodes`;
  `test_groundtruth::test_corpus_truth_has_jump_tables` (datatext).
- **Commit:** b2c3291. The overlay side is OVL-1.

### TGT-2 Data pointer used long after it is loaded (libgcrypt)
- **Transfer:** none.
- **Where:** libgcrypt's SHA-512 AVX2 code.
- **Shape:** it loads its round constants' address 115 instructions before the first load
  from it. The table follows the function's `ret` in `.text`.
- **Symptom:** the search for the first use (16 instructions) gave up, so the table was taken
  as CK and reachable code.
- **Fix:** the data-use window grew from 16 to 256 instructions (`DATA_USE_WINDOW`).
- **Why:** this only changes how far the first use is looked for. Any use other than a load
  still means a code pointer.
- **Test:** `test_targets::test_constant_table_in_code_used_long_after_its_address_is_loaded`.
- **Commit:** 7ad7708.

### TGT-3 Entry point, init functions and lazy-binding PLT tails are always CK
- **Transfer:** kernel to `_start`; ld.so's indirect calls to `DT_INIT`, `DT_FINI` and the
  init/fini arrays; under lazy binding, the first PLT jump goes through the GOT to the PLT
  entry's own `push n; jmp PLT0` tail.
- **Where:** every executable; lazily bound programs (the corpus's clang builds and gcc
  non-PIE builds).
- **Symptom:**
  - `_start` has an FDE, so it was not taken as CK, and the kernel's jump to it hit `int3`
    in the overlay.
  - The jump to a lazy PLT tail went through the CALL table and violated.
- **Fix:** these addresses are always CK (`analysis/targets.py`).
- **Why:** they are code pointers stored in the ELF header, the dynamic section or the GOT,
  just not in relocated data the scan reads.
- **Test:** `tests/e2e/test_rewrite_corpus.py`.
- **Commit:** 11b8a21.

### TGT-4 IFUNC symbols and resolvers
- **Transfer:** ld.so's indirect call to an IFUNC resolver during relocation.
- **Where:** libc (63 exported IFUNC symbols, 46 `IRELATIVE` relocations), libm (85, 21).
- **Shape:** `STT_GNU_IFUNC` exports. Local IFUNCs are `R_X86_64_IRELATIVE` with the
  resolver as addend.
- **Symptom:** pyelftools names type 10 "STT_LOOS", so IFUNC exports were missing from ES.
  ld.so's call to the resolvers violated in whole-process runs.
- **Fix:** the reader maps "STT_LOOS" to `STT_GNU_IFUNC`, IFUNC exports are ES, and
  `IRELATIVE` addends are CK (`LOCAL_ADDRESS_RELOCS`).
- **Why:** ld.so calls resolvers through a pointer, which is CALL class.
- **Test:** `test_deploy::test_ifunc_symbols_are_exported_functions`;
  `scripts/target_stats.py` reports resolvers outside the CALL table (must be 0).
- **Commit:** 9ec659f.

### TGT-5 Non-PIE executables: canonical PLT entries and CIE personality routines
- **Transfer:**
  - other modules' references to a function the executable imports, which glibc resolves
    to the executable's PLT entry (the function's canonical address);
  - the unwinder's call to the personality routine named by a CIE.
- **Where:** python3.12 (non-PIE); corpus clang-nopie-O0 `exceptions`.
- **Shape:** the non-PIE data scan read `.dynsym`, which made every exported function of
  python3.12 a CK. After the scan stopped reading metadata sections, two kinds of real code
  pointers that it had found by accident were missing.
- **Symptom:** too many CK targets in python3.12. After that fix, the C++ unwinder hit `int3`
  in `exceptions`.
- **Fix** (e3752e6):
  - the data scan skips linking and unwinding metadata (`.dynsym`, `.symtab`, strings,
    hash, version, relocations, notes, dynamic, `.eh_frame*`, `.interp`);
  - canonical PLT entries (undefined `.dynsym` functions with a value) are ES;
  - personality routines named directly by CIEs are CK.
- **Why:** each target is now added for what the address means, not because it happens to
  look like a pointer.
- **Test:** `test_targets::test_non_pie_personality_and_canonical_plt_entries`.
- **Commit:** e3752e6.

### TGT-6 `.dynsym` read through its section header
- **Transfer:** none (ELF reading).
- **Where:** small non-PIE executables whose dynamic symbols are all undefined.
- **Shape:** `DT_GNU_HASH` hashes no symbol, and pyelftools sizes the table from it when it
  reads through `PT_DYNAMIC`.
- **Symptom:** the symbol table was undercounted, so relocations named missing symbols.
- **Fix:** read the `.dynsym` section when there is one, as readelf does
  (`elf/reader.py`).
- **Why:** the section header gives the real size.
- **Test:** `test_elf_reader::test_dynamic_symbols_when_nothing_is_hashed`.
- **Commit:** b2c3291.

### TGT-7 IFUNC resolvers of a static executable
- **Transfer:** indirect call from glibc's static start-up to each IFUNC resolver
  (`apply_irel` in `__libc_start_main`: `call *0x10(%r15)`).
- **Where:** every statically linked glibc program; found in libstdc++ tests
  `30_threads/{this_thread,jthread}/95989.cc` (`-static`), resolver `__wcpncpy_ifunc`.
- **Shape:** the program has no dynamic segment. Its `R_X86_64_IRELATIVE` relocations are in
  the allocated section `.rela.iplt`, between `__rela_iplt_start` and `__rela_iplt_end`, and
  the start-up code applies them itself.
- **Symptom:** the reader took relocations only from the dynamic segment, so TGT-4 never saw
  these resolvers. The rewritten program stopped at start-up with "CFI violation: icall".
  M2 tested static programs only without libc, and under the loader a static program ran as
  the original (LDR-4), so this showed up only once rewritten programs ran directly.
- **Fix:** without a dynamic segment, `ElfImage.relocations` reads the allocated RELA
  sections (`elf/reader.py`). Non-allocated ones (`--emit-relocs`) are not read.
- **Why:** these are the relocations the program applies to itself at run time, exactly what
  the dynamic tables are for a dynamically linked module.
- **Test:** `test_deploy::test_rewritten_static_program_runs_on_its_own`;
  `scripts/libstdcxx_check.py --launch both`.
- **Commit:** c4221aa.

### TGT-8 A padding nop after a code pointer read as a dereference (glibc 2.35 static)
- **Transfer:** indirect jump through the IFUNC PLT (`.iplt`) of a static program to the
  implementation its resolver chose.
- **Where:** glibc 2.35's static `strncmp_ifunc` (Ubuntu 22.04, GCC 11): any static program
  that calls `strncmp`/`strstr`. Found by the M5e matrix. The same shape is in glibc 2.39's
  static `__stpcpy_ifunc` and `strcpy_ifunc` (Ubuntu 24.04): latent there, it hits only a
  CPU on which the resolver picks the AVX2 variant (`compare_analysis`: +2 CK, nothing lost).
- **Shape:** `lea __strncmp_avx2(%rip),%rax; and $0x4,%ch; je 1f`, then alignment padding
  `cs nopw 0x0(%rax,%rax,1)` falling through to the next block.
- **Symptom:** `_points_to_data` took the nop's memory operand for a load through %rax, so
  the address was a pointer to data inside code (TGT-1), not CK. "CFI violation: plt" at
  the first call.
- **Fix:** multi-byte nops are skipped when looking for uses (`analysis/targets.py`).
- **Why:** a nop never accesses its memory operand. Skipping it only moves the search to the
  next real use, so any use other than a load still means a code pointer.
- **Test:** `test_targets::test_code_pointer_followed_by_padding_nop`;
  `tests/syscalls::test_static_children` in the ubuntu22.04 root (`scripts/roots.py`).
- **Commit:** 4c74ccc.

### TGT-9 The lazy TLS descriptor stub (glibc before 2.35)
- **Transfer:** the indirect call through a TLS descriptor (`call *(%rax)`, `-mtls-dialect=gnu2`).
- **Where:** any module with TLS descriptors and lazy binding, under glibc 2.28 to 2.34.
  Found by the M5e matrix (Debian 11: `test_tls_descriptors`).
- **Shape:** until a descriptor is first used, ld.so puts the module's own DT_TLSDESC_PLT stub
  in it (`push GOT+8; jmp *DT_TLSDESC_GOT`, into `_dl_tlsdesc_resolve_rela`). glibc 2.35
  removed lazy TLS descriptors, so on later versions the stub is never entered.
- **Symptom:** "CFI violation: icall at ... to ..." with the stub in the module's `.plt`.
- **Fix:** DT_TLSDESC_PLT is a loader-entered code pointer (CK), with DT_INIT and DT_FINI
  (`analysis/module.py` `entry_points`).
- **Why:** the dynamic section hands the address to ld.so, which stores it where the program
  calls it: a code-pointer constant, like DT_INIT.
- **Test:** `test_targets::test_tlsdesc_plt_stub_is_a_code_pointer`; the debian11 root.
- **Commit:** 4c74ccc.

## Labelling of indirect jumps

### LBL-1 ld.so tail-calls an exported-only libc function
- **Transfer:** indirect jump (tail call) across modules: `jmp *%rax` to `__libc_early_init`,
  with the pointer from `_dl_lookup_direct`.
- **Where:** ld.so `_dl_call_libc_early_init`, at every process start.
- **Symptom:** under the paper's Figure 2 (indirect jumps check RET only), every
  whole-process start violated. The target is ES only.
- **Fix:**
  - interim: indirect jumps check RET ∪ CALL (9ec659f);
  - then policy B: tail calls and jump-table dispatch check CALL only, and other jumps check
    CALL then RET (e3752e6, agreed with the user).
- **Why:** tail calls through pointers from symbol resolution (GOT, `dlsym`) are structural in
  x86-64 `-O2` code. Using the union for every jump would let any jump reach every return
  address (libc: 19,047 targets instead of 4,442).
- **Test:** `test_targets::test_ldso_tail_call_into_libc_is_labelled`;
  `test_hijack::test_tail_call_into_another_module` (`getppid` through `dlsym`);
  `tests/analysis/test_tail_calls.py`.
- **Commit:** 9ec659f, e3752e6.

### LBL-2 Lazy-binding resolver ends in `jmp *%r11`
- **Transfer:** indirect jump from ld.so's resolver to the resolved function.
- **Where:** ld.so's lazy-binding trampolines, `_dl_runtime_resolve_*` and
  `_dl_runtime_profile_*` (6 sites).
- **Shape:** the paper patched a `ret` in the 32-bit resolver. glibc 2.39 on x86-64 already
  jumps.
- **Fix:** these sites are PLT kind, so they check the CALL table (`analysis/targets.py`).
- **Why:** this is the paper's PLT policy, applied without a source patch.
- **Test:** `test_targets::test_ldso_resolver_jumps_are_plt_class`,
  `test_sweep::test_ldso_resolver_jumps`.
- **Commit:** b2c3291.

### LBL-3 `_dl_start_user` has no FDE
- **Transfer:** indirect jump from ld.so to the program's entry point (`jmp *%r12`).
- **Where:** ld.so `_dl_start_user`.
- **Shape:** hand-written start code with no unwind information.
- **Fix:** none needed. It stays `ijmp` (CALL then RET), and the entry point is CK in the
  program (TGT-3).
- **Why:** without frame information there is no evidence for a tail call.
- **Test:** `tests/analysis/test_tail_calls.py` (ld.so: 2 unlabelled).
- **Commit:** e3752e6.

### LBL-4 Stack switches and split returns: longjmp, setcontext, swapcontext, vfork
- **Transfer:** indirect jump after loading `%rsp` from saved state, or a return split into
  `pop; jmp`.
- **Where:** libc `__longjmp` (and its `_chk`/cancel variants), `setcontext`, `swapcontext`.
  Also `vfork`: in the child, with a shadow stack, `pop %rdi; jmp *%rdi`.
- **Shape:**
  - the longjmp family's jump is at entry height in stale CFI, which looks like a tail call;
  - vfork's jump goes to the caller's return address.
- **Symptom:** labelled `tail`, these would check only the CALL table, and their targets are
  return addresses.
- **Fix:** a function that writes `%rsp` other than by add/sub/and/lea of `%rsp`/`%rbp` or
  `mov %rbp,%rsp` is a stack switch, so its jumps stay `ijmp`. vfork's CFA after the `pop`
  is not at entry height, so it stays `ijmp` as well.
- **Why:** the targets are return addresses and need the RET table. vfork is the split-return
  case that the paper's IJ ⊇ RET rule was written for. Under binCFI the shadow stack is
  off, so vfork's `jmp` path does not run, but the label must still be right.
- **Test:** `test_targets::test_jump_labels` (shape `switch_stack`);
  `tests/analysis/test_tail_calls.py`.
- **Commit:** e3752e6.

### LBL-5 printf computed gotos stay unlabelled
- **Transfer:** indirect jump (computed goto, JT-1).
- **Where:** libc printf internals, 22 sites.
- **Shape:** the frame is still in place, and the table load is not at the jump, so the site
  has no table of its own.
- **Fix:** none needed. The sites are `ijmp` (CALL then RET) and their targets are CC.
- **Why:** correct as it is. Labelling them `jtab` would only drop the RET probe.
- **Test:** `tests/analysis/test_tail_calls.py` (libc: 29 unlabelled, every one explained).
- **Commit:** e3752e6.

### LBL-6 `DW_CFA_GNU_args_size` hid the frame state (libstdc++)
- **Transfer:** indirect tail calls such as virtual calls in tail position (`leave; jmp *%rax`).
- **Where:** libstdc++ (70 FDEs), libapt-pkg (49), libc (1). Any function that pushes call
  arguments.
- **Shape:** the FDE uses `DW_CFA_GNU_args_size` (0x2e). pyelftools 0.33 parses it, but its
  table decoder raises an exception.
- **Symptom:** no frame state, so tail calls fell back to `ijmp`: weaker, not a violation.
  libstdc++ had 10 unlabelled jumps.
- **Fix:** drop the opcode before decoding (`analysis/eh.py`). libstdc++ is now down to 2,
  which are crtstuff's (see the residue below).
- **Why:** the opcode records outgoing argument bytes and changes no CFA or register rule, so
  dropping it is exact.
- **Test:** `test_targets::test_jump_labels` (shape `args_size_tail`).
- **Commit:** 7ad7708.

## Translated code

### RW-1 `data16 data16 rex.W call __tls_get_addr`
- **Transfer:** direct call.
- **Where:** libstdc++, TLS general-dynamic sequences.
- **Shape:** padding prefixes kept for the linker's TLS relaxation.
- **Symptom:** the call was rejected as a 16-bit branch, so libstdc++ would not rewrite.
- **Fix:** with REX.W the operand-size prefix does not truncate the target, so this is an
  ordinary call (`disasm/insn.py`).
- **Why:** this is how the CPU decodes it. 16-bit branches without REX.W are still refused.
- **Test:** `test_rewrite_shapes::test_tls_general_dynamic_call_padding`.
- **Commit:** 7ad7708.

### RW-2 Jump tables in leaf functions: live red zone and flags
- **Transfer:** indirect jump in a leaf function.
- **Shape:** the leaf keeps data in the 128-byte red zone below `%rsp`, and flags can be live
  across the jump.
- **Fix:** the `ijmp`/`jtab`/`tail` lookup moves below the red zone, saves flags with
  `lahf`/`seto`, and ends in `ret $128`, which restores `%rsp` and jumps in one instruction.
  Function-boundary lookups (`ret`, `icall`, `plt`) keep scratch below `%rsp` and end in
  `jmp *-8(%rsp)`.
- **Why:** at function boundaries the red zone and flags are dead; inside a function they
  are not.
- **Since M5b:** the routine is entered by a call from the site (paired). M5b first had the
  site run the original jump again into the target's overlay jmp; since format 6 there is
  no overlay, and every jump routine ends in `ret $128` to the translation of the target it
  checked (design.md, "No executable original code").
- **Test:** `test_rewrite_shapes::test_jump_table_keeps_red_zone_and_flags`.
- **Commit:** 11b8a21.

### RW-3 Signals delivered during a lookup
- **Transfer:** asynchronous signal at any instruction of a lookup.
- **Fix:** all live state stays within 128 bytes below `%rsp`, which signal delivery skips.
- **Why:** the ABI guarantees that the kernel does not touch the red zone.
- **Test:** `test_rewrite_shapes::test_lookups_survive_signals` (about 2,300 signals).
- **Commit:** 11b8a21.

### RW-4 Transparent calls
- **Transfer:** direct and indirect calls.
- **Shape:** callees, the unwinder, `dlsym(RTLD_NEXT)` and `__builtin_return_address` read
  the return address.
- **Fix:** calls push the original return address: `push imm32` (non-PIE), or
  `call next; subq $delta,(%rsp)` (PIE), then `jmp`. Every `ret` is a lookup.
- **Why:** the original `.eh_frame` and C++ exceptions keep working unchanged. This is also
  why returns dominate the overhead.
- **Since M5b:** calls are real `call`s to a per-site stub that writes R over the pushed
  R', and returns are the original `ret` after a check, so calls and returns pair
  (design.md, M5b). The program still sees R.
- **Test:** `test_rewrite_shapes::test_direct_call_pushes_original_return_address`,
  `test_rewrite_shapes::test_indirect_call_forms`.
- **Commit:** 11b8a21.

### RW-5 `ret imm16`, `loop` and `jrcxz`
- **Transfer:** a return that pops arguments; rel8-only conditional branches.
- **Fix:** `ret imm16` is translated with its pop count. The rel8 forms branch to a nearby
  `jmp` that can reach the translated target: `loop .Lt; jmp .Ln; .Lt: jmp target; .Ln:`.
- **Test:** `test_rewrite_shapes::test_ret_imm16`, `test_rewrite_shapes::test_loop_and_jrcxz`.
- **Commit:** 11b8a21.

### RW-6 kCFI binaries are refused
- **Transfer:** indirect calls preceded by kCFI's type-hash check (`-fsanitize=kcfi`).
- **Shape:** the hash is read from the code before the callee through a register.
- **Symptom:**
  - the overlay can overwrite the hash: seen when a return address after a noreturn call
    made the preamble reachable and an island landed on the hash;
  - the data-pointer rule reads the hash load as a data use.
- **Fix:** detect kCFI and refuse to rewrite (`analysis/kcfi.py`; `rewrite` exits 2).
- **Why:** the user's decision, to keep the design simple. No Ubuntu 24.04 binary uses kCFI
  (byte scan of 3,170 ELF files). clang `cfi-icall` and `cfi-vcall` compare pointer values,
  which transparent calls keep, so those binaries still rewrite.
- **Since format 6:** the original code is no longer overwritten, so the first symptom is
  gone (the hashes stay readable); the refusal is kept.
- **Test:** `test_kcfi.py`.
- **Commit:** 11b8a21.

### RW-7 Indirect call through the red zone
- **Transfer:** indirect call (M5b paired call).
- **Where:** found by review; no binary known. The psABI lets any function keep temporary
  data in the red zone, so a non-leaf function may store a pointer just below `%rsp` and
  call through it.
- **Shape:** `call *d(%rsp)` with -16 < d < 0: the pointer overlaps the 8 bytes the call
  overwrites with its return address. The CPU reads the operand first. Since M5c also
  -48 < d <= -16: the stub's shadow-stack push writes there before the operand is read
  (`call __bincfi_ss_push` puts its return address at F-16 and spills three registers
  down to F-40).
- **Symptom:** the paired call's stub reads the operand after `call .Lk_S` has pushed R':
  it would check, and call, R' (or a spilled register) instead of the pointer.
- **Fix:** before the call, `lea -40(%rsp),%rsp; pushq d+40(%rsp); lea 48(%rsp),%rsp`
  copies the pointer to F-48, below everything the stub writes; the stub pushes
  `-40(%rsp)` (`rewrite/emit.py`, `IC_PARK`; M5b parked it at F-16).
- **Why:** everything below the return address is dead at a call (the callee's frame goes
  there), and F-48 is within the 128 bytes a signal frame skips.
- **Test:** `test_rewrite_shapes::test_indirect_call_through_the_red_zone` (d = -8, -12,
  -16, -24, -40, and -48, which is read as usual).
- **Commit:** aaacdc5; widened in 837370d.

### RW-8 Indirect jump into another module
- **Transfer:** checked indirect jump whose target is in another module (M5b).
- **Where:** found by review: longjmp (libc into the program), exception landing pads
  (libgcc into libstdc++ or the program), cross-module tail calls through memory.
- **Shape (M5b):** the jump routine only checked the target, and the site ran the original
  jump again into the target's overlay jmp. The rewriter checked that every target of *its*
  module had one; another module's targets were not its to check.
- **Symptom:** a target without an overlay jmp in the other module (an `int3`, or preserved
  original bytes) would trap or run unchecked original code. Forced in the test: SIGTRAP.
- **Fix:** a target outside the module leaves the routine with `ret $128` to the
  translation the dispatcher returned (`runtime/lookup.s`, `.Ljfar`).
- **Why:** the translation is correct whatever the other module's overlay holds. The
  routine was entered by a call, so the return stack buffer stays aligned; only that
  return is mispredicted.
- **Since format 6:** every jump, in the module or not, leaves this way (there is no
  overlay to re-run into). The test needs no forced `int3` any more: the other module's
  original code is not executable, so a jump that reached it would fault.
- **Test:** `test_whole_process::test_jump_into_another_module_goes_to_the_translation`;
  the pairing tracer counts these exits as "jumps".
- **Commit:** aaacdc5.

### RW-9 A library without code
- **Transfer:** none.
- **Where:** openSUSE Leap 15.6's `libicudata.so.suse65.1`, linked without start files: two
  segments, read-only data and `.dynamic`, nothing executable. Every ICU program loads it.
- **Symptom:** the rewrite failed (`min()` of no code ranges, writing the header's original
  code range), so prewarm failed for every program that loads ICU, and deny mode would
  refuse the original.
- **Fix:** the header records an empty range (`rewrite/emit.py`, `_header`); the loader does
  not read it. The copy gets the runtime segment like any module, with empty tables.
- **Why:** a module without code has no transfers to check, but deny mode needs its copy.
- **Test:** `test_whole_process::test_library_without_code` (a `-nostdlib` library with
  data only, read by a program run whole-process in deny mode).
- **Commit:** 4c74ccc.

## Overlay

**Superseded (header format 6, 2026-12-21).** The overlay was removed: a copy keeps every
original byte and maps its original code without `PROT_EXEC`, and nothing enters original
code natively any more (design.md, "No executable original code"; LDR-5 to LDR-8). The
entries are kept for their IDs; the tests they name (`test_overlay.py`) went with the
overlay. Data inside code (OVL-1, OVL-3) is now always read as it is in the original.

### OVL-1 Unreachable "instructions" are not overwritten
- **Where:** corpus `datatext`. The data after a `ret` even contains `90` and `cc` bytes.
- **Symptom:** the sweep decodes data after a `ret` as unreachable code. Overwriting it with
  `int3` broke the program.
- **Fix:** the overlay writes `jmp` or `int3` only over reachable instructions, and over
  nop/int3 padding runs that end at live code.
- **Why:** once every module is rewritten, only unchecked branches could reach those bytes.
- **Test:** `tests/e2e/test_rewrite_corpus.py` (datatext).
- **Commit:** 11b8a21.

### OVL-2 Targets too close for a jump (coreutils `id`)
- **Transfer:** return from libc into the program through the overlay (M2, original libc).
- **Where:** coreutils `id` `main`.
- **Shape:** `call atexit` goes to the program's own `atexit` stub (0x6ee0), which
  tail-jumps to `__cxa_atexit@plt`. libc's return lands on 0x28ad, a 3-byte `nopl`. The
  getopt loop head at 0x28b0, a jump-table target, follows 3 bytes later, so there is no
  room for a 5-byte `jmp`.
- **Fix:** a target without room runs its original instructions in place and falls through
  into the next target's `jmp`, stopping at any control transfer (and, since M5b, at
  `syscall`: OVL-4). `int3` is used only when that fails (`rewrite/overlay.py`).
- **Why:** ordinary instructions copied verbatim behave the same, and RIP-relative ones are
  correct at their original address.
- **Test:** `test_overlay::test_tight_targets_fall_through_original_bytes_into_a_jump`;
  `tests/e2e/test_rewrite_coreutils.py` (`id` workloads).
- **Commit:** 11b8a21.

### OVL-3 Jump tables inside code are preserved
- **Where:** a table right after a noreturn call (test shape). No compiler-generated table
  in libc, libcrypto, libm, ls, sort or ld.so is inside code.
- **Symptom:** decoded from the return address after the noreturn call, the table looked
  like reachable code and was overwritten.
- **Fix:** jump tables and RIP-relative read operands inside code are never overwritten, in
  both `--original-code` modes.
- **Why:** the user's design requirement. The program still reads its tables at their
  original addresses.
- **Test:** `test_overlay::test_jump_table_inside_code_is_untouched`.
- **Commit:** 11b8a21.

### OVL-4 Chains do not run a `syscall` in place
- **Transfer:** entry at a target with no room for a `jmp` (a native return, or since M5b
  an indirect jump run again into the overlay).
- **Where:** found by review; no chain in libc, ld.so, libstdc++, python3.12, perl, bash or
  libcrypto passes a `syscall`.
- **Shape:** the chain of OVL-2 runs original instructions in place, and a `syscall` among
  them would run as the original instruction.
- **Symptom:** the translation of a `syscall` may be a system-call hook (`execve` and the
  others the loader follows, rewrite/ldso.py); running it in place would skip the hook.
- **Fix:** chains stop at `syscall` (`rewrite/overlay.py`); such a target keeps an `int3`,
  and its module's jumps go to the translation (RW-8's `ret $128`).
- **Why:** an `int3` fails closed, as everywhere else in the overlay.
- **Test:** `test_overlay::test_chains_do_not_run_a_syscall_in_place`.
- **Commit:** aaacdc5.

## Loader

### LDR-1 `AT_ENTRY` when ld.so is run as a program
- **Transfer:** the kernel enters ld.so (`ld.so.cfi PROG`).
- **Shape:** rtld decides it was run as a program by comparing `AT_ENTRY` with its own
  `_start`. The rewritten ld.so's entry is the stub `__bincfi_rt_start`.
- **Symptom:** rtld treated itself as the main program and crashed in
  `rtld_setup_main_map`.
- **Fix:** the entry stub replaces `AT_ENTRY` (the new entry) with the original `_start`
  (`runtime/ldso/rt.c`).
- **Test:** every `cfi_runtime` test (tests/modcheck, tests/e2e/test_whole_process.py).
- **Commit:** 9ec659f.

### LDR-2 IFUNC resolvers run before `RT_CONSISTENT`
- **Transfer:** ld.so's indirect calls into a module that is still being relocated (IFUNC
  resolvers).
- **Symptom:** in the plan, the GTT was updated from `_dl_debug_state`. gdb showed that at
  startup `RT_CONSISTENT` comes after relocation, so the resolvers' module was not yet in the
  GTT.
- **Fix:** the GTT is kept from ld.so's own openat/mmap/munmap/close `syscall` sites. The
  mmap hook registers a module before any of its code runs.
- **Why:** this works the same at startup and for `dlopen`, and needs no private
  `link_map` offsets.
- **Test:** every whole-process test (libc's IFUNCs run at every start).
- **Commit:** 9ec659f.

### LDR-3 Rewritten module under the wrong loader
- **Transfer:** a cross-module lookup in a rewritten module loaded by the system ld.so.
- **Fix:** the link page is filled only by the binCFI loader, so a null pointer means the
  wrong loader. The module warns once and lets the transfer through.
- **Since format 6:** a copy under the system ld.so stops before any of its code runs (the
  loader enters the original entry point and initializers, which are not executable): it
  fails closed. The null-page path remains for a link page reverted at run time (M7).
- **Test:** `test_modcheck::test_wrong_loader_fails_closed`.
- **Commit:** 9ec659f; fc4880f.

### LDR-4 glibc's loader re-executes a static program
- **Transfer:** `execve` by ld.so itself: `ld.so.cfi PROG` (`bincfi run`) with a static PROG.
- **Where:** found with the libstdc++ `-static` tests (TGT-7).
- **Shape:** rtld, given a program without an interpreter, executes it again by its path.
  The open-time swap never sees it, and the new process image is the original program with
  no loader at all.
- **Symptom:** under `bincfi run` a static program ran unprotected, even in deny mode, with no
  message.
- **Fix:** first `bincfi run` decided the launch itself (a static program ran as its store
  copy, which is self-contained). Since M5 the loader's own `execve` site is hooked like
  every module's (rt.c `exec_follow`): a static target runs as its store copy. Without one,
  deny mode stops already when the loader opens the program; in warn mode it runs as it is,
  with a warning (exec following is best effort since 2026-12-21). `bincfi run`
  always goes through the loader again. Since LDR-15 the runtime runs the copy already when
  ld.so opens the program, on every glibc.
- **Why the store copy and not the loader:** a static program has no interpreter; its
  rewritten copy needs none (`deploy.interpreter_for`), and its IFUNC resolvers are handled
  in the copy itself (TGT-7). Since format 6 the copy carries the loader's runtime (LDR-7).
- **Test:** `test_deploy::test_run_static_program`, `test_syscalls::test_ldso_runs_static_program_from_the_store`.
- **Commit:** c4221aa; closed by M5.

### LDR-5 The vDSO returns natively
- **Transfer:** calls into the vDSO (`clock_gettime`, `gettimeofday`, `time`, `getcpu`),
  from libc's `dl_vdso_*` pointers (`call *%rax`) and from PLT jumps an IFUNC resolved into
  the vDSO; the vDSO's `ret`.
- **Where:** every process; found when the original code became non-executable.
- **Shape:** the vDSO is the kernel's code and cannot be rewritten. A call pushes the
  original return address R (transparent calls, RW-4), and the vDSO returns to R natively.
- **Symptom:** with the overlay, R's entry jmp took the return to R'; without it, R is not
  executable. The pairing tracer also counted every vDSO return as a mismatch.
- **Fix:** at start-up rt.c reads the vDSO's exported functions (`STT_FUNC` in its dynamic
  symbol table, at most 16, `__vdso_sgx_enter_enclave` left out: it takes stack arguments)
  into the sealed state page. Each has a 16-byte trampoline in rt.s that calls it and
  then returns through the loader's own `call __bincfi_ret; nopl; ret`, which checks its
  return address, R, like any rewritten return: on the shadow stack (the caller's call
  stub pushed R) or in the RET table (before M5c: `rt_vdso_return`, RET class). The
  dispatcher maps a call or jump to an exported entry to its trampoline; any other vDSO
  address is a violation (before: let through).
- **Why:** the vDSO returns into the loader, which is rewritten code's to translate; no
  original address is entered. The vsyscall page needs nothing: no module covers it, so a
  transfer there was already a violation.
- **Cost:** an unwinder walking out of the vDSO from a signal handler stops at the
  trampoline, which has no FDE.
- **Test:** `test_whole_process::test_vdso_through_the_loader` (20,000 rounds of the four
  calls, both call paths; the vDSO's ELF header as a target is a violation); the pairing
  tracer (`--pairing`) allows no mismatch.
- **Commit:** fc4880f.

### LDR-6 Signal handlers and `rt_sigreturn`
- **Transfer:** the kernel entering a signal handler; `rt_sigreturn` resuming at the
  frame's RIP.
- **Where:** every program that installs a handler; found when the original code became
  non-executable. vim installs `SIG_ERR` (-1) as its SIGTSTP handler, which the kernel
  accepts.
- **Shape:** `sigaction` passes the handler's original address, which the kernel enters
  natively. A handler may also set the frame's RIP (`uc_mcontext.gregs[REG_RIP]`) to an
  original address before returning.
- **Symptom:** the handler, or the resumed code, is not executable.
- **Fix:** `rt_sigaction` (13) and `rt_sigreturn` (15) join the hooked set
  (`rewrite/ldso.py`). `rt_sigaction` gives the kernel the handler's translation (a
  CALL-class target, else a violation) and the program the address it gave (`oldact`, from
  the per-signal tables in the state page). `sa_restorer` stays original: the kernel pushes
  it as the handler's return address, and the handler's rewritten `ret` translates it
  (`__restore_rt` is CK, in the RET class). `rt_sigreturn` must run at the site's stack
  pointer, where the kernel reads the frame: the generic hook drops its own frame, calls
  `rt_sigreturn_fix` (an original RIP in a rewritten module becomes its translation, CALL
  then RET table; a translated RIP stays) and makes the system call there (rt.s; lookup.s's
  no-loader path also drops its frame). A handler with bit 63 set (`SIG_ERR`) is no user
  address under 4- or 5-level paging: it is passed through, and a delivery faults as in
  the original. Any other handler outside every module stays a violation (executable memory
  binCFI does not track, such as `shmat(SHM_EXEC)`, must not be entered unchecked).
- **Why:** the kernel only ever enters translations, and the program sees only original
  addresses, as with return addresses (RW-4).
- **Test:** `test_whole_process::test_signal_handlers` (`signal`, `SA_SIGINFO`, `oldact`,
  `SIG_DFL`/`SIG_IGN`/`SIG_ERR`, a handler resuming at a label; a handler that is not a
  function entry is a violation); the vim app scenario.
- **Commit:** fc4880f.
- **Since LDR-17:** the kernel enters a loader trampoline (rt.s `__bincfi_sig_tramp`) and
  the handler's translation; the interrupted RIP stays translated, and the copies carry
  translated FDEs. `rt_sigreturn_fix` still translates an original RIP through the MTTs only,
  and a generic-hook site through the site table (LDR-18).

### LDR-7 Static programs carry the runtime
- **Transfer:** the kernel entering a static program (static or static-pie) at `e_entry`;
  the program's vDSO calls, signals and `execve`.
- **Where:** static programs (TGT-7); found when the original code became non-executable.
- **Shape:** a static program has no loader, so nothing translates its entry point, its
  vDSO returns or its signal handlers.
- **Symptom:** the kernel's jump to the original `e_entry` faults.
- **Fix:** the rewriter links rt.c/rt.s and the state pages into a static program's copy
  too (`ldso.is_static_program`, `prepare_static`), with entry `__bincfi_rt_start` and
  header flag 4 (static). rt_init registers the program from `AT_PHDR`, fills its link
  page, and skips the loader-only steps (stale-loader check, main-program registration, the
  loader's path for exec following).
- **Why:** one runtime for both: LDR-5, LDR-6 and exec following work in static programs
  as in dynamic ones. Dynamic executables keep their original `e_entry`: ld.so enters it
  through a checked jump, which goes to the translation.
- **Limitation:** a static program's dynamically linked children are not followed (it has
  no loader path to give them).
- **Test:** `test_deploy::test_static_program_carries_the_runtime` (static and static-pie:
  vDSO, signals, threads; output compared).
- **Commit:** fc4880f.

### LDR-8 libffi closures (ctypes)
- **Transfer:** a call to a libffi closure: ctypes `CFUNCTYPE` callbacks, GObject
  introspection, any `ffi_closure_alloc` user.
- **Where:** libffi.so.8.1.4 (`ffi_prep_closure_loc`, template at file offset 0x9414);
  found with a python ctypes `qsort` callback.
- **Shape:** libffi asks `mmap` for writable and executable memory (or a dual mapping of a
  temporary file) and writes a trampoline per closure: `[endbr64;] lea -N(%rip),%r10;
  jmp *M(%rip)`, then the address of `ffi_closure_unix64` or its SSE variant.
- **Symptom:** before: executable memory outside any module (refused in deny mode;
  python's ctypes raises MemoryError). Generated code is not supported.
- **Fix:** the rewriter recognises libffi (`rewrite/libffi.py`: `ffi_prep_closure_loc` and
  the template's bytes) and records its closure entries (the code addresses
  `ffi_prep_closure_loc` takes with `lea`, at most 3) in the header (`ffi[3]`, flag 8).
  libffi's PLT/GOT transfers to `mmap`/`mmap64` set a marker bit in the flags argument
  (`orl $0x1000000,%ecx`); rt strips it, maps the memory without `PROT_EXEC` and
  registers it as K_FFI. A call or jump into K_FFI must hold the exact template followed
  by one of a rewritten libffi's listed entries: the dispatcher returns that entry's
  translation and sets the caller's saved `%r10` to the trampoline's address, as the `lea`
  would. Anything else there is a violation.
- **Why:** the trampolines are interpreted, never run, so deny mode stays strict and no
  generated code executes. The marker is no security boundary: a K_FFI region allows only
  what a direct call to a listed entry allows. A closure installed as a signal handler is
  entered with its `%r10` by the loader's trampoline (LDR-21).
- **Test:** `test_whole_process::test_libffi_closures` (closures called through `qsort`
  and directly; a forged trampoline is a violation); `test_libffi.py`.
- **Commit:** fc4880f.

### LDR-9 Holes between the segments of an image the kernel mapped (glibc 2.35 ld.so)
- **Transfer:** a call into executable memory the program mapped itself (M5 executable
  memory), and `mprotect` adding `PROT_EXEC`.
- **Where:** the loader copy of glibc 2.35 (Ubuntu 22.04): its read-only segment ends at
  0x37000 and its RW segment starts at 0x38620, so one page between them belongs to no
  segment. Any image the kernel maps itself can have such holes: the loader, a program it
  starts directly, a static program. Found by the M5e matrix (`tests/syscalls::
  test_executable_memory` in the ubuntu22.04 root).
- **Shape:** the kernel maps PT_LOAD segments one by one and leaves the holes between them
  unmapped. glibc's loader reserves the holes of the libraries it maps (PROT_NONE), but
  nothing reserved the images the kernel mapped. `mmap(NULL, …)` can then return a page
  inside a module's range.
- **Symptom:** `exec_memory` took the new page for the module's own pages (it overlaps the
  module), so it was not registered as K_ANON, and the first call into it was "CFI
  violation: icall … to 0x…000". In deny mode `mprotect(PROT_EXEC)` on such a page was let
  through for the same reason (no checked transfer could reach it, but executable memory
  binCFI didn't make should not exist there).
- **Fix:** rt_init reserves the holes of the loader, of the main program and of a static
  program (`reserve_holes` in rt.c, from their program headers; a copy's own headers are in
  its appended segment), with PROT_NONE `MAP_FIXED_NOREPLACE` mappings, as glibc does. A
  hole the kernel already put something in (the vDSO can land in a static program's) is
  split until each part is free or taken.
- **Why:** with the holes reserved, no later mapping lands inside a module's range, so the
  overlap rule of `exec_memory` holds. Reservations cost no memory (`MAP_NORESERVE`).
- **Test:** `test_deploy::test_kernel_mapped_image_holes_are_reserved` (a static-pie
  linked with a hole; no unmapped page inside its span while it runs); the ubuntu22.04
  root's `test_executable_memory`.
- **Commit:** 4c74ccc.

### LDR-10 The program header table found from the ELF header (RHEL, Fedora, old kernels)
- **Transfer:** none: ld.so's start-up, and the kernel's AT_PHDR.
- **Where:** the loader copy on Rocky 9 and 10, Amazon Linux 2023
  and Fedora 45: every process crashed in ld.so before the program ran. Found by the M5e
  matrix. Old kernels have the same trouble with executables.
- **Shape:** glibc's `dl_main` takes its own program header table as `__ehdr_start +
  e_phoff`, a file offset used as a memory offset, and scans it for PT_GNU_RELRO; kernels
  before 5.18 (RHEL 8's 4.18) compute AT_PHDR as the first PT_LOAD's vaddr - offset plus
  e_phoff. Both hold only if the table's segment has the first PT_LOAD's vaddr - offset. A
  copy's table moves into its appended segment, which was placed at the next page after the
  end of the file: RHEL and Fedora keep ld.so's `.symtab`, so its file (0xe6000 bytes on
  Rocky 9) is far longer than its image (0x3b000), and RHEL 8's binaries (2 MiB
  max-page-size) have RW segments 0x200000 above their file offset.
- **Symptom:** `__ehdr_start + e_phoff` pointed past the mapping: SIGSEGV in ld.so in every
  process (Rocky 9). On an old kernel a directly started copy would get a wrong AT_PHDR.
- **Fix:** the new segments keep the first PT_LOAD's vaddr - offset: `emit.plan_layout`
  places them above the end of the file as well as above the image, and `elf/writer.py`
  writes each at file offset vaddr - delta, zero padded; `write_file` leaves zero pages as
  holes, so the padding takes no disk space.
- **Why:** the ELF header plus e_phoff is then the table's address in memory, for every
  reader that assumes so. Libraries never needed it (glibc finds their table through the
  PT_LOAD covering e_phoff), but one rule for all copies is simpler. The gap the larger
  vaddr leaves is reserved like any other hole (LDR-9, LDR-11).
- **Test:** `test_deploy::test_program_headers_are_found_from_the_elf_header` (a segment
  gap; a file longer than its image); the M5e roots (Rocky, Fedora, AL2023) whole-process.
- **Commit:** 4c74ccc.

### LDR-11 The vDSO in a hole of an image the kernel mapped
- **Transfer:** a call to a vDSO function (`clock_gettime`) from a static-pie, or from any
  image the kernel maps itself (the loader, a program it starts).
- **Where:** a glibc static-pie whose copy has a gap below its new segments (LDR-10); found
  by `test_deploy::test_static_program_carries_the_runtime[-static-pie]` after LDR-10.
- **Shape:** the kernel maps the vDSO after the image, top down: depending on ASLR it lands
  in a gap of the image (about one run in three for a 1 MiB gap), before rt_init can reserve
  the holes (LDR-9). The vDSO is then inside the module's span: the module's lookup routines
  took it for one of the module's own addresses, and its registration removed the module's
  entry from the runtime's table (entries are disjoint).
- **Symptom:** "CFI violation: icall ... to" the vDSO function.
- **Fix:** rt_init registers the vDSO first and `add_mod` splits an image's entry around it
  (rt.c); a lookup routine that misses its own tables for a target inside its span asks the
  dispatcher before reporting (`BINCFI_INSIDE` in lookup.s). The dispatcher finds the vDSO,
  or the module itself and misses again: still a violation.
- **Why:** the vDSO is the only mapping that can be in such a hole: the kernel maps it
  during exec, everything else comes after rt_init has reserved the holes, and glibc
  reserves the holes of the libraries it maps. The extra dispatcher call is on the miss
  path only.
- **Test:** `test_deploy::test_vdso_in_a_hole_of_a_static_program` (runs until the vDSO has
  landed inside the image twice).
- **Commit:** 4c74ccc.

### LDR-12 libffi 3.5: static trampolines
- **Transfer:** a call to a libffi closure (ctypes callbacks).
- **Where:** libffi 3.5 (`libffi.so.8.2.0`: Ubuntu 26.04, Fedora 45), built with static
  trampolines. Found by the M5e matrix (`test_libffi::test_system_libffi_is_recognised`).
- **Shape:** besides the template of LDR-8, `ffi_prep_closure_loc` can set up a static
  trampoline: libffi maps a code page of its own file executable (`mmap(PROT_READ|PROT_EXEC,
  MAP_PRIVATE|MAP_FIXED, fd)`) next to a data page holding (closure, entry); the trampoline
  pushes 16 bytes and jumps to an `_alt` entry, `mov 8(%rsp),%r10; add $16,%rsp; jmp
  ffi_closure_unix64`. libffi uses them whenever that mapping works.
- **Symptom:** `ffi_prep_closure_loc` takes six code addresses (three `_alt` entries), more
  than the header's three: libffi was not recognised, and ctypes callbacks failed in deny
  mode. Recognised as it was, libffi would have mapped its trampoline page through
  `ffi_memory` (non-executable, K_FFI), and every closure call would have met bytes that
  are not the template: a violation.
- **Fix:** rt.c refuses an executable file mapping requested by libffi (`MAP_FFI` without
  `MAP_ANONYMOUS`: -EACCES); libffi then marks static trampolines unsupported and uses the
  template in anonymous memory. `rewrite/libffi.py` leaves the `_alt` entries out (an
  entry that starts with `[endbr64;] mov 8(%rsp),%r10`).
- **Why:** the dispatcher can set `%r10` but cannot push, so a static trampoline cannot be
  interpreted; the template path is libffi's own fallback. A dual mapping of a temporary
  file (libffi's other fallback) is not needed: the anonymous request succeeds.
- **Test:** `test_libffi::test_static_trampoline_entries_are_not_listed` (assembled libffi
  3.5 shape); `test_whole_process::test_libffi_closures` in the ubuntu26.04 and fedora45
  roots.
- **Commit:** 4c74ccc.

### LDR-13 `ld.so --argv0` before glibc 2.33
- **Transfer:** exec following (`rt_exec`): a child with a store copy runs as `LOADER --argv0
  ARGV0 PROGRAM ARGS`.
- **Where:** glibc 2.28 to 2.32 (RHEL 8, Debian 11, Ubuntu 20.04). Found by the M5e matrix.
- **Shape:** ld.so learned `--argv0` in 2.33. Before that, it takes `--argv0` for the program.
- **Symptom:** every followed child failed: "--argv0: error while loading shared libraries"
  (exit 127).
- **Fix:** the runtime implements the option itself, on every version. `rt_init` takes
  `--argv0 A` off the argument vector (argc and argv[0] move up two slots, and ld.so starts on
  the stack pointer `rt_init` returns), and `rt_openat` writes A into the program's argv[0]
  slot when ld.so opens the program, as glibc 2.33's `_dl_argv[0] = argv0` does.
- **Why:** at that open ld.so has copied the name, and it has not yet dropped its own
  arguments (`_dl_skip_args` before 2.36, `_dl_start_args_adjust`, which copies the slots,
  from 2.36). One path for all versions, no version check.
- **Test:** `test_syscalls::test_child_keeps_its_argv0` and the exec-following tests;
  `test_rewrite_corpus` (which runs `--argv0` itself); the debian11, ubuntu20.04 and rocky8 roots.
- **Commit:** 4c74ccc.

### LDR-14 libffi closures before libffi 3.3 (RHEL 8)
- **Transfer:** a call to a libffi closure (ctypes callbacks).
- **Where:** libffi 3.1 (`libffi.so.6`, RHEL 8). 3.3 (Debian 11, Ubuntu 20.04, Leap 15.6) has the
  template form of LDR-8. Found by the M5e matrix.
- **Shape:** `ffi_prep_closure_loc` writes the trampoline with stores: `movabs
  $ffi_closure_unix64,%r11; movabs $closure,%r10; clc|stc; jmp *%r11`. The carry flag tells
  `ffi_closure_unix64` (`jb`) whether to save the SSE argument registers.
- **Symptom:** libffi was not recognised: its closures were executable memory deny mode
  refused.
- **Fix:** `rewrite/libffi.py` recognises the stores (the halfwords 0xbb49, 0xba49, 0x49f8,
  0xe3ff in `ffi_prep_closure_loc`) and the exported `ffi_closure_unix64`. The copy carries
  two stubs, `stc; jmp ENTRY'` and `clc; jmp ENTRY'`, whose offsets the header lists after the
  entry (flag FLAG_FFI_CARRY). The dispatcher (`ffi_target`) checks the 24 bytes, that the
  entry is the listed one, sets %r10 from the trampoline and returns the stub for its
  `clc` or `stc`.
- **Why:** the lookup routines do not keep the flags of an indirect call, so the carry flag
  is set after them, in the copy's own code. `%r11` is not set: `ffi_closure_unix64` does not
  read it.
- **Test:** `test_libffi::test_libffi_before_3_3_gets_carry_stubs`;
  `test_whole_process::test_libffi_closures` (a closure with a double argument, and a forged
  entry) in the rocky8 root.
- **Commit:** 4c74ccc.

### LDR-15 A static program run by ld.so before glibc 2.34
- **Transfer:** the start of a static program under the binCFI loader (`bincfi run PROG`,
  `ld.so.cfi PROG`, libstdcxx_check's loader launch of the `-static` tests).
- **Where:** glibc 2.28 to 2.33 (Debian 11, Ubuntu 20.04, Fedora 29 to 34; RHEL 8's 2.28 has
  the later behaviour). Was the M5e part 1 "known difference".
- **Shape:** glibc 2.34 and later, given a program without an interpreter, execute it again
  by its path (`execve("./st", ["./st", ...])`), which LDR-4 relies on. Earlier versions map
  it as if it were dynamic and crash.
- **Symptom:** `bincfi run STATIC` crashed (SIGSEGV), as `ld.so STATIC` does with the
  system's loader. Static store copies ran directly, and followed execs of static programs
  worked (they never go through ld.so).
- **Fix:** the runtime does what 2.34 does, on every version, when ld.so opens the program
  (rt.c `static_main`, from `rt_openat` while the main program is pending): it executes the
  program's store copy with the program's arguments (argv[0] the path ld.so was given, or
  `--argv0`'s, LDR-13) and environment. Without a copy, deny mode refuses it with the
  message for an original module (`denied: not instrumented`); warn and quiet run it as it
  is, as exec following does. ld.so's own re-execution is never reached.
- **Why:** one behaviour on every glibc, without a second launch path in `bincfi run`, as
  LDR-13 does for `--argv0`. A set-id program is left to ld.so: executing it would give it
  privileges that `ld.so PROG` never does. `BINCFI_FOLLOW_EXEC=off` no longer leaves a static
  main program unprotected (ld.so's re-execution went through exec following).
- **Test:** `test_deploy::test_run_static_program`,
  `test_syscalls::test_ldso_runs_static_program_from_the_store` (they skipped on these
  versions before), `test_deploy::test_loader_gives_a_static_program_its_arguments`; pass in
  the debian11, ubuntu20.04, fedora33 and rocky8 roots.
- **Commit:** 49a6947.

### LDR-16 A followed child whose environment names no store (`env -i`)
- **Transfer:** `execve` followed by a protected parent, with an environment that has no
  `BINCFI_STORE`, `XDG_CACHE_HOME` or `HOME` (or other ones).
- **Where:** coreutils `env/env-null` (`env -i PATH=... env -0`), and any `execle` with a
  minimal environment. Was an open case after M5 (a known difference in
  `scripts/coreutils_check.py`).
- **Shape:** the parent decides the redirect with its own store (it has the child's copy);
  the child's loader looked for the store in the child's environment and found none.
- **Symptom:** the child's libraries loaded as originals: `WARNING: not instrumented, CFI
  not enforced: …/libc.so.6`, then SIGSEGV at the first call into one. A rewritten copy
  started directly (its interpreter the binCFI loader, as coreutils_check's programs are)
  was not redirected at all, and failed the same way.
- **Fix:** exec following tells the child's loader the store it found the copy in:
  `loader --bincfi-store DIR --argv0 A PROG ARGS` (and for the system ld.so run as a
  program). `rt_init` takes the option off the argument vector, as it takes `--argv0`
  (LDR-13), and uses DIR whatever the environment says (not under `AT_SECURE`). A rewritten
  copy is now redirected like an original with a copy (`exec_class`: X_LOADER), so it gets
  the store too.
- **Why:** the store that decided the redirect is the one the child must use; the child's
  environment is left as the program made it (`env -i env` still prints nothing). Modes and
  `BINCFI_FOLLOW_EXEC` still come from the child's environment (docs/syscalls.md §8).
- **Test:** `test_syscalls::test_child_with_a_cleared_environment[original|copy]` (SIGSEGV
  without the fix); coreutils `env/env-null` passes.
- **Commit:** 49a6947.

### LDR-17 Unwinding through a signal frame: translated FDEs
- **Transfer:** libgcc (or another DWARF unwinder) unwinding from a signal handler through
  the signal frame into the interrupted code: a throw from a handler, `backtrace()` in a
  handler, the cancellation of a blocked thread, a profiler.
- **Where:** every program and every root. libstdc++'s
  `30_threads/condition_variable/members/103382.cc`; a C++ exception thrown from a SIGSEGV
  handler (`-fnon-call-exceptions`); `backtrace()` in a SIGPROF handler; `pthread_cancel` of
  a thread blocked in a cancellation point. Was the known limitation of M5e part 1 (usage.md).
- **Shape:** the kernel saves the interrupted RIP, a translated address. No unwind
  information described translated code, call stubs, lookup routines or the loader's runtime.
- **Symptom:** a throw from a handler ended in `std::terminate`; `backtrace()` stopped at the
  signal frame; a cancelled thread skipped its C++ destructors and C++ `pthread_cleanup_push`
  handlers (C cleanup handlers ran).
- **Fix** (decided with the user, 2026-12-23: the RIP stays translated; docs/syscalls.md §0,
  B1 and F). Every copy carries unwind tables for its new code (rewrite/ehframe.py):
  - **Translated FDEs:** one per original FDE, over the translations of its instructions,
    with the same CFA program. The rows are written as `.cfi_*` directives in the emitted
    assembly, each at the translated label of the same original instruction (the program's
    operations verbatim, as `.cfi_escape`), and gas encodes the advances. A CFA expression
    that reads `%rip` (lazy PLT entries) is evaluated at each instruction.
  - **Inserted sequences** add their own rows between `DW_CFA_remember_state` and
    `DW_CFA_restore_state`: a hooked system call (`%rsp` 128 bytes lower), form-B jumps
    (136), RW-7's parked pointer. Call stubs are placed after each FDE, in FDEs of their own,
    as callee frames (CFA = `%rsp` + 8).
  - **Translated LSDAs:** call sites at the translated labels. LPStart is explicit and equal
    to the original one, so landing pads stay original and `eh_return`'s checked jump sees
    landing-pad targets. Action, type and specification tables are copied, pc-relative type
    entries re-encoded.
  - **CIEs** are written as directives; the personality stays the original routine, a CALL
    target.
  - **binCFI's own code:** lookup.s and rt.s carry hand-written rows; rt.c is compiled with
    `-fasynchronous-unwind-tables`. rt.s records the slot of every register it saves.
    Without the rule for `%rbp`, an unwinder lost the caller's frame pointer in the
    cross-module dispatcher, and crashed in libgcc two frames up.
  - **A merged `.eh_frame_hdr`** in the new segment (the original entries and the new ones,
    sorted), which `PT_GNU_EH_FRAME` now names. `dl_iterate_phdr`, `_dl_find_object`
    (LDR-19) and static programs find it there.
  - **Checked after assembly:** the assembled row at every instruction's translation must be
    the original row there (LDR-20 at returns). An FDE that differs is left out of the table
    and reported by `bincfi rewrite` ("unwind tables: …"): an unwinder finds nothing rather
    than a wrong rule.
  - The handler sees the translated RIP. `rt_sigreturn_fix` translates an original RIP a
    handler set only through the MTTs (docs/syscalls.md §0, A3), and a generic-hook site
    through the site table (LDR-18). `.bincfi.map` stays an unloaded section, for tools.
- **Why:**
  - At a translated instruction boundary the machine state is the original state at that
    instruction (each translation starts with it), so the original rows describe it.
  - No per-instruction reverse map is loaded. The cost is about the module's own unwind
    tables: libc 2.39 3788 FDEs and 287 KB, libstdc++ 392 KB, ld.so 29 KB.
  - Withdrawn first approach (2026-12-23): loading `.bincfi.map` (about twice the code) and
    showing handlers original addresses, with `rt_sigreturn` resuming at any instruction.
- **Residue:** `dladdr` and `si_addr` of frame 0 give binCFI addresses (usage.md). Code that
  has no original FDE has no translated one: an unwinder stops there, as it does natively (a
  static program's IFUNC PLT).
- **Test:**
  - `tests/unit/test_ehframe.py`: the rows at every instruction, found through the copy's
    own header, for hand-written shapes and for ld.so, libc, libstdc++ and python3.12; the
    lookup routines covered; landing pads unchanged; `.bincfi.map` in no `PT_LOAD`; an FDE
    with a wrong row left out.
  - `test_whole_process::test_unwinding_through_signal_frames`: throws from a SIGSEGV handler
    caught in `main`; `backtrace()` in the handler reaching `main`; cancellations running
    C++ destructors.
  - `test_kernel_interfaces::test_same_as_native`: `profile` (1000 SIGPROF backtraces, each
    reaching `_start`), `fpe`, `cancel`.
  - libstdc++'s 103382, dropped from `libstdcxx_check.py`'s known differences.
- **Commit:** 49a6947.

### LDR-18 Cancelling a thread blocked in a system call (glibc 2.41 and later)
- **Transfer:** SIGCANCEL's handler deciding whether to act on the system call it
  interrupted.
- **Where:** glibc 2.41 to 2.44 (Debian 13, Ubuntu 26.04, Fedora 42 to 45): `pthread_cancel`
  of a thread blocked in `read` on a pipe, or in `open` of a FIFO. Found while fixing
  LDR-17.
- **Shape:**
  - Every cancellable system call is made at one `syscall` instruction in
    `__syscall_cancel_arch`, with the number in a register.
  - binCFI hooks such sites (their number is not a constant), and the system call ran
    inside the runtime (`rt_syscall`).
  - SIGCANCEL's handler acts only when the interrupted PC is between
    `__syscall_cancel_arch_start` and `__syscall_cancel_arch_end`. Otherwise the call
    restarts (`SA_RESTART`), with SIGCANCEL now blocked.
- **Symptom:** `pthread_join` waited forever. A `pause()` was still cancelled, on its EINTR,
  after the handler had returned.
- **Fix:**
  - **One instruction for unchanged calls:** the generic hook makes every system call it
    does not change itself, at one instruction (rt.s `__bincfi_sys_plain`), with the site's
    registers except `%rsp`, `%rcx` and the flags. That covers the numbers `rt_syscall` does
    not handle (`rt_followed`) and the ones it passes on unchanged (`RT_PASS`: an `open` that
    is not of /proc/self/exe, an mmap that is not executable, …).
  - **The site table:** the rewriter lists every generic-hook `syscall` site in the copy
    (header field 128, format 8): {the site, its translation, the return address of its call
    to `__bincfi_syscall`, the translation of the next instruction}, sorted.
  - **The handler sees the site's state:** `rt_sig_enter` changes only an interrupt at
    `__bincfi_sys_plain`'s `syscall` or right after it. It finds the site by the return
    address at `%rsp`, and shows RIP at the site's `syscall` (as the kernel leaves it to
    restart the call) or after it, `%rcx` likewise, and the site's `%rsp` (the hook runs
    below the red zone, its return address at `%rsp`). Every other RIP stays translated
    (LDR-17).
  - **Back at `rt_sigreturn`:** the site resumes at its translation, so a restarted call goes
    through the hook again; the instruction after it at its translation.
    This mapping is deliberate. It applies only to the RIP the handler was shown, unchanged;
    a handler that sets RIP to a site's original address is a violation (LDR-28).
  - **The number as the kernel reads it:** the slow path now takes the number from `%eax`,
    as the kernel does. Before, a number with high bits set passed the C dispatch unhandled
    and the kernel still ran it.
- **Why:**
  - The site's state at that instruction is the original state, so glibc's own check holds.
  - The table costs 16 bytes a site: 56 sites, 896 bytes, in glibc 2.39's libc.
  - The only calls still made inside the runtime are the ones it changes: exec following,
    /proc/self/exe, executable memory, `munmap`, `rt_sigaction`.
- **Test:** `test_whole_process::test_unwinding_through_signal_frames`: cancellations in
  `read` and in `open` of a FIFO, each running a C++ destructor; a handler interrupting
  `syscall(SYS_read)`, which then restarts. `test_kernel_interfaces::test_same_as_native`:
  `cancel` (`accept`, `pthread_cond_wait`, `nanosleep`, a C cleanup handler) and `restart`.
  Hung without the fix on Debian 13 (glibc 2.41).
- **Commit:** 49a6947.

### LDR-19 The loader's code and `_dl_find_object` (glibc 2.35 and later)
- **Transfer:** libgcc looking up the FDE of a pc in the loader copy's new segment: ld.so's
  translated code (lazy binding, TLS, `dlopen`) and binCFI's runtime (every cross-module
  dispatch, the system-call hooks).
- **Where:** glibc 2.35 and later with libgcc 12 and later (Ubuntu 22.04 on). Found by the
  SIGPROF test (B1): about half of the samples interrupted the loader's dispatcher.
- **Shape:**
  - libgcc 12 and later find FDEs only through `_dl_find_object` when glibc has it, with no
    fallback to `dl_iterate_phdr`.
  - libc exports `_dl_find_object` (GLIBC_2.35), a stub that jumps to ld.so's. ld.so answers
    from each link map's `[l_map_start, l_map_end)`.
  - For rtld's own map, `l_map_end` is ld.so's link-time `_end`, the end of its original
    image, so the copy's new segment above it belongs to no object. Other modules' maps end
    at their last `PT_LOAD`, which is the new segment.
- **Symptom:** a `backtrace()` that met a pc in the loader's copy stopped there.
- **Fix:**
  - The loader writes its code range and load base into every module's link page (offsets
    56, 64 and 72; rt.c `fill_link`).
  - libc's translated `_dl_find_object` replaces a pc in that range with the loader's base.
    The base is in rtld's map, whose `PT_GNU_EH_FRAME` names the copy's merged header.
  - The fix relies only on the exported symbol and the public `struct dl_find_object`.
- **Why:**
  - Changing rtld's `l_map_end` would need glibc's private link-map layout.
  - Pointing ld.so's `_end` references elsewhere would also move the minimal malloc's arena,
    which starts at `_end`.
  - `dladdr` of the loader's new code still finds nothing (frame 0's `dladdr`, LDR-17).
- **Test:** `test_kernel_interfaces::test_same_as_native[profile]`. `_dl_find_object` finds
  the loader's executable mapping ("loader code found: 1"), and every SIGPROF backtrace
  reaches `_start`. Without the fix, 476 of 1000 samples stopped in the loader.
- **Commit:** 49a6947.

### LDR-20 Saved-register slots below `%rsp` at a return
- **Transfer:** an unwinder at a `ret`'s translation: a signal interrupting it, or the frame
  above `__bincfi_ret`.
- **Where:** every function whose epilogue pops callee-saved registers before its `ret`.
  Found by the SIGPROF test (B1).
- **Shape:** after `pop %rbx; pop %rbp`, GCC's rows keep naming the slots the registers were
  saved in until the `ret`. The values are still there, and a native `ret` writes nothing.
  The `ret`'s translation calls `__bincfi_ret` first, whose return address and spills
  overwrite those slots, now below `%rsp`.
- **Symptom:** an unwinder restored a garbage `%rbp` and crashed in libgcc's
  `x86_64_fallback_frame_state`, reading code at a wrong pc.
- **Fix:** at a `ret`, the translation gives a register whose rule names a slot below `%rsp`
  `DW_CFA_same_value`, from its first byte to the original `ret` (`FramePlan.dead_slots`).
  The check after assembly expects the same rule there. At first it did not, and it left
  out every such FDE: 1983 of libc's 3788.
- **Why:** at a return the registers already hold their callers' values, so "same value" is
  the exact state.
- **Test:** `test_ehframe::test_translated_rows_equal_the_original` (the rows at a `ret`
  after two pops); `test_kernel_interfaces::test_same_as_native[profile]`.
- **Commit:** 49a6947.

### LDR-21 A libffi closure as a signal handler
- **Transfer:** signal delivery to a libffi closure: a ctypes callback given to `signal()` or
  `sigaction()`.
- **Where:** every libffi binCFI interprets (LDR-8, LDR-12, LDR-14). Found by the review of
  code addresses given to the kernel (docs/syscalls.md §0, A1).
- **Shape:** the handler is a closure trampoline in `K_FFI` memory. Calling it means entering
  the closure entry's translation with `%r10` set to the trampoline's address, as its `lea`
  would. The dispatcher gives both, but the kernel enters a handler with no `%r10` of its own.
- **Symptom:** before: `rt_sigaction` reported a violation ("signal handler").
- **Fix:**
  - The `rt_sigaction` hook keeps the `%r10` that `rt_dispatch` gives with the translation, per
    signal (`sig_r10`). It is written under the update lock before the system call, and put
    back if the call fails.
  - `rt_sig_enter` returns it with the handler (`%rax:%rdx`), and `__bincfi_sig_tramp` sets
    `%r10` before entering the handler. For any other handler the value is 0.
- **Why:** the closure is entered exactly as its trampoline would enter it, and nothing
  generated runs. `%r10` is not an argument register, so no other handler reads it at entry.
- **Test:** `test_whole_process::test_libffi_closures`: in "handler" mode, three `SIGUSR1`s
  reach the closure, and `signal()` gives the closure's address back.
- **Commit:** 49a6947.

### LDR-22 Syscall user dispatch
- **Transfer:** none. Every system call binCFI's own code makes: the hooks, the generic hook,
  the runtime.
- **Where:** `prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, offset, len,
  selector)`, Linux 5.11 and later. Its user is Wine, which runs code binCFI does not rewrite
  anyway. Found by the review of code addresses given to the kernel (A5).
- **Shape:** while the selector byte says "block", the kernel sends `SIGSYS` for every system
  call made outside `[offset, offset + len)`.
- **Symptom:** binCFI makes its calls from its segment and from the loader, outside any range
  the program names, so the program's `SIGSYS` handler would get binCFI's calls.
- **Fix:** `prctl` (157) is followed in every module. `PR_SYS_DISPATCH_ON` is refused with
  `EINVAL`, in every mode, with a warning unless the mode is `quiet`. Every other request is
  passed through.
- **Why:** `EINVAL` is what a kernel without the feature returns, so programs fall back. No
  range could hold binCFI's calls and still mean what the program asked for.
- **Test:** `test_kernel_interfaces::test_syscall_user_dispatch_is_refused`. Through `prctl()`
  and `syscall(SYS_prctl)`, natively 0; under binCFI −1 with `EINVAL`, plus the warning.
- **Commit:** 49a6947.

### LDR-23 `personality(READ_IMPLIES_EXEC)`
- **Transfer:** any transfer into memory mapped readable after the call. With the flag, the
  kernel adds `PROT_EXEC` to every `PROT_READ` mapping, so the original code of every library
  ld.so maps later becomes executable too.
- **Where:** programs and emulators that call `personality()` themselves. A 64-bit exec
  clears the flag, so `setarch -X` does not reach a 64-bit program (kernels before 5.8 set it
  again at exec in one case: LDR-24). Found by the review of code addresses given to the
  kernel (A11).
- **Symptom:** a code pointer binCFI missed into such original code would run it unchecked
  instead of faulting.
- **Fix:** `personality` (135) is followed in every module. The flag is stripped from a
  request that sets it, with a warning unless the mode is `quiet`. The query (`0xffffffff`)
  is passed through.
- **Why:** original code never runs (docs/syscalls.md §0, rule 4). Stripping the flag changes
  nothing the program can execute correctly under binCFI.
- **Test:** `test_kernel_interfaces::test_read_implies_exec_is_stripped`: after the call, a
  `PROT_READ` mapping is executable natively and not under binCFI.
- **Commit:** 49a6947.

### LDR-24 Programs marked as needing an executable stack
- **Transfer:** thread creation, in a program or library whose `PT_GNU_STACK` has `PF_X`
  (`-z execstack`), or that has no `PT_GNU_STACK`, which glibc takes as executable on x86-64.
- **Where:** programs and libraries linked with an assembly object that lacks
  `.note.GNU-stack`, or with `-z execstack`. Found while checking A11.
- **Shape:**
  - glibc records the marker (`_dl_stack_flags`) and maps every thread stack with
    `PROT_EXEC`.
  - Kernels before 5.8 also set `READ_IMPLIES_EXEC` (LDR-23) at exec for a 64-bit program
    carrying it. In the supported range: RHEL 8's 4.18 and Ubuntu 20.04's 5.4.
- **Symptom:** deny mode refused the thread stack ("denied: executable memory outside any
  module"), so `pthread_create` failed with `EACCES`. On those kernels, every later readable
  mapping would also have been executable.
- **Fix:** the writer clears `PF_X` in every copy's `PT_GNU_STACK`, and adds a read-write one
  where the original had none (`elf/writer.py`; one more program header is reserved).
- **Why:**
  - Code on the stack never works under binCFI. In deny mode a transfer there is a
    violation. In warn mode the code faults on entering an original address, as GCC's
    nested-function trampolines do (format 6). So the marker buys only executable memory.
  - Visible differences: the stack is not executable (`/proc/self/maps`). On glibc 2.41 and
    later, `dlopen` of such a library fails natively and succeeds with its copy, which makes
    nothing executable.
- **Test:** `test_writer::test_copies_never_ask_for_an_executable_stack`: the marker set,
  missing and read-write. `test_kernel_interfaces::test_executable_stack_marker`: a
  `-z execstack` program creates a thread in deny mode, through the loader and started by the
  kernel.
- **Commit:** 49a6947.

### LDR-25 rseq critical sections
- **Transfer:** the kernel's jump to an rseq abort handler, when it preempts, migrates or
  signals a thread inside a critical section.
- **Where:** programs with rseq critical sections: librseq, tcmalloc, and the kernel's
  selftests. None is installed here, so a librseq-style test program stands in. glibc 2.35 and
  later register an rseq area for every thread but have no sections. Found by the review of
  code addresses given to the kernel (A4).
- **Shape:**
  - The program stores a descriptor's address {version 0, flags, start_ip,
    post_commit_offset, abort_ip} into its rseq area. librseq keeps the descriptor in
    `__rseq_cs` and its address in `__rseq_cs_ptr_array`, and puts the abort handler in
    `__rseq_failure` after a `ud1` carrying the signature.
  - The kernel aborts only a RIP inside [start_ip, start_ip + post_commit_offset). The
    4 bytes before abort_ip must be the registered signature.
- **Symptom:** the translated RIP was never in the original range, so the kernel never aborted
  a section. That was silent: per-CPU counters lost increments ("counts right: 0, aborted: 0").
- **Fix (`rewrite/rseq.py`, rt.c):**
  - Each descriptor gets a translated one in the link page, from offset 2048. It names the
    section's translation and the translated abort handler, before which the copy puts
    RSEQ_SIG. The rewriter writes it module-relative; `fill_link` adds the load base.
  - Code that takes a descriptor's address takes its translation's instead (a `lea`; in
    position-dependent code also an immediate or a displacement: LDR-27).
  - A section translates one for one, and nothing is placed inside it.
  - A module is refused when this cannot be complete:
    - an abort handler that no descriptor in data names, or whose address code takes (a
      descriptor built at run time);
    - a descriptor other data points at, or whose contents code reads or writes;
    - a call, system call or indirect branch in a section.
  - The signature appears in the executable segment only before translated abort handlers:
    - glibc's `mov $0x53053053, %r10d` becomes `mov $0x53053052, %r10d; lea 1(%r10), %r10d`;
    - `ud1` becomes `ud2` (DIS-8);
    - rt.c computes the constant;
    - the rewriter reports any other occurrence.
  - The `rseq` system call is followed in every module and in ld.so. A signature other than
    RSEQ_SIG gets `ENOSYS`.
- **Why:**
  - The kernel reads the descriptor through a pointer the program stores with a plain
    instruction, so the program must store a translated descriptor's address. A wrapper at
    abort_ip alone is not enough, because the range decides whether the kernel aborts at all.
  - Kernels after 6.18 clear a descriptor whose range does not hold the RIP without any
    check, so a missed descriptor must be refused at rewrite time.
  - With one signature, and that signature only before translated abort handlers, a forged
    descriptor reaches nothing a real one could not.
- **Test:** `test_kernel_interfaces::test_rseq_critical_sections` (PIE, non-PIE and static-pie:
  aborts happen and the counts are right, as natively);
  `test_kernel_interfaces::test_rseq_other_signature_is_refused`; `test_rseq` (the translated
  descriptor, the `lea`, each refusal, the signature load).
- **Commit:** 49a6947.

### LDR-26 The holes of a non-PIE program that ld.so maps
- **Where:** a rewritten non-PIE (ET_EXEC) program started through the loader (`bincfi run`,
  a followed exec). Found by the M5e matrix: coreutils `tests/dd/no-allocate` on Fedora 36 and
  41 to 44, where coreutils is built non-PIE with debug information.
- **Shape:**
  - A copy's appended segments keep their file offset from the image (LDR-10). So a file
    with a long unloaded tail (symbols, debug information) leaves a hole after the original
    segments: 296 KiB in Fedora's `dd`.
  - The kernel launch reserves it (LDR-9). glibc's loader reserves the holes of the ET_DYN
    images it maps, but maps an ET_EXEC program segment by segment, as the kernel does, so the
    hole stayed unmapped.
- **Symptom:**
  - The two launches differed by the hole in address space.
  - The test finds the smallest `ulimit -v` at which `timeout 10 dd` works, in 1000 KiB
    steps. `timeout` starts `dd` through the loader. It then runs `dd` from the shell, where
    the kernel starts it, under that limit. On Fedora 36 the gap crossed a step: "cannot
    allocate TLS data structures for initial thread".
  - The unmapped hole was also LDR-9's gap in the loader launch: a hinted `mmap` could land
    inside the program's range.
- **Fix:** when ld.so maps a module at base 0 (ET_EXEC), the mmap hook reserves the holes
  between its PT_LOAD segments (`reserve_gaps` in rt.c), as rt_init does for a program the
  kernel mapped.
- **Why:** both launches then have the same address space (17840 KiB each for `dd` on
  Fedora 36), and no launch leaves a page inside a module's range unmapped. Reservations cost
  address space only (`MAP_NORESERVE`), as natively for the holes of libraries.
- **Test:** `test_modcheck::test_both_launches_reserve_a_programs_holes` (non-PIE and PIE: no
  unmapped page in the program's span, the same VmSize in both launches); coreutils `make
  check` in the Fedora roots.
- **Commit:** 49a6947.

### LDR-27 Every operand that takes a descriptor's address
- **Where:** a non-PIE program with rseq critical sections, built by GCC 9 (Ubuntu 20.04).
  Found by the M5e matrix: `test_kernel_interfaces::test_rseq_critical_sections[no-pie]` in
  the ubuntu20.04 root.
- **Shape:**
  - crtstuff's `deregister_tm_clones` does `mov $__TMC_END__, %eax; cmp $__TMC_END__, %rax`,
    and `register_tm_clones` subtracts the table's two ends.
  - The TM clone table is empty and ends `.data`. There `.data` ended on a 32-byte boundary,
    so `__TMC_END__` (and the table's start) had the address of the descriptor in
    `__rseq_cs`, the next section.
  - LDR-25 redirected a `lea` or an absolute `mov` of a descriptor's address and refused any
    other instruction naming one. Absolute memory operands were not looked at.
- **Symptom:** "rseq: code at 0x401455 uses descriptor 0x404080 other than by taking its
  address" (the `cmp`). Had it passed, the `mov` would have been redirected and the `cmp` not.
  An indexed `lea desc(,%rcx,32)` in position-dependent code would have kept the original
  descriptor without notice.
- **Fix (`rewrite/rseq.py`, `emit.py`):** every operand that holds exactly a descriptor's
  address, used as an address, is redirected to the translation:
  - a rip-relative `lea`;
  - in position-dependent code, an immediate in any instruction, or the displacement of a
    base-less `lea`.

  The field is patched in place, so a 32-bit field must hold the translation's address. A
  memory access to a descriptor and a field inside one are refused, including through an
  absolute or indexed address.
- **Why:**
  - The program then sees the descriptor moved, wherever it takes that address. Comparisons
    and differences between such operands hold, as crtstuff's do. The translated descriptors
    keep their spacing (LDR-25), so indexing from the first still works.
  - An operand binCFI did not redirect would store an original descriptor without notice.
    Every form that can hold the address is now either redirected or refused.
  - **Residue:** an object that ends exactly at a descriptor, whose end the code uses with its
    start, would see its end move. crtstuff's table is empty, so its two ends move together.
- **Test:** `test_rseq::test_every_use_of_a_descriptor_address_is_redirected` (`mov`, `cmp`
  and an indexed `lea` of the descriptor in a non-PIE program: their comparisons hold, and
  the pointer reaches a descriptor whose abort handler follows the signature, natively and in
  the copy); `test_rseq::test_descriptor_contents_used_by_absolute_address_are_refused`; the
  ubuntu20.04 root's `test_rseq_critical_sections[no-pie]`.
- **Commit:** 49a6947.

### LDR-28 `rt_sigreturn` to an original non-target, or outside every module's code
- **Transfer:** the RIP a signal handler changed, at `rt_sigreturn` (docs/syscalls.md §0,
  A3).
- **Where:** every rewritten process; found by review (2026-12-24), not by a program. No
  legitimate program resumes at such an address: legitimate resume points are functions,
  labels, return addresses and landing pads, all in the MTTs; a handler that skips an
  instruction works on the translated RIP, which M5d already refuses.
- **Shape:**
  - M5d checked a changed RIP only inside a rewritten module: a translated address was a
    violation, a CALL or RET target became its translation, and any other original address
    was left as it was, to fault (original code is not executable).
  - An address outside every rewritten module (the vDSO, libffi's trampolines, no module)
    passed unchecked.
  - LDR-18 deliberately maps "the RIP the handler was shown" at a generic-hook `syscall`
    site (or the instruction after it) to the site's translation, so a cancelled or restarted
    call goes through the hook. That mapping stays. But the shown RIP is an original site
    address in two cases: `rt_sig_enter` showed it in place of `__bincfi_sys_plain` (the
    intended one), or the kernel reported it because the process faulted there.
- **Symptom (reproduced before the fix):**
  - **Two steps to the hook with chosen registers:** a handler set RIP to a generic-hook
    site's original address and `%rax`, `%rdi`, … to a system call of its choosing. The
    resume faulted there; the program's SIGSEGV handler returned with the RIP it was shown;
    LDR-18's mapping then resumed the site's translation with those registers. The test's
    `write` ran ("gadget ran"), and only the `ret` after it was caught.
  - **A raw system call in the vDSO:** a handler set RIP to the vDSO's `syscall; ret` (the
    `clock_getres` fallback; this kernel's vDSO has five `syscall`s) with
    `mprotect(PROT_EXEC)` in the registers. In deny mode the direct `mprotect` was refused,
    and the one made there succeeded: no binCFI hook sees a system call made in the vDSO.
- **Fix (`rt.c` `rt_sigreturn_fix`):** a changed RIP is now checked wherever it is:
  - in a rewritten module: a CALL or RET target becomes its translation (as before); a
    translated address is a violation (as before); **any other original address is a
    violation** ("rt_sigreturn to an original address that is no CALL or RET target");
  - in code binCFI does not instrument (`K_ORIGINAL`, `K_ANON`: warn and quiet modes only):
    left as it is, as before;
  - **anywhere else** (the vDSO, `K_FFI`, no module): **a violation** ("rt_sigreturn to an
    address outside every module's code").

  The RIP the handler was shown resumes as before, wherever it is, with LDR-18's mapping.
  Nothing changes at delivery.
- **Why:**
  - binCFI sees the resume address before the kernel does, so an address it cannot vouch
    for is reported, as every other kernel-facing case is (docs/syscalls.md §0, rule 4),
    instead of left to a fault that the program's own SIGSEGV handler may "recover" from.
  - With the first step refused, the two-step case cannot be built from instrumented code:
    no checked transfer reaches an original address that is no target, so a fault there
    needs native code (warn mode's uninstrumented modules, which binCFI does not protect).
  - An unchanged RIP inside the vDSO is a signal that interrupted it: it still resumes.
- **Test:** `test_kernel_interfaces::test_resume_at_a_syscall_site_is_a_violation`,
  `::test_resume_in_the_vdso_is_a_violation` (both reproduced the symptoms on main first),
  `::test_resume_at_a_non_target_is_a_violation` (was `…_faults`), and
  `::test_same_as_native[vdso-interrupted]` (signals that interrupt the vDSO resume there).
- **Commit:** `57a4aa8`.

### LDR-29 A warning written into a pipe the program's parent reads (Wireshark's dumpcap)
- **Transfer:** none: a message of the loader's runtime (rt.c `say`).
- **Where:**
  - tshark, found by an independent coverage suite. tshark forks, the child `dup2`s its
    sync pipe onto fd 2 and execs dumpcap, which is set-capability (`cap_net_raw`) on Ubuntu.
    So the exec is not followed, and the runtime warned "exec not followed, CFI not enforced:
    /usr/bin/dumpcap (set-id or capabilities)" on the child's fd 2, into the pipe. It warned
    even when the exec then failed: dumpcap is mode 0750, group wireshark, and the user was
    not in the group (EACCES).
  - The same shape: any program whose stderr is a pipe or file someone parses (`2>&1 |
    parser`, a test suite comparing stderr, a CGI's error stream). Warnings come from a
    module missing from the store, an exec binCFI cannot follow, executable memory, or a
    refused system call.
- **Symptom:** tshark read the warning as a sync-pipe message and reported "Unknown message
  from dumpcap". In the shell shape, the parser got a `binCFI: WARNING: ...` line it doesn't
  expect.
- **Fix:** messages are routed by kind (rt.c `message`):
  - A warning or refusal the process goes on after goes to fd 2 only if fd 2 is a terminal
    (`TCGETS` succeeds). Otherwise it goes to syslog, as one datagram `<12>binCFI[pid]: text`
    on an `AF_UNIX` socket made for the message and closed again (stream sockets
    NUL-terminated; no syslog: dropped). Neither send waits (`MSG_DONTWAIT`, a non-blocking
    stream socket): a daemon that is not reading drops the message (added in review: a
    blocking send hung the process at its warning).
  - A message the process exits after (`say_fatal`) also goes to fd 2.
  - `BINCFI_LOG=stderr|syslog|FILE` picks one channel; `BINCFI_SYSLOG` names the socket.
  - Debug reports and CFI violations stay on fd 2.
  - An exec the process may not make (`faccessat(X_OK)` on the file and a script's
    interpreter) gets no warning: it fails, and no child runs.
- **Why:**
  - A message must not change what the program does: fd 2 belongs to the program, and only
    a terminal is surely a human reading. A file of the program's is never written.
  - Syslog is where a system's other out-of-band warnings go (a kernel's segfault lines,
    sudo, PAM), and journald or rsyslog keep it with the pid.
  - A dropped warning (no syslog, no terminal) loses information but changes nothing; the
    user can still pick a channel. Waiting would change something: warnings are written in
    vfork children (the parent is suspended) and under ld.so's load lock, and journald is
    known to stall its clients under load. A message the process dies after goes to fd 2 as well,
    since nothing is left to protect and the parent must see why.
  - The tests keep `BINCFI_LOG=stderr`, where they read every message.
- **Test:**
  - `test_syscalls::test_unprotected_child_warning_stays_off_its_pipe`: the shape through a
    shell, `stranger 2>&1 | while read`. With `BINCFI_LOG=stderr` the warning is in the
    pipe; by default it is in syslog and the pipe holds only the child's output.
  - `test_modcheck::test_messages_stay_off_a_pipe`: warning and denial, `BINCFI_LOG=syslog`,
    no syslog.
  - `test_modcheck::test_messages_on_a_terminal` (a pty).
  - `test_modcheck::test_messages_to_a_stream_syslog`.
  - `test_modcheck::test_messages_to_a_syslog_that_is_not_reading` (datagram queue and listen
    backlog full; hung until its timeout with blocking sends).
  - `test_syscalls::test_no_warning_for_an_exec_that_fails` (a mode 0644 child).
  - Each test uses a fake syslog socket (`FakeSyslog`). Checked once against this system's
    journald (`journalctl -t binCFI`).
- **Commit:** (this change).

## Shadow stack

### SS-1 A stack switch whose `ret` is under the next FDE (glibc `setcontext`)
- **Superseded by M5d** (2026-12-23): lenient returns are gone. setcontext's final `ret` is
  a context return (P5), found by its symbol's size as well as its FDE (SS-6 below, and
  `analysis/anchors.py` `_symbol_end`).
- **Transfer:** return that switches stacks (M5c: `__bincfi_ret_sw`, lenient).
- **Where:** libc `setcontext` (0x4a960): `mov 0xa0(%rdx),%rsp ... push %rcx; xor %eax,%eax;
  ret`. The final `xor; ret` (0x4aaac) starts the FDE that `PSEUDO_END` opens for the
  system call's error path; the stack load is in the function's own FDE, and the code
  falls through from one to the other.
- **Shape:** a stack-switching return whose stack move is in another FDE.
- **Symptom:** `switch_returns` judged each `ret` by the FDE that contains it, so this one
  was strict: `setcontext` back into a live frame was a false violation ("return address
  changed; shadow stack"), the stale entry being the frame's call to the function that
  called `setcontext`.
- **Fix:** `switch_returns` also takes every `ret` that code after a stack move reaches by
  falling through or by direct branches, across FDEs (`analysis/targets.py`,
  `_returns_after`, 256 instructions). libc: 32 lenient returns of 6,123 (15 before).
- **Why:** what makes a return a switch is the stack move before it, not the FDE around
  it; a lenient return is never less correct, only less precise.
- **Test:** `test_targets::test_switch_returns`; `test_shadow_stack` (`setcontext`).
- **Commit:** 837370d.

### SS-2 A context switch leaves entries of other stacks and of dead frames
- **Superseded by M5d** (2026-12-23): entries pair by order, and contexts get regions of
  their own, so no entry of another stack is ever compared. The shape test became
  `test_unfollowed_stack_switch_fails_closed`.
- **Transfer:** return in a frame that no call made, after a context switch.
- **Where:** `makecontext` contexts that finish through `uc_link` on a reused stack: the
  entry function returns to `__start_context`, which makecontext wrote into the stack,
  and `__start_context` then does `mov %rbx,%rsp; call setcontext` with `%rsp` one slot
  above, so the call's entry has the very slot of the next context's entry frame.
- **Shape:** the shadow stack compares slots by the low 32 bits of their addresses. Across
  stacks (a coroutine's, the thread's) that order means nothing, so a switching return
  that drops the entries below its slot may keep another stack's entries above it, among
  them dead ones. A frame entered without a call (makecontext's, or a coroutine
  library's) whose slot is a dead entry's then has its strict return compared with that
  entry.
- **Symptom:** a false violation in `shadow_stack swapcontext`, in some address layouts
  only (ASLR): the pooled contexts' `co_finite` returning to `__start_context`.
- **Fix:** a lenient return that matches no entry pushes an empty entry over the ring
  (`runtime/lookup.s`, `BINCFI_SS_RET`): returns and the push's discard stop at an empty
  entry, so everything below it is hidden for good (O(1); no new empty entry over an
  empty top).
- **Why:** after a switch to a frame the ring does not track, no entry is known to belong
  to the new stack; losing them costs precision (the frames below are table-checked, as
  in mode 0), keeping them can cost a false violation. Same-stack unwinds (longjmp,
  exceptions) go through jumps, which keep the exact rule (drop below F), so the frames
  above a landing pad stay tracked.
- **Test:** `test_rewrite_shapes::test_context_switch_hides_entries_of_other_frames`
  (a second stack placed above the main frames, so the layout is fixed); `test_shadow_stack`
  (`swapcontext`, 40 runs clean).
- **Commit:** 837370d.

### SS-3 A thread child may not read its parent's memory
- **Transfer:** the first code of a clone-family child (M5c: `BINCFI_CLONE`, rt.c
  `rt_clone_child`).
- **Where:** glibc's `pthread_create`: `clone3`'s `struct clone_args` is a local of
  `create_thread`, which returns as soon as `clone3` does.
- **Shape:** a thread child that reads the clone's flags (and `stack_size`) through `%rdi`,
  or the parent's ring header, races with its parent reusing that memory.
- **Symptom:** corpus `threads_tls`, 4 of 5 runs a segfault: a child read garbage flags,
  took itself for a fork child, made itself the owner of its parent's ring, and unmapped
  it at its exit; the main thread faulted on its next `%gs` access.
- **Fix:** the site classifies the clone before the system call, from the flags it can
  still read (`mov <flags>,%rcx; and $0x4100,%ecx; cmp $0x100,%ecx`), and the child
  inherits the result in RFLAGS: CF a copy, ZF a thread, neither a vfork child. The child
  pushes its flags for `rt_clone_child`. Every thread's ring is sized from RLIMIT_STACK.
  M5d keeps the first rule. It first kept the second too, since the plan wanted `clone3`'s
  `stack_size` from the parent's header, which the parent may have unmapped (exited) before
  the child reads it; SS-13 passes the size in the thread's own stack instead.
- **Why:** the kernel gives the child the parent's registers and flags at the `syscall`;
  nothing else is the child's. No program keeps flags across a `syscall`: compilers treat
  inline `syscall` asm as clobbering them, and glibc's `clone`, `clone3` and `vfork` test
  `%rax` right after it.
- **Test:** corpus `threads_tls` (e2e), 30 runs clean; `test_shadow_stack` (`threads`).
- **Commit:** 837370d.

### SS-4 ld.so's and static libc's CET longjmp run without a CET check
- **Transfer:** setjmp, longjmp (M5d P1, P2).
- **Where:** ld.so 2.39's private setjmp (0x25ff0) and longjmp (0x26050), used by
  `_dl_catch_exception` (a failed `dlsym` in NSS: coreutils `id root` looks up
  `_nss_systemd_endaliasent`); static libc's `__sigsetjmp` and `__longjmp`. glibc tests the
  CET feature only in the shared libc (`IS_IN (libc) && defined SHARED`).
- **Shape:** setjmp stores `rdssp` at jmp_buf+0x58: `xor %eax,%eax; rdssp %rax; mov
  %rax,0x58(%rdi)`, 0 without CET. longjmp computes `rdssp` (0) minus +0x58 and, if it is
  not 0, runs its CET code: a search down the shadow stack for a restore token, from +0x58
  until `rdssp`'s value, then `rstorssp` and `incssp`.
- **Symptom:** with binCFI's SSP at +0x58 (CET's field, as the plan had it), ld.so's longjmp
  took the CET path and searched down the shadow region until it reached the guard page:
  `id root` crashed in `_dl_signal_exception` (default suite, `test_rewrite_coreutils`).
  Also, a hook at setjmp's entry would have had its value overwritten by the 0.
- **Fix:** binCFI's saved SSP goes to jmp_buf+0x60 (`lookup.s` `__bincfi_ss_setjmp`,
  `__bincfi_ss_commit`; rt.c), at every exit of a function with P8's setjmp signature, which
  requires that %rdi is never written there (`analysis/anchors.py` `is_setjmp_shape`). glibc's
  own +0x58 stays as glibc writes it.
- **Why:** +0x60 is free in every buffer setjmp is called on: a jmp_buf's `__saved_mask`
  (128 bytes, of which `sigprocmask` writes the kernel's 8 at +0x48), and a pthread
  cancellation buffer's `pad[3]` (104 bytes; glibc uses `pad[0..2]`). Taking glibc's field
  would make glibc's CET code act on binCFI's data wherever it runs unguarded.
- **Test:** `test_rewrite_coreutils` (`id root`, `id -G -n root`); `test_shadow_stack`
  (`longjmp`, `xlongjmp`).
- **Commit:** b2910dd.

### SS-5 pthread cancellation's longjmp to a cleanup buffer (glibc's `__longjmp_cancel`, and `longjmp`'s alias before 2.34)
- **Transfer:** longjmp (M5d P2, P12).
- **Where:** C cleanup buffers (`pthread_cleanup_push` without -fexceptions) and
  start_thread's own buffer: cancellation longjmps to them through `__longjmp_cancel`
  (glibc 2.34 and later) or `__libc_longjmp`, a GLIBC_PRIVATE alias at `longjmp`'s address
  (2.28 to 2.33: RHEL 8, Debian 11, Ubuntu 20.04, Fedora 29–34).
- **Shape:** every P8 longjmp's entry records the pending switch (stripped static programs
  have no names to tell `__longjmp_cancel` apart), so these longjmps reach the commit, with
  a buffer whose jmp_buf came from `__sigsetjmp`. `pthread_cleanup_push_defer_np` stores
  `canceltype` (an int) at +0x58 after it.
- **Symptom (plan):** the plan expected the switch to read `canceltype` (CET's field, +0x58)
  for a shadow stack pointer, and wanted these longjmps told apart by name. Measured: only the
  `_defer_np` variant writes `canceltype`; with binCFI's slot at +0x60 (SS-4), none does.
- **Fix:** none needed beyond SS-4's slot and the commit's validation (`lookup.s`
  `__bincfi_ss_commit`: above SSP and below HI on the current region; else rt.c, where a value
  in no region, below SSP or misaligned changes nothing). The commit pops to the cleanup's
  frame, dropping the frames the forced unwind left (CET's `__longjmp_cancel` leaves them;
  they are never returned through).
- **Why:** validation needs no names, so it holds whatever alias a version uses, and a wrong
  value can only fail closed.
- **Test:** `test_shadow_stack::test_cancellation_with_c_cleanup_buffers` (`pthread_cleanup_push`
  and `pthread_cleanup_push_defer_np`, no event under the debug loader; every root, the
  pre-2.34 ones included).
- **Commit:** b2910dd.

### SS-6 A coroutine switch taken for libgcc's eh_return (modules without symbols)
- **Transfer:** `mov REG,%rsp; ret` (M5d P9).
- **Where:** `test_rewrite_shapes` shape programs (static, no dynamic symbols): a function
  that switches stacks by `mov %r13,%rsp; ret`.
- **Shape:** libgcc's `eh_return` exit without CET is `mov %rcx,%rsp; ret`; P9 looks for it
  by shape when a module has no `_Unwind_*` symbols (stripped static programs).
- **Symptom:** the shape matched the switch; its hook found no landing pad ("no frame lands
  at the landing pad") and the return was taken for a jump.
- **Fix:** without the names, only functions whose FDE saves %rax and %rdx are searched
  (`analysis/eh.py` `saved_registers`, `analysis/anchors.py`): the exception data registers,
  which GCC's prologue saves in every function that calls `__builtin_eh_return`, and in no
  other.
- **Why:** checked on libgcc_s 14 (the four `_Unwind_*` functions are exactly the FDEs that
  save r0 and r1) and on a stripped static C++ program (the same four exits found).
- **Test:** `test_rewrite_shapes::test_unfollowed_stack_switch_fails_closed`.
- **Commit:** b2910dd.

### SS-7 Frame-pointer and VLA restores taken for stack switches
- **Transfer:** `%rsp` loads (M5d D7's switch report).
- **Where:** GCC's `.cold` parts and VLA functions in libc, libstdc++ and python3.12:
  `lea -0x28(%rbp),%rsp` in a `.cold` part whose FDE has CFA = %rbp; `mov -0x80(%rbp),%rsp`
  and `mov %rbx,%rsp` after `mov SLOT,%rbx`, restoring a %rsp saved in a stack slot. glibc
  2.31's ld.so (Ubuntu 20.04, at 0x193e1) saves it through a register: `mov %rsp,%rcx` ...
  `mov %rcx,-0x98(%rbp)` ... `mov -0x98(%rbp),%rsp`.
- **Shape:** the restore's value came from %rsp, through %rbp or a slot, possibly in another
  part of the function (a `.cold` part has its own FDE and no `mov %rsp,%rbp`).
- **Symptom:** hundreds of reported "switches"; also `loads_rsp` took the store
  `mov %rsp,-0x78(%rbp)` for a load (its first register operand is %rsp).
- **Fix:** `analysis/anchors.py` `_switches`: %rbp counts as derived from %rsp in a function
  with a frame pointer or where the CFA is %rbp-based (`EhInfo.frame_state`); stores of %rsp,
  or of a register set from it, to slots, and registers loaded from them, count too; no instruction of a CET block
  (`__push___start_context`) or of a followed function (makecontext's `__start_context`) is
  reported. `loads_rsp` reads the destination from the operand string.
- **Why:** a restore returns to the stack the function was already on: the shadow stack
  needs nothing there; only a value from elsewhere is a switch.
- **Test:** host libc, ld.so, libgcc_s, libstdc++ and python3.12 report 0 switches, and
  every root's glibc and libgcc (`scripts/anchor_report.py`);
  `test_unfollowed_stack_switch_fails_closed` reports 1;
  `test_anchors::test_restore_through_a_register_and_slot_is_no_switch`.
- **Commit:** b2910dd.

### SS-8 glibc's forwarders reported as missing anchors (glibc 2.28 to 2.33)
- **Transfer:** none at run time; the anchors M5d looks for (P2, P9).
- **Where:** libpthread before glibc 2.34 (RHEL 8, Debian 11, Ubuntu 20.04, Fedora 29–34):
  its exported `longjmp`/`siglongjmp` are `pop %rax; sub $8,%rsp; call
  __libc_siglongjmp@plt`. libc and libpthread of the same versions have local
  `_Unwind_Resume` and `_Unwind_ForcedUnwind` that call libgcc_s's through a mangled pointer.
- **Shape:** an anchor's name without its body: no internal longjmp with glibc's signature,
  no `eh_return` exit.
- **Symptom:** the rewrite summary of these modules warned "anchors not found: longjmp ...,
  eh_return ...", and `anchor_report.py` exited 1, though nothing was left unfollowed.
- **Fix:** `analysis/anchors.py`: a longjmp entry that calls or jumps through a PLT entry is
  a forwarder (libc's entry, which it reaches, is hooked); an unwinder is expected to have
  an `eh_return` exit only if its FDE saves %rax and %rdx, as every function calling
  `__builtin_eh_return` does (the same key as SS-6).
- **Why:** the work happens in the module the forwarder reaches, whose anchors are found
  there; a real longjmp or unwinder without its anchor is still reported.
- **Test:** `tests/unit/test_anchors.py`; `anchor_report.py` on rocky8.
- **Commit:** b2910dd.

### SS-9 vfork's return taken for a `push; ret` jump (glibc 2.28 to 2.33)
- **Transfer:** return (M5d P7).
- **Where:** libc's `vfork` in glibc 2.28 to 2.33 (RHEL 8, Debian 11, Ubuntu 20.04, Fedora
  29–34): `pop %rdi; mov $0x3a,%eax; syscall; cmp; jae ERR; <CET block>; push %rdi; ret`.
  glibc 2.34 and later push %rdi right after the `syscall`, so a branch separates it from
  the `ret`.
- **Shape:** `push REG; ret` in one basic block, the rule for a `push; ret` used as a jump
  (`__bincfi_ret_jump`, design.md M5d item 3).
- **Symptom:** vfork's own entry stayed on the shadow stack (a jump pops nothing), so its
  caller's return failed: "CFI violation: ret (return address changed; shadow stack)" after
  every vfork (posix_spawn's children, gdb starting a program, `test_children_run_protected[vfork]`).
- **Fix:** `analysis/anchors.py` `context_returns`: a `push REG; ret` where REG holds the
  return address the function popped at its entry (`pop REG` first, nothing between writing
  REG) is an ordinary return.
- **Why:** it returns to the function's caller, whose entry is on top: the strict check
  holds. If REG had changed, the check would fail, closed.
- **Test:** `test_rewrite_shapes::test_return_address_popped_and_pushed_back_is_a_return`;
  `test_shadow_stack` (processes), `test_syscalls::test_children_run_protected[vfork]` and
  the gdb app scenario on ubuntu20.04.
- **Commit:** b2910dd.

### SS-10 Contexts of programs that do not show glibc 2.28 headers (P3)
- **Transfer:** context switches (M5d P4–P6).
- **Where:** a program built on RHEL 8 (glibc 2.28, GCC 8 without `-fcf-protection`) that
  needs no symbol version newer than GLIBC_2.17: `test_shadow_stack`'s own program.
- **Shape:** the plan's P3 gate read and wrote CET's `ucontext_t.__ssp` (+0x3a8, added in
  glibc 2.28) only for modules showing 2.28 or later headers: a GLIBC_2.28 or later version,
  a GNU property note, or a static glibc 2.28 or later. Headers leave no other trace, so a
  program built against 2.28 headers could look older.
- **Symptom:** its contexts were not followed: the setcontext section ended in "CFI
  violation: ret".
- **Fix:** binCFI keeps its three words {SSP, region base, size} at +0x378, +0x380, +0x388:
  the last 48 bytes of `__fpregs_mem`, bytes 464–511 of the FXSAVE layout, which the
  processor leaves to software and glibc's getcontext and swapcontext never write (they
  store `fnstenv` and `mxcsr` only). Every glibc's `ucontext_t` has them, so the gate,
  header flag 7 and the rewrite warning are gone.
- **Why:** contexts are followed in every program, whatever headers it was built against,
  without writing past a pre-2.28 `ucontext_t`. glibc's own CET code keeps `__ssp`; it runs
  only under hardware CET, when binCFI's shadow stack is off (D8). Checked in the libc of 16
  roots (glibc 2.28 to 2.44): getcontext, setcontext, swapcontext and makecontext access
  nothing between +0x370 and +0x3a7; their only accesses near it are `__ssp` (+0x3a8) in
  the CET blocks.
- **Test:** `test_shadow_stack` on rocky8; the corpus built in manylinux2014 (glibc 2.17
  headers) run in every root.
- **Commit:** b2910dd.

### SS-11 A signal to a thread before it has a shadow stack of its own
- **Transfer:** returns in the thread that creates another (M5d D3: threads).
- **Where:** `pthread_create` in glibc 2.28 to 2.31, which blocks no signal around `clone`
  (2.32 and later do; checked in rocky8, ubuntu20.04, fedora32 to 33, rocky9 and debian12),
  and glibc's `clone()` in every version. Found by `test_kernel_interfaces`'
  `test_rseq_critical_sections[static-pie]` on rocky8: SIGPROF every 200 µs while threads
  are created; 1 run in 30.
- **Shape:** a thread starts with its parent's `%gs` base, and gets a header of its own
  only in its first code (rt.c `rt_clone_child`: the region's `mmap`, the registry, then
  `arch_prctl(ARCH_SET_GS)`). A signal it takes before then goes through `rt_sig_enter` on
  the parent's header: its frame (token, saved pending switch, restorer entry) goes below
  the parent's SSP, and `rt_sigreturn` sets the parent's SSP back to what it was then.
- **Symptom:** "CFI violation: ret (return address changed; shadow stack)" in the parent:
  `__memset_sse2_unaligned_erms` returning to `calloc` (glibc 2.28's `pthread_create`
  allocating the next thread's DTV) found the thread's frame on top, or its own entry gone.
- **Fix:** the kernel gives a CET thread its shadow stack before the thread runs; binCFI
  blocks every signal until the thread has its own. `BINCFI_CLONE` calls
  `__bincfi_clone_parent` (lookup.s), which classifies the clone in the flags (SS-3) and,
  for a thread with a stack of its own, blocks every signal and leaves the old mask in the
  parent's header (offset 72) and in the word right below the thread's first stack pointer
  (ZF). The parent puts its mask back after the system call (`__bincfi_clone_unblock`), the
  thread once its header is in place (`rt_clone_child`). A thread without a stack of its own
  (`CLONE_VM` with stack 0, which no working program uses: both would run on one stack) gets
  SF and is not covered.
- **Why:** the word below the first stack pointer is the thread's own memory, and nothing
  runs there before the thread reads it (its path moves `%rsp` 128 bytes down first), so
  SS-3 holds. glibc 2.32 and later block every signal around `clone` for the same reason.
  Three system calls per thread created.
- **Test:** `test_shadow_stack::test_signal_to_a_new_thread`: glibc's `clone()`, the thread
  signalled as soon as `clone` returns, on one CPU, and the parent returning from a function
  while the thread's handler runs; fails without the fix on the host (glibc 2.39). The
  thread exits only after its handler ran: on CI's AMD runners the thread was sometimes
  scheduled before the parent's `tgkill` and was gone by then, a race in the test, which
  the original program has too. The rseq program on rocky8: 100 runs clean.
- **Commit:** b2910dd.

### SS-12 A clone in a signal handler saves over the interrupted clone's SSP
- **Transfer:** the return after `vfork` (M5d D3: P7 and signals).
- **Where:** a vfork whose child signals its parent or exits before `exec` (the parent's
  SIGCHLD), with a handler that forks, vforks or spawns. Found by review (SS-11's code), no
  program in the suites does it.
- **Shape:** a clone saves the parent's SSP in the header's SAVED, and the parent gets it back
  after the system call (`BINCFI_CLONE`): a vfork child moves the shared SSP. A signal
  pending when vfork returns runs its handler before that restore; a clone in the handler
  saves its own SSP over SAVED.
- **Symptom:** "CFI violation: ret (return address changed; shadow stack)" at vfork's own
  return: the parent restored the handler's SSP.
- **Fix:** the signal frame keeps SAVED in the twin of its pending-switch word (unused
  until now), and `rt_sigreturn` puts it back, as it does SSP and the pending switch (rt.c
  `rt_sig_enter`, `rt_sigreturn_fix`).
- **Why:** SAVED is the interrupted code's state, like the pending switch; a handler that
  leaves by `siglongjmp` abandons the interrupted clone with it. A nested vfork in a vfork
  child (no signal between them) still saves over its parent's (design.md M5d, limitations).
- **Test:** `test_shadow_stack::test_vfork_in_a_handler_at_vfork_return`: the vfork child
  signals its parent, whose handler vforks; fails without the fix.
- **Commit:** b2910dd.

### SS-13 Shadow stacks larger than an address-space limit (`ulimit -s unlimited`)
- **Transfer:** none: the size of every thread's shadow stack (M5d D1, rt.c `ss_size`,
  `rt_clone_child`; lookup.s `__bincfi_clone_parent`).
- **Where:** any program run with `ulimit -s unlimited` (common for HPC and Fortran codes)
  under an address-space limit (`ulimit -v`, systemd `LimitAS=`, some batch schedulers).
  Found by an independent evaluation: Python with 64 sequential and 16 concurrent threads
  under `ulimit -v 8000000`.
- **Shape:** each region is reserved with its twin, `MAP_NORESERVE`, and RLIMIT_AS counts
  reserved address space. Sized as min(RLIMIT_STACK, 4 GiB), the kernel's rule for CET
  shadow stacks, the main thread reserved 8 GiB, and every thread 8 GiB more: binCFI sized
  threads from RLIMIT_STACK even when `clone3` gave their stack's size (SS-3).
- **Symptom:** "binCFI: cannot map a shadow stack for a thread" at start-up, or at the
  first thread; the original program runs. Under CET the same program reserves 4 GiB for
  its main thread and, for each thread glibc makes, as much as the thread's stack.
- **Fix:** a shadow stack is at most 2 GiB, so a region with its twin reserves at most
  4 GiB, as a CET shadow stack does. A thread made by `clone3` (glibc 2.34 and later) gets
  one as large as its stack, as the kernel gives a CET thread: `__bincfi_clone_parent`
  leaves `stack_size` in the thread's own stack, in the word below the signal mask (SS-11),
  and `rt_clone_child` reads it there (0 for `clone`: RLIMIT_STACK). SS-3 holds: the
  thread reads only its own memory.
- **Why:** 2 GiB holds 256M nested calls, which no program reaches; an overflow meets the
  guard page (SIGSEGV), as on CET. Threads made by `clone` (glibc before 2.34) are sized
  from RLIMIT_STACK, as the kernel sizes them under CET, so there each thread still reserves
  4 GiB under `ulimit -s unlimited`.
- **Test:** `test_shadow_stack::test_threads_under_an_address_space_limit`: 16 threads
  under `ulimit -s unlimited` and a 7 GiB address-space limit run as the original (glibc
  2.34 and later; before, the first thread exceeds the limit, as it would under CET, and a
  thread started before the process ended may report it too); fails without the fix (the
  main thread alone needed 8 GiB).
- **Commit:** 3f2b8a2.

### SS-14 Coroutine switches binCFI did not follow (PHP's fibers: boost.context's `jump_fcontext`)
- **Transfer:** a `%rsp` load that leaves the stack (M5d D7): analysis/anchors.py `_switches`,
  `_coroutine_switch`, `_uncovered`; rewrite/emit.py `_stack_switch`; rt.c `ss_stack`; lookup.s
  `__bincfi_ss_stack` and `BINCFI_TOP` in `__bincfi_ij`.
- **Where:** PHP 8.1 and later (`Fiber`; Zend/zend_fibers.c switches with boost.context's
  x86-64 assembly, `Zend/asm/jump_x86_64_sysv_elf_gas.S`): 49 to 109 of php-src's tests per
  version stopped with "CFI violation: ret (return address changed; shadow stack)" (eval C22),
  and every application that uses fibers (Revolt, AMPHP, ReactPHP's async). The same switch is
  in every boost.context user (Boost.Coroutine2, Boost.Fiber, folly's fibers) and in most
  hand-written coroutine libraries (Ruby's `coroutine_transfer`). After the fix, on all seven
  versions in their roots (8.1 to 8.6), `Zend/tests/fibers` (59 to 119 tests) gives the native
  results with the function JIT, the tracing JIT and the JIT off, and php-src's whole run
  (Zend, tests, ext/opcache, ext/standard) fails only what fails natively, with no violation.
- **Shape:** `jump_fcontext(to, data)` saves the callee-saved registers on the current stack,
  `mov %rsp,%rax` (the handle of the context it leaves), `mov %rdi,%rsp` (the handle of the one
  it resumes, saved when that side left), restores, and `jmp *%r8` to the return address saved
  there: the resumed side returns from its own call to `jump_fcontext` with a jump. A new
  context's first resume enters its function through boost's trampoline. Amazon Linux 2023's
  PHP has the function hidden, in a stripped module, and like all of boost's assembly without
  an FDE.
- **Symptom:** M5d followed glibc's and libgcc's switches only: the fiber's calls pushed onto
  the main stack's shadow stack, and the first return of the side resumed next found the other
  side's entry on top. The rewrite reported the load ("1 stack switches binCFI does not
  follow") where it had a symbol, and not at all on Amazon Linux.
- **Fix:** as boost's CET code does with its shadow stacks (`rdssp`, `rstorssp`, `saveprevssp`,
  `incssp`). Each stack gets a shadow stack region. A switch leaves the current region with a
  restore token, recording the stack pointer it leaves and SSP. A switch to a stack pointer a
  region recorded resumes that region through its token (consumed, the record cleared). Any
  other stack pointer gets an empty region (a context's first run), sized as a thread's but at
  most 8 MiB (a coroutine's stack size is not known; PHP's are 2 MiB by default, Boost's
  128 KiB, and under `ulimit -s unlimited` a thread's region reserves 4 GiB), in two mappings
  ([guard][twin][shadow], where a thread's takes four: PHP's fibers take two each, so a server
  with thousands of fibers stays within `vm.max_map_count`), keyed by that stack pointer so
  that a munmap of the stack removes it. A region is reused when its stack pointer is switched
  to again after the region was left (pools reuse stacks; a finished coroutine's region was
  left at its last switch); one no switch left is in use on a thread and is never given to
  another switch, which gets a new region instead (a forged switch to a running coroutine's
  first stack pointer cannot make two threads share one). A switch that loads from memory
  (`mov (%rsi), %rsp`, Ruby's) is made from the value the hook was given, read once. A jump to the return address
  on top of the shadow stack pops it: the resume's `jmp *%r8`, checked against the entry
  where CET's `incssp` pops without a check. Which loads are hooked is decided by shape, not
  by the restore analysis (SS-7), which misses restores whose slot is read through another
  base (OpenSSL's SHA-512 AVX2 code and gnutls's copy, `mov %rax, 0x98(%rsp)` ... `lea (%rsp),
  %rbp; mov 0x98(%rbp), %rsi; lea (%rsi), %rsp`) or that sit behind a jump table (libffi's
  `ffi_call_unix64` loads its caller's argument area, calls, and comes back by `leave`), where
  a hook would break every return. So:
  - a load from which the function reaches a restore (a call made on another stack and back,
    Rust's psm) needs nothing: calls and returns nest on the shadow stack, as on CET's;
  - a coroutine switch is hooked: a load of a stack pointer the caller passed (an argument
    register, or memory through one, reached from the function's entry straight-line without
    writing it), after which the function leaves straight-line, without a call or another
    `%rsp` load, by `ret` or an indirect jump. The hook is called before the load, below the
    red zone, with every register and the flags kept;
  - any other load is reported and not followed, as before: a return after it is a violation;
  - code outside every FDE and symbol range is searched too, a whole stretch between ranges
    at a time (a cut at the entries found there would separate dav1d's restores from their
    `mov %rsp, REG`), with the closest direct-call or CALL-class target as the function entry.
- **Why:** resuming needs a stack pointer binCFI recorded with its token, as CET's `rstorssp`
  needs a token. A switch anywhere else (a pivot, a forged context) starts an empty region:
  every return made there fails, as before, and the jump at the switch is checked by the
  unlabelled-jump policy, as before. A jump to the top entry's return address does only what a
  `ret` there would do. PHP's `jump_fcontext` is hooked in every root with PHP 8.1 to 8.6
  (Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, Leap 15.6, Amazon Linux 2023's stripped
  one). Of the host's 131 modules with `%rsp` loads, none is hooked: OpenSSL's, gnutls's,
  babeltrace's, libffi's, hwasan's, nongnu libunwind's, apt's, FLAC's and libcc1's loads stay
  reported and unfollowed, as before (OpenSSL's, babeltrace's and libffi's are restores and run
  as before); libasound's, libsystemd's and one of libcrypto's are now seen to come back, and
  are no longer reported.
- **Cost:** a switch makes two system calls (the signal mask around the registry update), where
  boost's own makes none. The region to resume is found through a hint by the stack pointer
  it recorded (checked against the registry; O(1) while no fiber comes or goes), the region
  left by binary search; a first version that scanned the registry took 8 µs a switch with
  10,000 fibers. PHP 8.3 (Ubuntu 24.04, JIT off), round-robin resumes: 0.49 µs a switch with
  one fiber (35 ns natively), 0.62 µs with 1,000 (58 ns), 1.25 µs with 10,000 (148 ns).
- **Not covered:** a context whose first resume is a `ret` into its function (Ruby's
  coroutine start, libco: no entry was pushed for it, as under CET without the library's own
  shadow-stack code); a switch back made by a load the rewriter does not hook (Go's runtime,
  libco's `pop %rsp`); a context resumed by a thread other than the one whose first region it
  left, after that thread exited. A stack freed without munmap keeps its region until a
  coroutine starts at the same stack pointer: Boost's default `fixedsize_stack` uses malloc,
  which after its first large free serves later stacks from the heap, so coroutines created
  and finished at ever new addresses add a region each (the heap's reuse of the same blocks
  bounds them in practice); at 32,768 regions, or the mapping limit, a further switch is not
  followed (a warning) and its returns fail. `protected_fixedsize_stack` and
  `pooled_fixedsize_stack` (mmap), and PHP's fibers (mmap), are not affected. A coroutine
  stack over 8 MiB with more than a million calls nested on it overflows its shadow stack
  first (a fault at the guard page).
- **Test:** `test_shadow_stack` section `fibers` (a boost-style switch written for the test:
  1000 switches back and forth with calls and returns on both stacks, eight coroutines in
  turn, 3000 coroutines created and finished on freed and on reused stacks, one coroutine
  resumed by four threads in turn, a call made on another stack), as the original under the
  production and the debug loader, and the overwritten return address a violation after it;
  `test_stack_pivot[forged]` (a forged context: its return is a violation; natively it reaches
  the other return site); `test_stack_pivot[inuse]` (the same, forged at the first stack
  pointer of a coroutine running on another thread: a new region, the debug loader says so);
  section `fibermaps` (64 coroutines suspended at once add at most three mappings each);
  `test_fibers_under_unlimited_stack` (the same under `ulimit -s unlimited` and a 7 GiB
  address-space limit); `fibers` also switches with the handle loaded from memory; `test_anchors::test_which_stack_switches_are_followed`,
  `test_stack_switch_in_stripped_assembly`. Without the fix the section fails as C22 does.
- **Commit:** the commit "M5d: follow coroutine stack switches (SS-14)".

## Deployment: what deny mode caught

### DEP-1 glibc's own dlopen modules
- **Where:** coreutils `make check`. libnss_systemd (`getpwnam`), libgcc_s (`pthread_cancel`,
  `backtrace`), libm and libcap were loaded uninstrumented.
- **Fix:** `bincfi prewarm` takes the dependency closure from the loader's trace mode, plus a
  default manifest: NSS modules from `/etc/nsswitch.conf` other than files/dns, and
  libgcc_s.
- **Test:** `test_deploy::test_default_manifest_reads_nsswitch`,
  `test_whole_process::test_cancellation_and_backtrace_load_libgcc_s`.
- **Commit:** 7ad7708.

### DEP-2 Per-program plugins
- **Where:**
  - perl and python3 extension modules;
  - BFD plugins loaded by nm and ar (`/usr/lib/bfd-plugins`);
  - gconv modules loaded by iconv in gdb and preconv (`gconv/UTF-32.so`).
- **Fix:** named manifests (`src/bincfi/manifests/`: perl, python3, binutils, gconv), used
  by the app suite and `libstdcxx_check.py`.
- **Why:** these modules can only be known per program.
- **Test:** `tests/apps` (`--apps`), deny mode.
- **Commit:** 7ad7708.

### DEP-3 NSS `files` and `dns` are modules before glibc 2.34
- **Where:** glibc 2.28 to 2.33 (RHEL 8, Debian 11, Ubuntu 20.04): every user or host lookup
  (bash's start-up on RHEL) loads `libnss_files.so.2`. Found by the M5e matrix.
- **Symptom:** "denied: not instrumented: /lib64/libnss_files.so.2": the default manifest left
  out `files` and `dns`, assumed built into libc (they are from 2.34).
- **Fix:** `deploy.default_manifest` lists them unless the module is a stub: glibc 2.34 and
  later still ship both files, without any `_nss_files_` or `_nss_dns_` function (`_nss_stub`).
- **Why:** the file's own symbols say whether it is the service, on every version, with no
  version table.
- **Test:** `test_deploy::test_default_manifest_reads_nsswitch` (a stub and a real module);
  the rocky8 root (`test_syscalls`).
- **Commit:** 4c74ccc.

### DEP-4 A plugin that needs its sibling by soname alone
- **Where:** RHEL 8's python3: `site-packages/hawkey/test/_hawkey_test.so` has `NEEDED
  _hawkey.so`, no path and no RUNPATH; `_hawkey.so` (soname `_hawkey.so`) is in the parent
  directory. Found by the app suite in the rocky8 root (the `python3` manifest now covers
  `/usr/lib64/python3*/site-packages`).
- **Symptom:** "prewarm failed: _hawkey.so: not found": the loader's trace mode, run on the
  plugin alone, cannot resolve the name.
- **Fix:** `deploy.prewarm_modules` takes a needed name that the search path does not resolve
  as satisfied when a module of the same prewarm set has it as its soname.
- **Why:** that is how the loader resolves it at run time: a needed name matches an already
  loaded object's soname before any search (`import hawkey` has loaded `_hawkey.so`). A name
  that nothing in the set provides is still reported.
- **Test:** `test_deploy::test_prewarm_modules_needed_by_soname_of_a_sibling`; the rocky8
  root's app suite.
- **Commit:** 4c74ccc.

### DEP-5 `bincfi run` on a `#!` script, or on `./prog`
- **Where:** any script (`bincfi run zcat f.gz`, `bincfi run ./deploy.sh`; this system has 238
  scripts in /usr/bin), and any program named by a relative path (`bincfi run ./a.out`). Found
  by an independent coverage suite (zcat, zgrep, zdiff, xzgrep).
- **Symptom:** "error while loading shared libraries: zcat: invalid ELF header" (exit 127):
  `launch` handed the file to the loader, which is ld.so running a program, and ld.so takes
  only ELF files (the system's ld.so refuses a script the same way). The kernel's `#!`
  handling never ran, because nothing called execve on the script. `./a.out` became `a.out`
  (`Path` normalises it), a name ld.so looks up in the library path: "cannot open shared
  object file".
- **Fix:** `deploy.launch` starts the program as execvp would (`exec_plan`): a `#!` line parsed
  as fs/binfmt_script.c parses it (256 bytes, the interpreter and one optional argument, a
  carriage return kept), nested interpreters followed up to the kernel's depth, the kernel's
  errors (ENOENT "bad interpreter", EACCES, ELOOP), and execvp's `/bin/sh` fallback for a file
  that is neither, if it may be executed (execve's EACCES comes before ENOEXEC, so a data file
  is refused, as a shell refuses it; added in review: the first version ran a mode 0644 text
  file under `/bin/sh`). The loader opens a path with a slash; argv[0] is what the user typed, through
  the loader's `--argv0`. `prewarm` and `audit` take a script for the programs it runs: its
  interpreter, and for `env` the command it runs (`script_programs`).
- **Why:** a protected parent's exec of a script was already followed this way (syscalls.md
  §3); the first program of a process now gets the same rules, which are the kernel's own, not
  a guess about scripts.
- **Test:** `test_scripts.py`: each first-line shape is run by the kernel through an
  argv-printing interpreter and compared with `exec_plan`; nested interpreters, the errors and
  the shell fallback (a mode 0644 data file: EACCES, exit 126 from a shell); a script and `./prog` run whole-process in deny mode; prewarm and audit
  of a script.
- **Commit:** (this change).

### DEP-6 The `binutils` manifest missed plugins BFD loads
- **Where:** nm, ar, ranlib and objdump on Ubuntu 24.04 with LLVM installed (clang pulls it in):
  BFD loads every `.so` in `/usr/lib/bfd-plugins`, which holds `LLVMgold-18.so` (it needs
  libLLVM) next to gcc's `liblto_plugin.so`. Found by an independent coverage suite (`ar`, `nm`
  and `size` on archives).
- **Symptom:** "denied: not instrumented: /usr/lib/bfd-plugins/LLVMgold-18.so" (exit 127) after
  `bincfi prewarm --manifest binutils`; in warn mode a fault at the plugin's first call. The
  manifest named `liblto_plugin.so` and `libdep.so` file by file, and left LLVMgold out on
  purpose, since libLLVM was then too large for the rewriter.
- **Fix:** the manifest takes the plugin directories as globs (`bfd-plugins/*.so`). libLLVM's
  rewrite now completes: 8 to 13 minutes and about 14 GB of memory (2026-12-25). The app suite
  names the two plugins its scenarios use (`BFD_PLUGINS`), so CI does not rewrite libLLVM.
- **Why:** the manifest must list what the program loads; BFD's rule is the directory, not a
  list of names.
- **Test:** `test_deploy::test_read_manifest` (every `.so` in the plugin directories that exist).
- **Commit:** (this change).

### DEP-7 prewarm missed what programs load by a computed name or start
- **Where:** found by an independent coverage suite, whose scenarios needed hand-written
  manifests:
  - curl: libsasl2 loads `/usr/lib/x86_64-linux-gnu/sasl2/*` for LDAP and SMTP authentication.
  - gdb: libthread_db, loaded by name for any threaded inferior.
  - pdfsig: NSS loads `libsoftokn3.so` and `libfreeblpriv3.so` by name.
  - nm and ar: BFD's plugin directory.
  - tshark: runs `dumpcap` from its own directory, and the programs in `extcap/`.
  - apt-get: runs `/usr/bin/ischroot` and its methods in `/usr/lib/apt/methods`.
  - sshd: PAM loads modules from `security/`.
- **Symptom:**
  - deny mode: "denied: not instrumented: .../sasl2/libplain.so.2" (exit 127).
  - warn mode: a fault at the plugin's first call.
  - A missed program runs unprotected, with a warning.
  - `prewarm` took only dependency lists, the NSS/libgcc_s default and the manifests named on
    the command line, so each of these needed a user who already knew.
- **Fix:** prewarm discovers (`discover.py`, on by default, `--no-discover`). For each module,
  and again for each module found:
  - Library names, `%` patterns, absolute paths, plugin directories and prefix-relative paths
    in its read-only strings, resolved on disk.
  - For the programs named on the command line, their private RUNPATH directories.
  - For the programs named on the command line, programs next to them that their strings name.
  - Built-in manifests applied by the software loaded (`# applies to:`: perl, python3,
    binutils, gconv).
  - System directories are never taken whole, and a pattern needs 3 characters of its own name.
  - `--dry-run` shows each module's reason; `--exclude` drops a module and what only it brings.
  - `--trace CMD` adds what a real run's processes open (LD_AUDIT).
- **Why:**
  - A wrong prediction costs rewrite time and store space, while a miss stops the program
    (deny) or crashes it (warn).
  - Plugin hosts name their directory or file name pattern in their own data: this follows the
    program's own rule rather than a list of software.
  - Measured: curl predicts 310 modules in 3 s and rewrites 335 into an empty store in 34 s.
    All of the misses above except sshd's are found (sshd's stty comes from a user's shell).
- **Test:** `test_discover.py`:
  - a synthetic library naming each source, plus names that must find nothing (`lib%s.so`, a
    system directory, `/proc/self/exe`);
  - transitive discovery through a plugin;
  - auto manifests;
  - siblings only for named programs;
  - `trace` of a computed `dlopen` in a child;
  - the command's `--dry-run`, `--no-discover` and `--exclude`, and a found module that can't
    be rewritten;
  - libsasl2, gdb and libnss3 on this system.
- **Commit:** (this change).

### DEP-8 Parallel rewrites ran out of memory with libLLVM
- **Where:**
  - `bincfi prewarm` of nm, ar or objdump on a 16 GB machine with LLVM installed: the binutils
    manifest, applied by libbfd since DEP-7, brings LLVMgold, which needs libLLVM.
  - A CI runner whose python3 manifest reached lldb's bindings (PROGRESS.md, M4).
- **Symptom:** the kernel's OOM killer ended the run or other processes: libLLVM's rewrite
  peaks at 14.3 GB, and up to 7 more rewrites ran beside it. The job count assumed 1.5 GB per
  rewrite, and the pool's workers kept their memory between modules.
- **Fix:** `_put_parallel` runs each rewrite in a forked process of its own, with
  oom_score_adj 1000 and its memory returned at exit. A module starts when its estimated peak
  (`rewrite_memory`, from its code size) fits beside the running ones within 85% of the
  available memory; one that fits nowhere runs alone. A killed process fails only its module,
  reported as "killed by signal 9 (out of memory?)".
- **Why:** rewrite memory grows with code size, and sizes span four orders of magnitude (8 KB
  to 115 MB of code). One per-job figure is either too small for libLLVM or wastes the cores
  on the hundreds of small modules discovery brings.
- **Test:** `test_deploy::test_put_parallel_memory_budget`: a module too large for the budget
  runs alone, smaller ones share it, a killed process fails only its module, and the children
  carry oom_score_adj 1000. `test_rewrite_memory` checks the estimate against libc's measured
  peak. Measured: `bincfi prewarm /usr/bin/nm -j 8` into an empty store on this 16 GB machine
  rewrote libLLVM alone in 482 s at a 14.6 GB peak, and nothing was killed.
- **Commit:** (this change).

## Toolchains and distributions (M5e)

### TC-1 GCC 7 does not know `-fcf-protection`
- **Where:** openSUSE Leap 15.6 (GCC 7.5 with glibc 2.38): rt.c, which binCFI compiles with
  the system's gcc when it rewrites ld.so or a static program (`rewrite/ldso.py`).
- **Symptom:** "compiling rt.c failed: unrecognized command line option
  -fcf-protection=none": no loader copy, nothing ran whole-process.
- **Fix:** the option is passed only if gcc accepts it (`_cflags`, probed once).
- **Why:** GCC 7 predates CET and emits no CET code, so there is nothing to turn off.
- **Test:** the leap15.6 root (`scripts/roots.py pytest leap15.6`).
- **Commit:** 4c74ccc.

### TC-2 GCC 16 calls `memcpy` through the GOT
- **Where:** Fedora 45 (GCC 16.2): `rt_openat`'s 800-byte struct copy in rt.c.
- **Shape:** GCC implements a large struct copy with a call to `memcpy`, even under
  `-ffreestanding -fno-builtin`. With `-fno-plt` GCC 16 emits `call *memcpy@GOTPCREL(%rip)`,
  without the hidden visibility of the `memcpy` rt.c defines itself.
- **Symptom:** "rt.c must not need relocations or writable data: call *memcpy@GOTPCREL(%rip)".
- **Fix:** a call or jump through the GOT to a function that rt.c's assembly defines is
  rewritten into a direct one (`_GOT_CALL` in `rewrite/ldso.py`); any other GOT reference is
  still refused.
- **Why:** the target is in the same assembly, so the direct call is what the hidden
  definition means; it covers every function GCC may call implicitly (memset, memmove).
- **Test:** the fedora45 root.
- **Commit:** 4c74ccc.

### TC-3 RHEL's annobin notes in the corpus ground truth
- **Where:** the RHEL family and Fedora: gcc runs the annobin plugin, which writes
  `.gnu.build.attributes` notes whose relocations point at code range ends.
- **Symptom:** `test_corpus_against_ground_truth` reported them as code references the
  analysis missed (121 failures per root).
- **Fix:** `tests/groundtruth.py` skips relocations that apply to sections not loaded.
- **Why:** a section not loaded never supplies a run-time pointer.
- **Test:** the corpus ground-truth tests in the rocky8/9/10, al2023 and fedora45 roots.
- **Commit:** 4c74ccc.

### TC-4 GCC 7 (openSUSE Leap 15.6)
- **Where:** the tests and the corpus, built with Leap's system compiler, GCC 7.5.
- **Symptom:** `-fcf-protection`, `-static-pie` and `-std=gnu17` are unknown to GCC 7 (all
  from GCC 8), and it ignores `__attribute__((noipa))`, so the shadow-stack attack program
  inlined `where()` and returned to the wrong place in the original. Without
  `-fcf-protection` there is no `endbr64`, so the hijack tests' "4 bytes into the function"
  (`add`, `landing`, the plugin's `plugin_fn`) fell inside an instruction or past the `ret`,
  and the original crashed instead of running the body.
- **Fix:** `tests/system.py` `gcc_builds` probes flags (`CF_PROTECTION`, skips for
  `-static-pie`); the corpus uses `-std=gnu11`; `where()` has an empty `asm volatile` with a
  memory clobber instead of `noipa`, which keeps GCC 15 from testing `other` before the call.
  The hijack victims are entered through a few lines of assembly that start with the
  `endbr64` bytes and then run (or jump to) the body, whatever the compiler.
- **Test:** the leap15.6 root.
- **Commit:** 4c74ccc.

### TC-5 SUSE's assembler and a bare `call` to a global symbol
- **Where:** binutils 2.45 on openSUSE Leap 15.6, in the shapes of `tests/unit/test_sweep.py`
  and `tests/unit/test_targets.py`.
- **Shape:** for `call sym` to a global symbol it emits R_X86_64_PC32 where upstream emits
  R_X86_64_PLT32 (SUSE keeps the old relocation), and `ld -shared` refuses PC32 against a
  preemptible symbol.
- **Fix:** the shapes say `call die@PLT` and `call helper@PLT`, the bytes upstream gives a
  bare call.
- **Test:** `test_sweep::test_reachable_branch_into_an_instruction_wins`,
  `test_targets::test_dispatch_reached_only_through_another_table` and
  `test_targets::test_noreturn_call_does_not_fall_through_to_a_dispatch` and
  `test_rseq::test_untranslatable_sections_are_refused` and `test_ehframe` in the leap15.6
  root.
- **Commit:** 4c74ccc.

### TC-6 C23 forms in rt.c that GCC 12 and older reject
- **Where:** rt.c, compiled at rewrite time by each system's gcc with `-std=gnu11`. Found by
  the M5e matrix: Fedora 30 (GCC 9) could not build the loader.
- **Shape:** a declaration right after a `case` label (`case SYS_rseq: u32 sig = ...`). C23
  allows it, and GCC 13 and later accept it under `-std=gnu11` without a warning.
- **Symptom:** "compiling rt.c failed: a label can only be part of a statement and a
  declaration is not a statement".
- **Fix:** the case body is a block.
- **Why:** rt.c must build with every supported system's compiler (GCC 7 to 16).
  `-Wc11-c2x-compat` (GCC 13 and later) reports such forms on the development system.
- **Test:** `test_deploy::test_runtime_source_is_c11` (rt.c with `-Wc11-c2x-compat`: no
  warning); every root with a GCC older than 13.
- **Commit:** 49a6947.

### TC-7 GCC 8 and 9 warn that a struct filled by a called function may be uninitialized
- **Where:** rt.c's shadow-stack code (M5d), compiled with `-Wall -Werror` by RHEL 8's GCC 8.5
  and Ubuntu 20.04's GCC 9.4 (Fedora 29–31 too). Found by the M5d matrix: install-loader
  failed, and so did every whole-process test.
- **Shape:** `struct region r; if (!region_of(a, &r)) return 0; ... r.lo ...`: `region_of`,
  inlined, writes `*out` only on the path that returns 1, which these versions do not follow.
- **Symptom:** "‘r.hi’ may be used uninitialized in this function
  [-Werror=maybe-uninitialized]".
- **Fix:** the three such locals are zero-initialized.
- **Why:** rt.c must build with every supported system's compiler (TC-6); the warning is a
  false positive, and the zeroing costs nothing measurable.
- **Test:** `runtime_source()` in every root (GCC 7.5 to 16.2); the matrix.
- **Commit:** b2910dd.

## JIT engines

### JIT-1 A branch into an entry's first 5 bytes
- **Transfer:** a direct branch to one of the 4 bytes after an allowed target T, whose first 5
  bytes the copy replaces with `jmp G_T` (jit/core.py; rewrite/jit.py until 2026-12-25).
- **Where:** a stand-in shape (`test_jit.py`, a helper whose loop head is 2 bytes in), found
  while the entry check was written. None of the real engines' targets has one: every PCRE2
  and CPython target in the 29 roots starts with `endbr64; push` or the like.
- **Shape:** `helper: xor %eax,%eax; 1: inc %eax; cmp $3,%eax; jb 1b`: helper+2 is a direct
  branch target, in no target class (classes are indirect targets).
- **Symptom:** the check looked for targets of every class in T+1..T+4, not direct branch
  targets, so helper got an entry over its loop head.
- **Fix:** the bytes an entry covers must be reached by nothing but T itself: `identify` adds
  every direct branch target between the first and the last allowed target to the set it
  checks. A target that fails gets no entry, and the engine is reported unsupported in that
  module.
- **Why:** an entry is the only change to original code, and the rule is that only an
  arrival at T sees it. Original code runs natively only on the opened pages, and only if JIT
  code jumps there; a branch from inside the function into the middle of the `jmp` would run
  a different instruction than the original's.
- **Test:** `test_jit::test_no_entry_where_its_bytes_are_used` (the loop head).
- **Commit:** b2e65b0.
- **Relaxed by JIT-9** (2026-12-25): a direct branch in original code runs only after JIT code
  has jumped to a non-entry address of an opened page, which is the residual JIT-1 already
  accepts (design.md, "JIT engines" item 5); only another entry in T+1..T+4 is a conflict.

### JIT-2 A fixed-address engine's entries opened before its header was mapped (python3.12)
- **Transfer:** none; the loader's page opening (rt.c `jit_open`).
- **Where:** Ubuntu's `/usr/bin/python3.12`, a non-PIE program that holds the interpreter
  (the cpython-perf engine), run through the loader (`ld.so python3.12`), opted in: it crashed
  at start-up, with or without `-X perf`.
- **Shape:** ld.so maps a fixed-address program segment by segment. `jit_open` ran when the
  module's link page was filled (`fill_link`), which happens with the data segment, before
  the binCFI segment holding the header and the entry table is mapped.
- **Symptom:** SIGSEGV in rt.c reading the entry table (`mov 0xa0(%r13)`, the header's
  `jit_ent`).
- **Fix:** `jit_open` runs when the segment holding the header, the last one, is mapped
  (`rt_mmap`), and in `rt_init` for a program the kernel mapped.
- **Why:** an image's tables are complete only when its last segment is mapped, and a later
  mapping of an original code segment would close the pages again; mapped last, nothing comes
  after it.
- **Test:** `test_jit::test_program_that_is_an_engine` (a non-PIE `python3.12` stand-in, through
  the loader and started by the kernel; it fails with the old placement);
  `test_jit_system::test_cpython_runs_its_perf_trampolines` (the system's `python3.1x` through
  the loader; it fails with the old placement) and `test_cpython_started_by_the_kernel` (its
  store copy run directly: the opt-in and the entries from `rt_init`).
- **Commit:** b2e65b0.

### JIT-3 PCRE2 10.34 to 10.39 asks twice: mmap(RWX), then mprotect(RWX)
- **Transfer:** none; the engine's facts (jit/engines/pcre2.py `facts`; rewrite/jit.py `_pcre2` until 2026-12-25).
- **Where:** libpcre2-8 (and -16, -32) 10.34 to 10.39: Ubuntu 20.04 (10.34) and 22.04
  (10.39), Debian 11 (10.36), Fedora 30–34. Found by the static sweep of the 29 roots.
  10.32 (RHEL 8, Fedora 29) and 10.40 and later make only the mmap.
- **Shape:** sljit's `alloc_chunk` maps a chunk RWX, then calls `mprotect(RWX)` on it, in the
  same function.
- **Symptom:** "pcre2 engine not supported here (expected one call to mmap with constant prot
  7; found mmap(prot=7) …, mprotect(prot=7) …)": PCRE2's JIT stayed denied on those systems
  (HAProxy's regexes fail, PHP's `preg_*` fall back to the interpreter).
- **Fix:** the allocation sites are the one mmap(prot=7) and at most one mprotect(prot=7) in
  the same function (its FDE). Any other constant PROT_EXEC request still makes the module
  unsupported.
- **Why:** both calls are the allocator's, on the chunk it just mapped; a zone made by the
  mprotect merges with the mmap's. The rule still names each site exactly.
- **Test:** `test_jit::test_older_sljit_mprotects_its_chunk_again` (both sites; an mprotect in
  another function is refused); `tests/e2e/test_jit.py` (the stand-in allocates as these
  versions do); run inside the Ubuntu 22.04 root: JIT code made only when opted in.
- **Commit:** b2e65b0.

### JIT-4 CPython's allocation site: where the trampoline is copied
- **Transfer:** none; the engine's facts (jit/engines/cpython.py `facts`; rewrite/jit.py `_cpython` until 2026-12-25).
- **Where:** libpython3.13 to 3.15 and Debian's and Ubuntu's python3.13 and 3.14 (Debian
  13, Fedora 41–45, Ubuntu 26.04). Found by the static sweep of the 29 roots.
- **Shape:** besides the perf trampoline's `mprotect(R|X)`, these builds ask for R|X memory
  elsewhere: perf_jit's jitdump marker mapping (`mmap(prot=5)`) and, where it is built, the
  experimental JIT's `mprotect(prot=5)`. The trampoline's call is reached in three ways:
  `lea _Py_trampoline_func_start(%rip)` (Debian, Ubuntu), a load from its GOT slot (Fedora),
  an immediate (a non-PIE python3.12); in Debian's PGO build GCC splits `new_code_arena`, and
  the `mprotect` lies in its cold part, entered by a direct jump.
- **Symptom:** "expected one call to mprotect with constant prot 5; found …": `-X perf`
  stayed denied (a fatal error at start-up when opted in).
- **Fix:** the allocation site is the `mprotect(prot=5)` in the function that takes the
  address of `_Py_trampoline_func_start` (directly, through its GOT slot or as an immediate),
  or in a part of that function a direct jump enters. Exactly one is required; the other R|X
  requests stay denied, so `-X perf_jit` and the experimental JIT do not work.
- **Why:** `new_code_arena` maps the arena RW, copies the trampoline from
  `_Py_trampoline_func_start`, then makes it R|X: the copy names the trampoline's own
  allocator, in every build, where "the only R|X request" no longer does.
- **Test:** `test_jit::test_fake_cpython_requester_is_the_trampoline_arena` (direct, GOT,
  cold part, with the other sites present), `test_fake_cpython_program_takes_the_trampoline_as_an_immediate`
  (a fixed-address program), `test_fake_cpython_without_the_arena_is_strict`;
  `tests/e2e/test_jit.py` (the stand-in copies from `_Py_trampoline_func_start`);
  `tests/e2e/test_jit_system.py` (the system's `python3.1x` and `libpython3.1x.so`, whichever
  form their build takes: the Debian 13, Fedora 39 to 45, Rocky 10 and Ubuntu 24.04 and 26.04
  roots run 3.12 to 3.15), only when opted in.
- **Commit:** b2e65b0.

### JIT-5 A `python3.1x` that loads libpython is not the engine (Fedora, RHEL)
- **Transfer:** none; the name list (jit/catalog.py `listed`; rewrite/jit.py until 2026-12-25).
- **Where:** `/usr/bin/python3.12` to `python3.15` on Fedora 39–45 and RHEL 10: a launcher
  linked to `libpython3.1x.so.1.0`, which holds the interpreter.
- **Shape:** the program matches the list's file name `python3\.1[2-9]` but has no perf
  trampoline: the library does.
- **Symptom:** a misleading summary line, "cpython-perf engine not supported here (no export
  `_Py_trampoline_func_start`); its JIT stays denied", while the library's JIT worked.
- **Fix:** a program the file-name list matches is an engine only if it does not load that
  engine's library (DT_NEEDED).
- **Why:** the engine is the module that holds the interpreter; Debian and Ubuntu link it into
  the program, Fedora and RHEL into libpython.
- **Test:** `test_jit::test_python_launcher_is_no_engine`.
- **Commit:** b2e65b0.

### JIT-6 A library's e_entry is no address its JIT takes (ld 2.38 and older)
- **Transfer:** JIT code → static code (jit/core.py `taken_functions`, the allowed set A; rewrite/jit.py `_pcre2` until 2026-12-25).
- **Where:** libpcre2-8 of Debian 11, Ubuntu 20.04, Fedora 30–35 and Rocky 9: 9 of the 29
  roots' PCRE2 libraries.
- **Shape:** ld 2.38 and older set a shared object's `e_entry` to the start of `.text` when
  there is no `_start`. There, `.text` starts with a GCC cold part (`pcre2_config_8.cold`:
  `mov $-34,%eax; jmp …`), which has an FDE of its own. `entry_points` makes `e_entry` a
  code-pointer constant (CK), so A took it in as if the module took its address.
- **Symptom:** one entry too many (25 instead of 24; 11 instead of 10 on Ubuntu 20.04): five
  bytes of original code written, and in opted-in processes, possibly a page opened, for a
  target no JIT code calls. Found when the test stand-in, linked by such an ld, got its first
  function in A.
- **Fix:** A is the CK targets that start an FDE and that the module itself materializes: a
  relocation, an instruction (`lea`), or in position-dependent code a scanned word. The
  loader's entry points and personality routines are CK, but no JIT compiler embeds them.
- **Why:** sljit embeds the addresses PCRE2's own code takes. On the 32 PCRE2 libraries of the
  roots and the host, the only member this removes is `e_entry`, in 9 of them; none gains one.
- **Test:** `test_jit::test_fake_pcre2_is_an_engine`, linked with `-e` at the stand-in's first
  function, as old ld does.
- **Commit:** fc32dd8.

### JIT-7 V8's embedded blob: static code with no entry point binCFI can find (libnode)
- **Transfer:** C++ → V8's embedded blob: an indirect call (`jit/engines/v8.py`).
- **Where:** libnode.so.109 (Node.js 18.19.1, V8 10.2, Ubuntu 24.04); eval C07,
  `node --jitless`.
- **Shape:** V8 compiles its builtins (JSEntry, the bytecode handlers, ...) when V8 itself is
  built and links them into `.text` as one blob, the embedded blob's code: 0xc747c0 to
  0xdcf0c0, 1.42 MB. Each builtin starts at a 32-byte boundary, padded with `int3`, and none
  starts with `endbr64` (the rest of libnode has 51,074). V8 reaches a builtin at the blob's
  start plus an offset from its own tables (the isolate's builtin entry table). So the blob has
  no FDE (it is the only FDE gap in libnode's `.text`) and no symbol (libnode has no
  `.symtab`), and the module takes one code pointer to it, its start (a RELATIVE relocation at
  0x2d80310). Its two other CK targets are builtins' own `lea 0(%rip),%r10` (0xc74896,
  0xc7499d): before a fast call into C, a builtin stores its PC and frame pointer in the
  isolate (`0x88(%r13)`, `0x80(%r13)`) for V8's stack walker.
- **Symptom:** `node --jitless` is a violation at its first call into JavaScript: the indirect
  call at libnode+0xf3a89f to JSEntry (0xc7e500), which is no CALL target. This is not JIT:
  `--jitless` asks for no executable memory, yet the code it runs is static code where binCFI
  found no entry points. With the JIT on, the same call fails first.
- **Fix:** found and reported; the rewrite is unchanged. `jit/engines/v8.py` finds the blob through
  the accessors V8 exports and itself uses to find its blob:
  `v8::internal::DefaultEmbeddedBlobCode()` (0xf4ecd0: `endbr64; lea 0x2d80310(%rip),%rax;
  mov (%rax),%rax; ret`, a relocated pointer to 0xc747c0) and `DefaultEmbeddedBlobCodeSize()`
  (0xf4ece0: the same with `mov (%rax),%eax`, a constant 0x15a900). It then checks the range
  against the binary: it lies in the file-backed part of an executable segment, no FDE covers
  any of it, all of it is decoded, and no instruction outside it branches into it directly. A
  module that fails a check has no blob found, and the summary names the check. `bincfi analyze`
  (text and JSON `v8_blob`) and the rewrite summary report the blob, the code pointers to it
  and its direct branches out of it (none in libnode). A call into the blob stays a violation
  until V8's JIT support runs it natively in opted-in processes.
- **Why:** these are V8's own facts, not a heuristic. Splitting the text at `int3` padding gives
  2,194 candidate builtin starts and cannot be exact. On libnode the accessors give exactly the
  FDE gap: the gap starts at 0xc7475c, and the blob at 0xc747c0, the next 64-byte boundary.
  The accessors exist where V8's symbols are exported (libnode). A V8 linked into a program
  without them (Chromium) has no blob found.
- **Test:** `test_v8` (stand-ins of libnode: both accessor forms, a direct branch out of the
  blob, and each check failing); libnode itself by hand (above).
- **Commit:** the commit "JIT: find V8's embedded blob in libnode" (PR against main, 2026-12-25).

### JIT-8 A function shorter than its entry, with padding after it (builds without endbr64)
- **Transfer:** JIT code → static code: the entry over a member of A (jit/core.py `_Rules.known_bytes`, rule 1).
- **Where:** PHP 8.2 on Debian 12 (`php8.2`: 17 functions, and its extension modules) and on
  openSUSE Leap 15.6: builds without `-fcf-protection`, so no `endbr64` at function starts.
- **Shape:** an address-taken function of 1 to 4 bytes (`ret`; `xor %eax,%eax; ret`), its FDE
  ending there, followed by the alignment padding GCC puts before the next function (nops or
  int3, in no FDE, never reached).
- **Symptom:** v1's rule needed the entry's 5 bytes inside the function's FDE: no entry, and the
  module was no engine module ("its first 5 bytes leave its FDE").
- **Fix:** the bytes past the FDE's end may be overwritten when they are alignment padding:
  decoded as nop or int3, in no FDE, not reached, and not read (rule 3 applies to all 5 bytes).
- **Why:** padding is no code and no data: nothing reaches or reads it. A function followed
  directly by another FDE still gets no entry (or is forwarded, JIT-11).
- **Test:** `test_jit_entries::test_tiny_function_takes_the_padding_after_it`,
  `test_function_without_room_makes_the_module_unsupported`.
- **Commit:** the commit "JIT v2 Phase 2: PHP 8's opcache JIT (8.0 to 8.6)".

### JIT-9 A direct branch target inside an entry's bytes does not matter (PHP's VM, GCC's tail merging)
- **Transfer:** JIT code → static code: the entry over a member of A (jit/core.py, rule 2).
- **Where:** PHP 8.x's `execute_ex` on most roots (Ubuntu 24.04's php8.3: the handler labels at
  0x397214 and 0x39896c); 29 targets over the 16 roots measured.
- **Shape:** GCC merges the tails of two VM handlers, so a neighbouring handler's `je L+4`
  lands 4 bytes into handler label L; small loops in functions do the same 2 bytes in.
- **Symptom:** v1 refused an entry where any target (of any class, or of a direct branch) lay in
  T+1..T+4.
- **Fix:** only another entry starting in T+1..T+4 is a conflict.
- **Why:** original code runs natively only through entries: a direct branch in original code
  never executes, and translated code branches to translations. A return address or a
  landing pad there is reached through binCFI's checks, which translate it. What would break is
  two entries overlapping.
- **Test:** `test_jit_entries::test_direct_branch_target_inside_the_entry_does_not_matter`.
- **Commit:** the commit "JIT v2 Phase 2: PHP 8's opcache JIT (8.0 to 8.6)".

### JIT-10 A number in a position-independent module's data is no pointer into an entry
- **Transfer:** JIT code → static code: the entry over a member of A (jit/core.py, rule 3).
- **Where:** PHP 8.0 on Rocky 9 (`php`: the words 0x224800 and 0x440000 in its data, equal to
  addresses 4 bytes into an address-taken function and a VM handler); 28 targets over the 16
  roots.
- **Shape:** an aligned word in the data equals an instruction boundary inside T's first 5
  bytes. binCFI's word scan counts such words as code pointers.
- **Symptom:** v1 counted scanned words as data pointers into the entry and refused it.
- **Fix:** in a position-independent module only a relocated word is a pointer; scanned words
  count in position-dependent modules, as for the allowed set itself (JIT-6).
- **Why:** a PIE or shared object cannot hold an absolute address without a relocation: the
  word is a number that happens to match.
- **Test:** `test_jit_entries::test_number_in_the_data_of_a_pic_module_is_no_pointer` (the word
  is in binCFI's word scan, which v1 used).
- **Commit:** the commit "JIT v2 Phase 2: PHP 8's opcache JIT (8.0 to 8.6)".

### JIT-11 A 2-byte jump at a member of A: forwarded to its target's entry
- **Transfer:** JIT code → static code (jit/core.py, rule 4).
- **Where:** PHP 8.2 on Debian 12 (`php8.2`: 0xf32c9, a 2-byte FDE `jmp 0xf32b1`, the next FDE
  right after it; and 2 in its `ffi.so`).
- **Shape:** GCC's cold stubs: a part of a function with an FDE of its own made of one short
  jump, with another FDE right after it, and its address taken.
- **Symptom:** no room for 5 bytes (JIT-8 does not apply: the next bytes are code), so v1 made
  the module no engine module.
- **Fix:** T gets no bytes; its jump's target X gets the entry (with T's kind) and must pass the
  rule itself. JIT code reaching T runs T's own `jmp X` natively and lands on X's entry; T's
  page is opened with the entries' (the record lists T with no destination).
- **Why:** the short jump is the original's own transfer to X: running it natively does what the
  original does, and X's entry takes over. A target whose X fails is refused as before.
- **Test:** `test_jit_entries::test_two_byte_jump_forwards_to_its_target`.
- **Commit:** the commit "JIT v2 Phase 2: PHP 8's opcache JIT (8.0 to 8.6)".

### JIT-12 Labels closer than 5 bytes: the later one gets the entry, the other is reported (openSUSE's timelib)
- **Transfer:** JIT code → static code: label entries (jit/core.py `plan_entries`).
- **Where:** PHP 8.2 on openSUSE Leap 15.6 (`php`: 6 labels of timelib's date scanner, a
  re2c computed-goto table, e.g. 0x47ef70 and 0x47ef74).
- **Shape:** two code-pointer labels 4 bytes apart: the first label's instruction is 4 bytes
  (`add $1,%rbx`), then the second label.
- **Symptom:** two 5-byte entries cannot both be written.
- **Fix:** the later label gets its entry; the earlier one gets none and the rewrite summary
  reports it ("N labels without an entry"). JIT code reaching it would fault on its closed
  page: fail closed. A *function* that can get no entry still makes the module no engine
  module.
- **Why:** labels in A are every code-pointer label inside an engine module's functions (user,
  2026-12-25), which includes computed-goto tables of code no JIT enters (a date scanner).
  Refusing the engine for them would leave openSUSE's PHP without its JIT for nothing; none of
  the 5.2 million JIT units scanned in Phase 0 refers to such a label.
- **Test:** `test_jit_entries::test_labels_too_close_for_two_entries`,
  `test_relocated_pointer_into_the_entry`.
- **Commit:** the commit "JIT v2 Phase 2: PHP 8's opcache JIT (8.0 to 8.6)".

### JIT-13 opcache's allocation sites: every request of executable memory in its modules
- **Transfer:** none; the engine's facts (jit/engines/opcache.py `facts`).
- **Where:** PHP 8.0 to 8.6 (16 roots): opcache.so up to 8.4, the program from 8.5.
- **Shape:** 8.0 to 8.3 export `zend_jit_startup` and `zend_jit_protect`, whose `mprotect`
  calls make the JIT buffer R|X. 8.4 makes them static, and its start-up request has a computed
  protection. 8.6 inlines `zend_jit_protect` into 15 functions, behind
  `zend_accel_error_noreturn` cold paths, so even its error string is not in them.
- **Symptom:** a rule naming sites by exported function, or by the error string, finds none or
  some of them on newer versions.
- **Fix:** the allocation sites are every call in the engine's modules that asks for executable
  memory (constant PROT_EXEC or computed protection; jit/core.py `exec_requests`), and the
  engine may map RWX (ZTS builds unprotect to RWX; `opcache.jit_debug`'s perf and gdb modes).
- **Why:** every such site in opcache's code is opcache's own (the JIT, IR's allocator,
  `huge_code_pages`, the perf marker, the shared-memory protector); the program adds one
  computed site, its file-stream `mmap`, which never asks for PROT_EXEC. Checked at run time on
  the 16 roots (a seccomp trap logging every PROT_EXEC request and its caller): every request
  comes from one of these sites. The runtime still requires the request to come from such a
  site, in a program opted in.
- **Test:** `test_jit_php::test_modules_of_the_engine`; the php-src suites in the roots
  (PROGRESS.md).
- **Commit:** the commit "JIT v2 Phase 2: PHP 8's opcache JIT (8.0 to 8.6)".

### JIT-14 PHP's extension modules belong to the opcache engine by the extension ABI
- **Transfer:** JIT code → static code in an extension module (jit/engines/opcache.py `member`).
- **Where:** every PHP: mbstring, intl, ctype, ... and third-party extensions (redis, imagick,
  xdebug), in each distribution's directory (/usr/lib/php/<api>/, /usr/lib64/php/modules/,
  /usr/lib64/php8/extensions/, /usr/lib64/php8.6/modules/).
- **Shape:** JIT code calls a builtin function's handler (`zif_*`) through the pointer the
  extension's function table holds: a function of another module than the program or
  opcache.so.
- **Symptom:** with the engine limited to the program and opcache.so, such a call reaches a
  closed page: SIGSEGV.
- **Fix:** a module that exports `get_module` and uses the Zend API (an undefined `zend_*`
  symbol) is a module of the engine: entries at its A, no allocation site. The program and
  opcache.so are still named (the program's file name with `execute_ex`; `opcache.so` with
  `zend_extension_entry`). In a multi-module engine, A also holds every exported function:
  another module of the engine (an extension installed later included) can read its address
  from a GOT slot and pass it to the JIT.
- **Why:** no name list covers third-party extensions or each distribution's directory; the
  extension ABI is what PHP itself loads them by.
- **Test:** `test_jit_php::test_modules_of_the_engine`, `test_vm_jumps_into_jit_code_and_back`
  (the JIT code calls the extension through its table and the program's export through
  opcache.so's GOT).
- **Commit:** the commit "JIT v2 Phase 2: PHP 8's opcache JIT (8.0 to 8.6)".

### JIT-15 A one-byte `ret` function with the next FDE right after it: runs natively
- **Transfer:** JIT code → static code (jit/core.py, rule 5).
- **Where:** PHP 8.2 on Debian 12 (`php8.2`) and on openSUSE Leap 15.6: the exported stub
  `zend_output_debug_string` (a `ret`; it does something only on Windows), with the next
  function, `_zend_bailout`, starting at the next byte: no alignment in those builds.
- **Shape:** a member of A (here by the export rule, JIT-14) whose first instruction is `ret`,
  with no padding after it.
- **Symptom:** no room for an entry, and it is no 2-byte jump (JIT-11): the module was no
  engine module ("its first 5 bytes leave its FDE"), so PHP on those two distributions had no
  JIT (the VM's dispatch into JIT code was then a violation).
- **Fix:** no bytes written; T's page is opened with the entries' (the record lists T with no
  destination), and JIT code calling T runs its `ret` natively.
- **Why:** a native `ret` returns to whoever called T, as the original does, and touches no
  shadow stack entry: called from JIT code, it goes back to the JIT code (the gate would have
  pushed {R, R} and the translation popped it again); tail-jumped to from JIT code entered by
  binCFI's conversion, it returns to R′, which the conversion wrote. Nothing else runs.
- **Test:** `test_jit_entries::test_lone_return_runs_natively`.
- **Commit:** the commit "JIT v2 Phase 2: PHP 8's opcache JIT (8.0 to 8.6)".

## Open cases and explained residue

- **A function placed right after a call to a noreturn function is a return target.** In
  glibc 2.41 (Debian 13) and 2.44 (Fedora 45), built without CET padding, `_Fork` ends with
  `call __stack_chk_fail` and `_exit` starts at that call's return address, so `_exit` is in
  libc's RET table (RA), as the policy says every call's continuation is. A hijacked return
  into `_exit` passes there (found by the M5e matrix: `test_hijack`'s ret-libc scenario,
  which now picks a victim outside the RET table). Dropping RA for calls to functions known
  not to return would close it; it is a policy refinement, not done.
- **glibc before 2.35: `_dl_tlsdesc_resolve_hold` passes itself as `lea . -
  _dl_tlsdesc_resolve_hold(%rip),%rsi`.** That is the instruction's offset in the function used
  as a displacement, not the function's address: a value inside the function that glibc only
  compares (the `caller` of `_dl_tlsdesc_resolve_hold_fixup`) and never calls. In Debian 11's
  ld.so 2.31 it falls inside an instruction (0x184d1), so it is a misaligned candidate in no
  table; in other builds it can land on an instruction start and adds one CK target there.
  Static programs linked against these glibcs carry the same code (Debian 11's static-pie
  `ldconfig`, 0xae3b1). glibc 2.35 removed the lazy TLS descriptor code.
  `test_targets::test_ldso_resolver_jumps_are_plt_class` accepts exactly this shape.
- **M5c: after a C++ exception through a libgcc built without CET, the frames above the
  landing frame are table-checked.** Debian 11's libgcc 10 installs the landing pad with
  `mov %rcx,%rsp; ret` (with CET: `pop %rcx; jmp *%rcx`, an unlabelled jump that drops exactly
  the entries below the new %rsp). That `ret` is in a function that moves %rsp, so it is
  checked leniently (`__bincfi_ret_sw`): the mismatching entry is dropped and an empty one
  hides the rest, so the frames still live above the landing frame fall back to the RET table
  until they return. M5d's P9 pops exactly the unwound frames for both exit forms.
  `test_shadow_stack::test_overwritten_return_address[throw-*]` expects the table there.
- **Misaligned candidates that are not code pointers** (M5e sweep, `scan_system.py` on 29
  roots). In non-PIE executables, absolute immediates are code-pointer candidates, and integer
  constants whose value falls inside a large text range count too: flag masks in GCC's
  `cc1`/`lto1` (`test $0x1000000`, `or $0x800000`, text from 0x400000 to 0x1800000; 85 to 183
  per module), a UTF-16 literal in python3.12 (`movl $0x6e005c`). In PIE modules, a `lea` of a
  biased data address can land in code: ld.bfd 2.45 (Fedora 45) loads a loop sentinel
  0x3500 bytes below an array (`lea 0x3dc75(%rip),%rbx` → 0x1776e0, inside a `call`). None
  is an instruction boundary, so none enters a table. One that lands on a boundary would
  add a CK target: an over-approximation, never a missing target.
- **crtstuff GOT jumps, 2 per gcc-linked module.** `deregister_tm_clones` and
  `register_tm_clones` contain `jmp *%rax`, through a weak GOT entry that is null in
  practice. They have no FDE, so they stay `ijmp`. This is why `scan_system.py` shows 2
  unlabelled jumps in almost every module.
- **A switch reduced to a constant index (libc resolver, 0x1494c4).** The shape is
  `movslq table(%rip),%rdx; lea table(%rip),%rsi; add; notrack jmp *%rdx`, after
  `__res_context_query`: the compiler proved rcode == 0 and kept only entry 0. It is not
  indexed, so it is labelled `ijmp`. Its one target (0x1496f3) is CC, so it passes.
  Labelling it `jtab` would only drop the RET probe.
- **libstdc++: 4 jump tables without a bound** (0xf1ee9, 0xf1fb9, 0xf6ec9, 0xf6f99). The
  scan reads exactly 22 entries each and stops at the next table.
- **gdb breakpoints in rewritten code do not hit** (3 coreutils tests skip themselves).
  `r_brk` and the SystemTap probes are in the original code, so gdb does not see library
  loads under the binCFI loader. This is part of M7 (`.bincfi.map`).
- **libLLVM** (57 MB of code, loaded by BFD's LLVMgold plugin and by mesa) is beyond the
  Python rewriter: about 7 minutes and 15 GB. Phase 2.

### Known gaps after M5b (2026-12-21)

Measured on the app suite's 561 modules (75.2 MB of original code) with the overlay
statistics script (removed with the overlay). **Closed by format 6** (no overlay; the
original code is unchanged and not executable):

- ~~Targets without an overlay entry~~: 9 targets in 3 modules (Python 3.12's `_decimal`
  and `_testcapi`, python3-cryptography's `_rust.abi3.so`) were left as `int3`, reachable
  only by native entry from unrewritten code. Nothing enters original code natively now.
- ~~Data inside code read through a computed pointer~~: data that the sweep decoded as
  reachable code could be overwritten with `int3`. Every original byte now stays as it is
  (`test_rewrite_shapes::test_original_code_unchanged_and_not_executable`).
- ~~The overlay is relied on for 9.75% of the original code~~ (entry jumps, islands,
  chains; 89.91% more was `int3` fill).
- ~~Operand read twice by checked jumps inside functions~~: form B no longer re-runs the
  jump; the routine returns to the translation of the value it checked.

Open:

- **Checked jumps are not predicted** (RW-2, RW-8): every tail call, jump table and
  unlabelled jump ends its lookup with `ret $128` (one misprediction; the return stack
  buffer stays aligned). Phase B of the side plan: translated jump tables, and
  `jmp *%reg` through a dead register.
- **A copy runs only under binCFI's runtime** (user decision, 2026-12-21: fail closed).
  Under a stock loader it faults at its entry point. In warn and quiet mode an
  uninstrumented module is reported when it is mapped, and its first native entry into a
  rewritten module (a call into libc, a return, a callback) faults; generated (JIT) code
  that returns into rewritten code faults too. Deny mode is the supported configuration.
- **`PROT_EXEC` on a module's own original pages** (`mprotect`) is not refused; it would
  make original code executable again. M7, with the other self-protection items.
- **An original library preloaded into a rewritten program** (`LD_PRELOAD` of a shim
  built on the spot: 4 coreutils tests, one of them only where df uses getmntent) faults in warn mode; on-demand rewriting is M6.
- **`call *d(%rsp,%reg,s)`** with an index that makes the operand overlap the return
  address's bytes is not handled (RW-7 covers base-only `%rsp` operands); compilers do
  not emit it.
- **The CET shadow stack is not supported** (design.md M5b item 7): rewritten files keep
  the SHSTK and IBT bits cleared, so glibc runs them without CET.
- **Tooling:** the pairing tracer follows the main thread only; `libstdcxx_check.py` counts
  the 328 tests that must abort (`dg-shouldfail`, `dg-xfail-run-if`) as "fail in both"
  instead of expected failures. (M5b's performance was measured with M5c's: design.md, "M5c
  performance", column "M5b + NX".)

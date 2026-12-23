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
| SS | Shadow stack (M5c) |
| DEP | Deployment: modules that a process loads |
| TC | Toolchains and distributions: binCFI's build steps and tests on other compilers and distributions (M5e) |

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
  loops a block jumps to. So resolved sites are not walked again, and a table found this
  way never makes a site stricter (`ijmp` checks CALL, then RET). `compare_analysis.py`:
  libgcc 10 +22 CC, libgcc 8 +17, libc 2.28 +50, libc 2.31 +16, nothing lost, no label
  changed; Ubuntu 24.04's libc, libstdc++, python3.12 and perl unchanged.
- **Test:** `test_targets::test_dispatch_reached_only_through_another_table`; the debian11
  and rocky8 roots (`test_whole_process`).
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the direct-execution commit (2026-12-19).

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
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5b commit (2026-12-20); widened in the M5c commit (2026-12-22).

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
- **Commit:** the M5b commit (2026-12-20).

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
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5b commit (2026-12-20).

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
- **Commit:** 9ec659f; the no-executable-original-code commit (2026-12-21).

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
  always goes through the loader again.
- **Why the store copy and not the loader:** a static program has no interpreter; its
  rewritten copy needs none (`deploy.interpreter_for`), and its IFUNC resolvers are handled
  in the copy itself (TGT-7). Since format 6 the copy carries the loader's runtime (LDR-7).
- **Test:** `test_deploy::test_run_static_program`, `test_syscalls::test_ldso_runs_static_program_from_the_store`.
- **Commit:** the direct-execution commit (2026-12-19); closed by M5.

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
- **Commit:** the no-executable-original-code commit (2026-12-21).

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
- **Commit:** the no-executable-original-code commit (2026-12-21).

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
- **Commit:** the no-executable-original-code commit (2026-12-21).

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
  what a direct call to a listed entry allows. A closure installed as a signal handler is a
  violation (the kernel cannot set `%r10`).
- **Test:** `test_whole_process::test_libffi_closures` (closures called through `qsort`
  and directly; a forged trampoline is a violation); `test_libffi.py`.
- **Commit:** the no-executable-original-code commit (2026-12-21).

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
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5e part 1 commit.

## Shadow stack

### SS-1 A stack switch whose `ret` is under the next FDE (glibc `setcontext`)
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
- **Commit:** the M5c commit (2026-12-22).

### SS-2 A context switch leaves entries of other stacks and of dead frames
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
- **Commit:** the M5c commit (2026-12-22).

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
- **Why:** the kernel gives the child the parent's registers and flags at the `syscall`;
  nothing else is the child's. No program keeps flags across a `syscall`: compilers treat
  inline `syscall` asm as clobbering them, and glibc's `clone`, `clone3` and `vfork` test
  `%rax` right after it.
- **Test:** corpus `threads_tls` (e2e), 30 runs clean; `test_shadow_stack` (`threads`).
- **Commit:** the M5c commit (2026-12-22).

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
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5e part 1 commit.

## Toolchains and distributions (M5e)

### TC-1 GCC 7 does not know `-fcf-protection`
- **Where:** openSUSE Leap 15.6 (GCC 7.5 with glibc 2.38): rt.c, which binCFI compiles with
  the system's gcc when it rewrites ld.so or a static program (`rewrite/ldso.py`).
- **Symptom:** "compiling rt.c failed: unrecognized command line option
  -fcf-protection=none": no loader copy, nothing ran whole-process.
- **Fix:** the option is passed only if gcc accepts it (`_cflags`, probed once).
- **Why:** GCC 7 predates CET and emits no CET code, so there is nothing to turn off.
- **Test:** the leap15.6 root (`scripts/roots.py pytest leap15.6`).
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5e part 1 commit.

### TC-3 RHEL's annobin notes in the corpus ground truth
- **Where:** the RHEL family and Fedora: gcc runs the annobin plugin, which writes
  `.gnu.build.attributes` notes whose relocations point at code range ends.
- **Symptom:** `test_corpus_against_ground_truth` reported them as code references the
  analysis missed (121 failures per root).
- **Fix:** `tests/groundtruth.py` skips relocations that apply to sections not loaded.
- **Why:** a section not loaded never supplies a run-time pointer.
- **Test:** the corpus ground-truth tests in the rocky8/9/10, al2023 and fedora45 roots.
- **Commit:** the M5e part 1 commit.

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
- **Commit:** the M5e part 1 commit.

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
  `test_targets::test_noreturn_call_does_not_fall_through_to_a_dispatch` in the leap15.6 root.
- **Commit:** the M5e part 1 commit.

## Open cases and explained residue

- **glibc 2.28 to 2.35's `__memmove_ssse3` and `__memcpy_ssse3` (RHEL 8 and 9, Debian 11, Ubuntu 20.04 and 22.04).** Each `L(shl_N)` block is
  entered through `shl_table` with %r9 = its own address and ends with `jmp *%r9` to one of
  its two loops (`L(shl_N)+0x28`, or 7 bytes before after `lea -7(%r9),%r9`). Those loops are
  in no table: JT-11 finds the first (the table's entries plus 0x28), not the second, whose
  offset is no instruction for every entry. A copy that runs the second loop stops with a
  violation. glibc picks these variants only on CPUs without AVX (before 2011) or with AVX
  turned off by tunables; glibc 2.36 rewrote them without `shl_table`. The 120 `jmp *%r9`
  sites are most of the unlabelled jumps `scan_system.py` reports for these libcs and for
  static programs linked against them (`ldconfig`): builds with CET mark them `notrack`, so
  they are `ijmp`; a build without CET (Debian 11) labels them `tail`, since the
  frame is gone. Both labels accept the first loop and neither the second.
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
- **A followed child with a cleared environment finds no store** (coreutils `env/env-null`):
  the parent redirects it through the loader because the parent's store has its copy, but
  the child's loader finds the store from its own environment, and with no `HOME` there is
  none: its libraries load as originals and it faults. Exec following could pass the store
  on, or not redirect such a child.
- **An original library preloaded into a rewritten program** (`LD_PRELOAD` of a shim
  built on the spot: 3 coreutils tests) faults in warn mode; on-demand rewriting is M6.
- **`call *d(%rsp,%reg,s)`** with an index that makes the operand overlap the return
  address's bytes is not handled (RW-7 covers base-only `%rsp` operands); compilers do
  not emit it.
- **The CET shadow stack is not supported** (design.md M5b item 7): rewritten files keep
  the SHSTK and IBT bits cleared, so glibc runs them without CET.
- **Tooling:** the pairing tracer follows the main thread only; `libstdcxx_check.py` counts
  the 328 tests that must abort (`dg-shouldfail`, `dg-xfail-run-if`) as "fail in both"
  instead of expected failures; M5b's performance has not been measured yet
  (`scripts/retbench/run.py --base REV`).

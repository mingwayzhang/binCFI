# SPDX-License-Identifier: 0BSD
# binCFI lookup routines (x86-64, GNU as, AT&T syntax).
#
# This file is pasted into every rewritten module's generated assembly (rewrite/emit.py),
# after the module defines:
#   __bincfi_base                     module-relative address 0 (a section-relative symbol)
#   __bincfi_span                     module-relative end of the image, new segment included
#   __bincfi_mtt_ret, __bincfi_mtt_call            the two MTTs (rewrite/mtt.py layout)
#   __bincfi_{ret,call}_shift, __bincfi_{ret,call}_mask   their hash parameters
# Everything is RIP-relative, so the code needs no relocations in PIE modules.
#
# Calling protocol (format 7). Every routine is called from its site and, but for the jump
# routines, returns there, so calls and returns pair and the return stack buffer predicts
# every return. The call is
# followed by a 7-byte `nopl <site>(%rax)` (0f 1f 80, then the original site's module offset)
# that a violation report reads. On entry, (%rsp) points at that nop and 8(%rsp) holds the
# original branch target. "F" is the stack pointer the original branch would have left at
# its target.
#
#   ret      call __bincfi_ret; nopl; ret [$n]                     F = rsp+16
#            8(%rsp) := the return address's translation, which the original `ret` pops
#            (from the shadow stack below; __bincfi_ret_ctx and __bincfi_ret_jump for the
#            returns that are context switches or jumps)
#   call     call .Lk_S; .Lr_S: ...   with the stub .Lk_S (rewrite/emit.py): it pushes on
#            the shadow stack (call __bincfi_ss_push), then
#            subq $(R'-R),(%rsp) sets the original return address R and the stub goes to
#            the callee (jmp f', or the icall check below)
#   plt      pushq OP; call __bincfi_plt; nopl;                    F = rsp+16
#            lea 8(%rsp),%rsp; jmp *-8(%rsp)
#   icall    in the call's stub, after it has set the original return address:
#            pushq OP; call __bincfi_icall; nopl;                  F = rsp+8
#            lea 8(%rsp),%rsp; jmp *-8(%rsp)
#            8(%rsp) := the target's translation, which the site jumps to
#   jumps    lea -128(%rsp),%rsp; pushq OP; call __bincfi_{tail,jtab,ij}; nopl   F = rsp+144
#            the routine preserves every register and the flags and ends with `ret $128`
#            to the target's translation: it pops the translation and the 128 bytes of red
#            zone together. The return stack buffer stays aligned (one call, one return)
#            but that return is mispredicted.
#
# The original code is not executable (rewrite/rewriter.py): every transfer goes to a
# translation.
#
# Which routine a site calls is its policy (docs/design.md, "Policy"): an indirect jump
# labelled a tail call or a jump-table dispatch calls __bincfi_tail or __bincfi_jtab, which
# accept CALL-class targets only; any other indirect jump calls __bincfi_ij, which looks in
# the CALL table and then in the RET table. The three share one protocol, so a site can be
# moved between them by rewriting the call's rel32 (an override relaxes a site to
# __bincfi_ij); .bincfi.sites records where each site's call is.
#
# ret, plt and icall are function-boundary transfers: memory below the stack pointer is dead
# there (the SysV red zone belongs to a leaf function, and a call or return ends it), and
# flags are not preserved across calls. They save scratch registers just below %rsp. An
# indirect jump can sit in a leaf function whose red zone [F-128, F) is live, and flags may
# be live too: the site moves below the red zone first, and the routine saves the flags.
#
# Unwind information: every routine has an FDE (`.cfi_*`; gas writes them into the module's
# new .eh_frame, rewrite/ehframe.py), so an unwinder in a signal handler goes through a routine
# a signal interrupted: the routine's return address leads to its site's translation, which
# the module's translated FDEs describe. Moves of %rsp inside a site (below the red zone) are
# described there; inside a routine, here. BINCFI_CLONE takes the rows for its child's path
# from its user.
#
# Signal safety: the kernel builds a signal frame 128 bytes below the interrupted %rsp, so
# anything within 128 bytes below %rsp survives a signal. All scratch slots, and the
# translated target read by the final `jmp *-8(%rsp)`, are within that distance.
#
# Targets outside the module go to ld.so's cross-module dispatcher for the branch's class,
# whose address the loader writes into the module's link page (__bincfi_link_ret,
# __bincfi_link_call, __bincfi_link_ijmp: CALL class, then RET class) when it maps the
# module. The dispatcher takes the target in %rax and
# returns the translated target, or 0 for a violation; it may clobber %rcx, %rdx and flags
# and preserves everything else. It is called 128 bytes below the routine's stack pointer,
# so the routine's scratch slots survive. A null link pointer means the module was not
# loaded by the binCFI loader: the target is let through.
#
# The shadow stack (M5d; docs/design.md): a software shadow stack that works like CET's.
# Every thread has a header page at its %gs base (BINCFI_SS_* offsets; rt.c) and a shadow
# stack region: 8-byte entries R, the original return addresses, growing down from the
# region's end (HI) towards LO, the top one at SSP, with the region's twin at SSP + TWIN
# holding R', the translation the return goes to. The region's last slot (HI - 8) holds 0,
# which no return address matches. A call stub pushes (__bincfi_ss_push: SSP -= 8, then R and
# R'); a return whose R is the top entry's pops it and goes to R'; any other return is a
# violation: there is no table fallback. Entries pair by order, as in CET, not by stack slot.
# Words with bit 63 set are never return addresses: a signal frame's token (rt.c), a saved
# pending switch. A restore token ((its address + 8) | 1, as CET's) marks where a stack was
# left: a switch back to it (setcontext, swapcontext, longjmp) must find one (rt.c).
#
# binCFI follows what moves frames without returning through them with its own versions of
# glibc's, libgcc's and the kernel's CET logic, at the anchors analysis/anchors.py finds:
# setjmp saves SSP in jmp_buf+0x60 at its exits; glibc's internal longjmp records the
# jmp_buf at its entry (the pending switch) and its final jump commits it; contexts and
# libgcc's eh_return go to rt.c (__bincfi_ss_* hooks below, through the link page); the
# kernel's signal frames are rt.c's (the signal trampoline). Clone-family `syscall`s are
# inline (BINCFI_CLONE): a thread gets its own shadow stack, a vfork child a copy of the top
# entry, which its return from vfork pops.
	.set	BINCFI_SS_SSP, 0		# the top entry
	.set	BINCFI_SS_TWIN, 8		# from an entry to its R'
	.set	BINCFI_SS_PEND, 16		# the pending switch: jmp_buf | 1, a ucontext | 2 or 3
	.set	BINCFI_SS_SAVED, 24		# SSP saved by the parent around a clone (vfork)
	.set	BINCFI_SS_LO, 32		# the current region: its lowest slot
	.set	BINCFI_SS_HI, 40		# and its end
	.set	BINCFI_SS_MASK, 72		# the signal mask, while a thread is created
	.set	BINCFI_SS_ZLO, 88		# JIT engines: the last zone a gate found (rt.c op 9),
	.set	BINCFI_SS_ZHI, 96		# its end,
	.set	BINCFI_SS_ZENG, 104		# and its engine

	.balign 16

# %rax = absolute target outside the module. Leaves the translated target in %rax (the
# target itself without a binCFI loader, after warning once), or jumps to `bad`.
.macro BINCFI_OTHER slot, bad
	mov	\slot(%rip), %rcx
	test	%rcx, %rcx
	jz	65f
	lea	-128(%rsp), %rsp
	.cfi_adjust_cfa_offset 128
	call	*%rcx
	lea	128(%rsp), %rsp
	.cfi_adjust_cfa_offset -128
	test	%rax, %rax
	jz	\bad
	jmp	66f
65:	cmpb	$0, __bincfi_link_warned(%rip)
	jne	66f
	lea	-128(%rsp), %rsp
	.cfi_adjust_cfa_offset 128
	call	.Lbincfi_wrong_loader
	lea	128(%rsp), %rsp
	.cfi_adjust_cfa_offset -128
66:
.endm

# %rax = a target inside this module's span (module-relative) that is in none of its tables.
# The span includes the holes between segments, and the kernel can put the vDSO in a hole of
# an image it maps itself before the loader reserves the holes (docs/cases.md LDR-11): the
# dispatcher in `slot` decides, finding this module (a miss again: `bad`) or the vDSO. Leaves
# the translation in %rax; without a binCFI loader, `bad`.
.macro BINCFI_INSIDE slot, bad
	lea	__bincfi_base(%rip), %rcx
	add	%rcx, %rax
	mov	\slot(%rip), %rcx
	test	%rcx, %rcx
	jz	\bad
	lea	-128(%rsp), %rsp
	.cfi_adjust_cfa_offset 128
	call	*%rcx
	lea	128(%rsp), %rsp
	.cfi_adjust_cfa_offset -128
	test	%rax, %rax
	jz	\bad
.endm

# %rax = absolute target. Leaves the absolute translated target in %rax, or jumps to
# `other` (target outside this module, %rax unchanged) or `bad` (target inside this module
# but not in the table, %rax module-relative). Clobbers %rcx, %rdx and flags.
.macro BINCFI_LOOKUP table, shift, mask, other, bad
	lea	__bincfi_base(%rip), %rcx
	sub	%rcx, %rax
	cmp	$__bincfi_span, %rax
	jae	88f
	imul	$0x9e3779b1, %eax, %edx
	shr	$\shift, %edx
	lea	\table(%rip), %rcx
77:	cmp	%eax, (%rcx,%rdx,8)
	je	99f
	cmpl	$0, (%rcx,%rdx,8)
	je	\bad
	add	$1, %edx
	and	$\mask, %edx
	jmp	77b
88:	add	%rcx, %rax
	jmp	\other
99:	mov	4(%rcx,%rdx,8), %eax
	lea	__bincfi_base(%rip), %rcx
	add	%rcx, %rax
.endm

# A JIT engine module's call or tail call into a zone of its engine (rt.c rt_dispatch: %rax =
# the zone address | bit 63). JIT code is native and returns with a plain `ret`, so the
# frame's return slot (at `slot`(%rsp), holding R, the top entry's) gets R', the top entry's
# twin, and the entry is popped: the JIT code's return lands where the return stack buffer
# predicted. 8(%rsp) := the zone address, where the site goes. Anything else on the shadow
# stack is a violation, `bad`. Clobbers %rax, %rcx, %rdx (the routine restores them).
.macro BINCFI_JIT slot, bad
	btr	$63, %rax
	mov	%rax, 8(%rsp)
	mov	%gs:BINCFI_SS_SSP, %rax
	mov	\slot(%rsp), %rcx		# R
	cmp	(%rax), %rcx
	jne	\bad
	mov	%gs:BINCFI_SS_TWIN, %rdx
	mov	(%rax,%rdx), %rcx		# R'
	add	$8, %rax
	mov	%rax, %gs:BINCFI_SS_SSP	# pop
	mov	%rcx, \slot(%rsp)
.endm

# A function-boundary routine (ret, plt, icall): 8(%rsp) := the translation of the target
# found in `table`; targets outside the module go to the dispatcher in `slot`. With `jit`
# (a JIT engine's module, for icall), the dispatcher may answer a zone of its engine (rt.c
# rt_dispatch): BINCFI_JIT, with the call's return slot at 16(%rsp).
.macro BINCFI_BOUNDARY name, kind, table, shift, mask, slot, jit=0
	.type	\name, @function
\name:
	.cfi_startproc
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%rdx, -24(%rsp)
	mov	8(%rsp), %rax
	BINCFI_LOOKUP \table, \shift, \mask, .Lbother\@, .Lbinside\@
.Lbfound\@:
	mov	%rax, 8(%rsp)
.Lbgo\@:
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	ret
.Lbother\@:
.if \jit
	BINCFI_OTHER __bincfi_link_jcall, .Lbbad\@
	bt	$63, %rax
	jnc	.Lbfound\@
	BINCFI_JIT 16, .Lbbad\@
	jmp	.Lbgo\@
.else
	BINCFI_OTHER \slot, .Lbbad\@
.endif
	jmp	.Lbfound\@
.Lbinside\@:
	BINCFI_INSIDE \slot, .Lbbad\@
	jmp	.Lbfound\@
.Lbbad\@:
	lea	\kind(%rip), %rdi
	jmp	.Lbincfi_report
	.cfi_endproc
.endm

# Returns: `call __bincfi_ret; nopl; ret [$n]` (8(%rsp) = R). The top entry must be R: it
# is popped, and the original `ret` pops its R'. Any other R is a violation (CET's #CP).
	.type	__bincfi_ret, @function
__bincfi_ret:
	.cfi_startproc
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%gs:BINCFI_SS_SSP, %rax
	mov	8(%rsp), %rcx			# R
	cmp	(%rax), %rcx
	jne	.Lbincfi_ss_bad
	mov	%gs:BINCFI_SS_TWIN, %rcx
	mov	(%rax,%rcx), %rcx		# R'
	mov	%rcx, 8(%rsp)			# the original ret pops R'
	add	$8, %rax
	mov	%rax, %gs:BINCFI_SS_SSP	# pop
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	ret
.Lbincfi_ss_bad:
	lea	.Lbincfi_kind_ss(%rip), %rdi
	jmp	.Lbincfi_report
	.cfi_endproc

# setcontext's and swapcontext's context return (`push RIP; ret`, analysis/anchors.py P5):
# the pending switch is made first (rt.c), then, as glibc's CET code does, a return that
# matches the top entry (a context swapcontext saved) is a return, and anything else a jump
# checked by the forward policy (glibc's `jmp *%r10`: a context getcontext or makecontext made).
	.type	__bincfi_ret_ctx, @function
__bincfi_ret_ctx:
	.cfi_startproc
	call	.Lbincfi_ss_ctx_commit
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%gs:BINCFI_SS_SSP, %rax
	mov	8(%rsp), %rcx
	cmp	(%rax), %rcx
	jne	1f
	mov	%gs:BINCFI_SS_TWIN, %rcx
	mov	(%rax,%rcx), %rcx
	mov	%rcx, 8(%rsp)
	add	$8, %rax
	mov	%rax, %gs:BINCFI_SS_SSP
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	ret
1:	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	jmp	__bincfi_ret_jump
	.cfi_endproc

# A `ret` that is a jump: to the value the same function pushed (`push REG; ret`), or
# libgcc's landing-pad `ret` (P9). The shadow stack is not involved; the target is checked as
# an unlabelled indirect jump's: the CALL table, then the RET table. 8(%rsp) := the translation.
	.type	__bincfi_ret_jump, @function
__bincfi_ret_jump:
	.cfi_startproc
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%rdx, -24(%rsp)
	mov	8(%rsp), %rax
	BINCFI_LOOKUP __bincfi_mtt_call, __bincfi_call_shift, __bincfi_call_mask, .Lrj_other, .Lrj_ret
.Lrj_found:
	mov	%rax, 8(%rsp)
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	ret
.Lrj_ret:
	mov	8(%rsp), %rax
	BINCFI_LOOKUP __bincfi_mtt_ret, __bincfi_ret_shift, __bincfi_ret_mask, .Lrj_bad, .Lrj_inside
	jmp	.Lrj_found
.Lrj_other:
	BINCFI_OTHER __bincfi_link_ijmp, .Lrj_bad
	jmp	.Lrj_found
.Lrj_inside:
	BINCFI_INSIDE __bincfi_link_ijmp, .Lrj_bad
	jmp	.Lrj_found
.Lrj_bad:
	lea	.Lbincfi_kind_retjmp(%rip), %rdi
	jmp	.Lbincfi_report
	.cfi_endproc

# A call stub's push (rewrite/emit.py _call_with_stub): entered by `call` from the stub,
# whose next instruction is `subq $(R'-R), (%rsp)` with a 32-bit immediate (48 81 2c 24
# imm32). (%rsp) = that instruction, 8(%rsp) = R'. SSP moves first: a signal frame pushed in
# between goes below the new entry.
	.type	__bincfi_ss_push, @function
__bincfi_ss_push:
	.cfi_startproc
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%rdx, -24(%rsp)
	mov	%gs:BINCFI_SS_SSP, %rax
	sub	$8, %rax
	mov	%rax, %gs:BINCFI_SS_SSP
	mov	8(%rsp), %rcx			# R'
	mov	%gs:BINCFI_SS_TWIN, %rdx
	mov	%rcx, (%rax,%rdx)
	mov	(%rsp), %rdx
	movslq	4(%rdx), %rdx			# the stub's subq immediate: R' - R, as subq extends it
	sub	%rdx, %rcx
	mov	%rcx, (%rax)			# R
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	ret
	.cfi_endproc

# P1: at every exit of glibc's setjmp (%rdi = the jmp_buf, never written by setjmp):
# jmp_buf+0x60 := SSP (glibc's CET code saves `rdssp` at +0x58, which ld.so's and static
# libc's longjmp act on without a CET check: docs/cases.md SS-4). The top entry is setjmp's own,
# as `rdssp` sees it inside setjmp; longjmp goes back to one entry above.
	.type	__bincfi_ss_setjmp, @function
__bincfi_ss_setjmp:
	.cfi_startproc
	mov	%rax, -8(%rsp)
	mov	%gs:BINCFI_SS_SSP, %rax
	mov	%rax, 0x60(%rdi)
	mov	-8(%rsp), %rax
	ret
	.cfi_endproc

# P2: at the entry of glibc's internal longjmp (%rdi = the jmp_buf): the pending switch,
# which its final jump commits (__bincfi_ss_commit). Signal frames save and restore it (rt.c).
	.type	__bincfi_ss_jmp, @function
__bincfi_ss_jmp:
	.cfi_startproc
	mov	%rax, -8(%rsp)
	lea	1(%rdi), %rax
	mov	%rax, %gs:BINCFI_SS_PEND
	mov	-8(%rsp), %rax
	ret
	.cfi_endproc

# P2: before glibc's longjmp's final jump: a pending longjmp goes to jmp_buf+0x60 + 8, the
# shadow stack pointer of setjmp's caller. Popping entries on the same stack is done here;
# anything else (another stack, through its restore token, or a saved value that is no shadow
# stack address, which changes nothing) in rt.c. Every P8 longjmp's entry records it,
# pthread cancellation's __longjmp_cancel included (docs/cases.md SS-5); a final jump with
# nothing pending changes nothing.
# The flags are dead (the target follows a call to setjmp); every register is preserved.
	.type	__bincfi_ss_commit, @function
__bincfi_ss_commit:
	.cfi_startproc
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%gs:BINCFI_SS_PEND, %rax
	mov	%eax, %ecx
	and	$3, %ecx
	cmp	$1, %ecx
	jne	1f				# not a longjmp
	mov	0x5f(%rax), %rax		# jmp_buf+0x60 (%rax = jmp_buf + 1)
	add	$8, %rax
	cmp	%gs:BINCFI_SS_SSP, %rax
	jb	2f
	cmp	%gs:BINCFI_SS_HI, %rax
	jae	2f
	movq	$0, %gs:BINCFI_SS_PEND
	mov	%rax, %gs:BINCFI_SS_SSP	# pop to it
1:	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	ret
2:	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	jmp	.Lbincfi_ss_commit_slow
	.cfi_endproc

# Hooks made in the loader's runtime (rt.c rt_ss_hook, through rt.s __bincfi_ss_entry, whose
# address the loader writes into the link page): the operation is pushed, every register and
# the flags are preserved. Called at a function's entry or exit, or right after libgcc moves
# %rsp to a landing pad's frame: memory below %rsp is dead there.
.macro BINCFI_SS_HOOK name, op
	.type	\name, @function
\name:
	.cfi_startproc
	pushq	$\op
	.cfi_adjust_cfa_offset 8
	jmp	*__bincfi_link_ss(%rip)
	.cfi_endproc
.endm
	BINCFI_SS_HOOK __bincfi_ss_getctx, 1		# P4: getcontext's entry
	BINCFI_SS_HOOK __bincfi_ss_setctx, 2		# P5: setcontext's entry
	BINCFI_SS_HOOK __bincfi_ss_swapctx, 3		# P5: swapcontext's entry
	BINCFI_SS_HOOK __bincfi_ss_mkctx, 4		# P6: makecontext's entry
	BINCFI_SS_HOOK __bincfi_ss_mkctx_exit, 5	# P6: makecontext's exits
	BINCFI_SS_HOOK __bincfi_ss_eh, 6		# P9: libgcc's eh_return exit
	BINCFI_SS_HOOK .Lbincfi_ss_commit_slow, 7	# P2: a longjmp __bincfi_ss_commit does not make
	BINCFI_SS_HOOK .Lbincfi_ss_ctx_commit, 8	# P5: before a context return

.if __bincfi_jit_engine
	BINCFI_SS_HOOK .Lbincfi_jit_zone, 9		# a JIT gate's slow check (%rdi = R, %rsi = engine)

# JIT code called one of its engine's allowed targets T (rewrite/jit.py): the entry over T's
# first bytes jumped to T's gate stub, `call __bincfi_jit_gate; nopl T; jmp T'`. 8(%rsp) = R, the
# caller's return address. R must lie in a zone of this module's engine (the per-thread cache,
# which rt.c fills on a miss, op 9) or in this module's translated code (a tail jump from a
# frame whose return slot holds R', rewrite/jit.py). The gate then pushes {R, R}, so T'
# returns to R through __bincfi_ret, and returns to the stub. It is a function's entry:
# the flags are dead; every register is preserved.
	.type	__bincfi_jit_gate, @function
__bincfi_jit_gate:
	.cfi_startproc
	push	%rax
	.cfi_adjust_cfa_offset 8
	push	%rcx
	.cfi_adjust_cfa_offset 8
	mov	24(%rsp), %rax			# R
	lea	__bincfi_seg(%rip), %rcx
	cmp	%rcx, %rax
	jb	1f
	lea	__bincfi_end(%rip), %rcx
	cmp	%rcx, %rax
	jb	3f
1:	cmp	%gs:BINCFI_SS_ZLO, %rax
	jb	2f
	cmp	%gs:BINCFI_SS_ZHI, %rax
	jae	2f
	cmpq	$__bincfi_jit_engine, %gs:BINCFI_SS_ZENG
	je	3f
2:	push	%rdi
	.cfi_adjust_cfa_offset 8
	push	%rsi
	.cfi_adjust_cfa_offset 8
	mov	%rax, %rdi
	mov	$__bincfi_jit_engine, %esi
	call	.Lbincfi_jit_zone
	pop	%rsi
	.cfi_adjust_cfa_offset -8
	pop	%rdi
	.cfi_adjust_cfa_offset -8
	cmp	%gs:BINCFI_SS_ZLO, %rax
	jb	4f
	cmp	%gs:BINCFI_SS_ZHI, %rax
	jae	4f
	cmpq	$__bincfi_jit_engine, %gs:BINCFI_SS_ZENG
	jne	4f
3:	mov	%gs:BINCFI_SS_SSP, %rcx
	sub	$8, %rcx
	mov	%rcx, %gs:BINCFI_SS_SSP	# SSP first, as __bincfi_ss_push
	mov	%rax, (%rcx)			# R
	add	%gs:BINCFI_SS_TWIN, %rcx
	mov	%rax, (%rcx)			# and R as its twin: T' returns to the caller
	pop	%rcx
	.cfi_adjust_cfa_offset -8
	pop	%rax
	.cfi_adjust_cfa_offset -8
	ret
4:	add	$16, %rsp			# (%rsp): the stub's nopl, naming T; 8(%rsp): R
	.cfi_adjust_cfa_offset -16
	lea	.Lbincfi_kind_jit(%rip), %rdi
	jmp	.Lbincfi_report
	.cfi_endproc
.endif

	BINCFI_BOUNDARY __bincfi_plt, .Lbincfi_kind_plt, __bincfi_mtt_call, __bincfi_call_shift, __bincfi_call_mask, __bincfi_link_call
	BINCFI_BOUNDARY __bincfi_icall, .Lbincfi_kind_icall, __bincfi_mtt_call, __bincfi_call_shift, __bincfi_call_mask, __bincfi_link_call, __bincfi_jit_engine

# An indirect-jump routine (the "jumps" protocol above), flags saved with lahf/seto. Looks
# the target up in the CALL table and, with `both` = 1, then in the RET table; targets
# outside the module go to the dispatcher in `slot`. `kind` names the policy in a violation
# report. With `jit` (a JIT engine's module, for tail calls), as BINCFI_BOUNDARY's: the
# tail-calling function's return slot is at F = 144(%rsp).
.macro BINCFI_JUMP name, kind, slot, both, jit=0
	.type	\name, @function
\name:
	.cfi_startproc
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%rdx, -24(%rsp)
	lahf					# SF ZF AF PF CF -> %ah
	seto	%al				# OF -> %al
	mov	%rax, -32(%rsp)
	mov	8(%rsp), %rax
.if \both
	BINCFI_LOOKUP __bincfi_mtt_call, __bincfi_call_shift, __bincfi_call_mask, .Ljother\@, .Ljret\@
.else
	BINCFI_LOOKUP __bincfi_mtt_call, __bincfi_call_shift, __bincfi_call_mask, .Ljother\@, .Ljinside\@
.endif
.Ljfound\@:					# %rax = translation: go there
	mov	%rax, 8(%rsp)
.Ljgo\@:
	mov	-32(%rsp), %rax
	add	$0x7f, %al			# OF := (%al == 1)
	sahf
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	.cfi_remember_state
	lea	8(%rsp), %rsp
	.cfi_def_cfa_offset 0			# the site's return address is at %rsp - 8
	ret	$128
	.cfi_restore_state
.if \both
.Ljret\@:					# not a CALL-class target: a return split into
	mov	8(%rsp), %rax			# pop and jmp, longjmp, a context switch
	BINCFI_LOOKUP __bincfi_mtt_ret, __bincfi_ret_shift, __bincfi_ret_mask, .Ljbad\@, .Ljinside\@
	jmp	.Ljfound\@
.endif
.Ljother\@:					# another module: the dispatcher's translation
.if \jit
	BINCFI_OTHER __bincfi_link_jcall, .Ljbad\@
	bt	$63, %rax
	jnc	.Ljfound\@
	BINCFI_JIT 144, .Ljbad\@
	jmp	.Ljgo\@
.else
	BINCFI_OTHER \slot, .Ljbad\@
.endif
	jmp	.Ljfound\@
.Ljinside\@:					# in a hole of this module's span (the vDSO)?
	BINCFI_INSIDE \slot, .Ljbad\@
	jmp	.Ljfound\@
.Ljbad\@:
	lea	\kind(%rip), %rdi
	jmp	.Lbincfi_report
	.cfi_endproc
.endm

	BINCFI_JUMP __bincfi_tail, .Lbincfi_kind_tail, __bincfi_link_call, 0, __bincfi_jit_engine
	BINCFI_JUMP __bincfi_jtab, .Lbincfi_kind_jtab, __bincfi_link_call, 0
	BINCFI_JUMP __bincfi_ij, .Lbincfi_kind_ij, __bincfi_link_ijmp, 1

# CFI violation: print "binCFI: CFI violation: <kind> at <site> to <target>" with raw
# system calls and abort (SIGABRT with the default action, as abort(3) does). %rdi = kind
# string; (%rsp) = the routine's return address (the site's nopl), 8(%rsp) = target. Never
# returns.
.Lbincfi_report:
	mov	(%rsp), %r13
	mov	8(%rsp), %r14
	mov	%rdi, %r12
	sub	$640, %rsp			# skip the red zone, then a buffer
	and	$-16, %rsp
	mov	%rsp, %rdi
	lea	.Lbincfi_msg_head(%rip), %rsi
	call	.Lbincfi_puts
	mov	%r12, %rsi
	call	.Lbincfi_puts
	lea	.Lbincfi_msg_at(%rip), %rsi
	call	.Lbincfi_puts
	mov	3(%r13), %esi			# the nopl's displacement
	lea	__bincfi_base(%rip), %rax
	add	%rax, %rsi
	call	.Lbincfi_puthex
	lea	.Lbincfi_msg_to(%rip), %rsi
	call	.Lbincfi_puts
	mov	%r14, %rsi
	call	.Lbincfi_puthex
	movb	$10, (%rdi)
	lea	1(%rdi), %rdx
	sub	%rsp, %rdx
	mov	%rsp, %rsi
	mov	$2, %edi
	mov	$1, %eax			# write(2, buf, len)
	syscall
	lea	256(%rsp), %rsi
	xor	%eax, %eax
	mov	%rax, (%rsi)
	mov	%rax, 8(%rsi)
	mov	%rax, 16(%rsi)
	mov	%rax, 24(%rsi)
	mov	$6, %edi
	xor	%edx, %edx
	mov	$8, %r10d
	mov	$13, %eax			# rt_sigaction(SIGABRT, {SIG_DFL}, NULL, 8)
	syscall
	movq	$0x20, 256(%rsp)
	lea	256(%rsp), %rsi
	mov	$1, %edi
	xor	%edx, %edx
	mov	$8, %r10d
	mov	$14, %eax			# rt_sigprocmask(SIG_UNBLOCK, {SIGABRT}, NULL, 8)
	syscall
	mov	$39, %eax			# getpid
	syscall
	mov	%eax, %r12d
	mov	$186, %eax			# gettid
	syscall
	mov	%eax, %esi
	mov	%r12d, %edi
	mov	$6, %edx
	mov	$234, %eax			# tgkill(pid, tid, SIGABRT)
	syscall
	mov	$134, %edi
	mov	$231, %eax			# exit_group(128 + SIGABRT), if the signal did not kill us
	syscall
	hlt

# A clone-family `syscall` (clone, vfork, clone3), inline at its site (rewrite/emit.py) or in
# __bincfi_syscall: __bincfi_clone_parent saves the parent's SSP, which the parent gets back
# afterwards (a vfork child shares the header and the shadow stack, and its own return from
# vfork moves SSP), and classifies the clone in the flags, which the child inherits. A thread
# starts with its parent's %gs base, so it must take no signal before it has a header of its
# own: for one, every signal is blocked first, and the parent unblocks after the system call
# (__bincfi_clone_unblock), the child once its header is in place (docs/cases.md SS-11). The
# child (%rax = 0) runs __bincfi_clone_child before anything else, below the red zone. %rcx,
# %r11 and the flags are free around a `syscall`. cfi128, cfi136, cfi0: unwind rows for when
# %rsp moves by 128 (around the calls), then 136 (the child's), then back (rewrite/emit.py at
# a site; __bincfi_syscall below).
.macro BINCFI_CLONE cfi128="", cfi136="", cfi0=""
	lea	-128(%rsp), %rsp
	\cfi128
	call	__bincfi_clone_parent
	lea	128(%rsp), %rsp
	\cfi0
	syscall
	mov	%rax, %rcx
	jrcxz	82f
	mov	%gs:BINCFI_SS_SAVED, %rcx	# the parent, or an error
	mov	%rcx, %gs:BINCFI_SS_SSP
	jnz	84f
	lea	-128(%rsp), %rsp		# ZF: a thread, signals blocked
	\cfi128
	call	__bincfi_clone_unblock
	lea	128(%rsp), %rsp
	\cfi0
	jmp	84f
82:	lea	-128(%rsp), %rsp		# the child. Nothing it reads may be in memory
	\cfi128
	pushfq					# its parent can change meanwhile (clone_args;
	\cfi136
	call	__bincfi_clone_child		# docs/cases.md SS-3)
	lea	136(%rsp), %rsp
	\cfi0
84:
.endm

# A hooked `syscall` instruction (rewrite/ldso.py), called 128 bytes below the site's stack
# pointer, with the system call's contract: number in %rax, arguments in %rdi, %rsi, %rdx,
# %r10, %r8, %r9; result in %rax; %rcx and %r11 clobbered. The loader's handler is in the
# link page; without the binCFI loader, the system call is made as it was.
	.type	__bincfi_syscall, @function
__bincfi_syscall:
	.cfi_startproc
	cmp	$56, %eax			# clone, vfork, clone3 with a number that is not
	je	3f				# a constant (syscall(SYS_clone, ...)): the child
	cmp	$58, %eax			# returns on the same stack, so it can come back
	je	3f				# through this routine
	cmp	$435, %eax
	je	3f
	mov	__bincfi_link_sys(%rip), %rcx
	test	%rcx, %rcx
	jz	1f
	jmp	*%rcx
1:	cmp	$15, %eax			# rt_sigreturn reads the signal frame at %rsp:
	jne	2f				# make it at the site's %rsp (it does not return)
	lea	136(%rsp), %rsp
2:	syscall
	ret
3:	BINCFI_CLONE ".cfi_remember_state; .cfi_adjust_cfa_offset 128", ".cfi_adjust_cfa_offset 8", ".cfi_restore_state"
	ret
	.cfi_endproc

# The parent's side of a clone-family system call (BINCFI_CLONE), 128 bytes below the site's
# stack pointer, with the system call's registers (%eax the number, as the kernel reads it).
# Saves SSP, and returns with the flags classifying the clone: CF a copy of the parent's
# memory (no CLONE_VM), ZF a thread (CLONE_VM without CLONE_VFORK) whose signals are blocked,
# SF one whose are not (no stack of its own to pass the mask on, or no binCFI loader), none a
# vfork child. For a thread every signal is blocked, as the kernel gives a CET thread its
# shadow stack before it runs: the old mask goes into the header (__bincfi_clone_unblock) and
# into the word right below the thread's first stack pointer, its own memory, where it finds
# it, and clone3's stack size into the word below that (rt.c rt_clone_child; docs/cases.md
# SS-3, SS-11, SS-13). Preserves every register.
	.type	__bincfi_clone_parent, @function
__bincfi_clone_parent:
	.cfi_startproc
	push	%rax
	.cfi_adjust_cfa_offset 8
	push	%rcx
	.cfi_adjust_cfa_offset 8
	push	%rdx
	.cfi_adjust_cfa_offset 8
	push	%rsi
	.cfi_adjust_cfa_offset 8
	push	%rdi
	.cfi_adjust_cfa_offset 8
	push	%r8
	.cfi_adjust_cfa_offset 8
	push	%r10
	.cfi_adjust_cfa_offset 8
	push	%r11
	.cfi_adjust_cfa_offset 8
	mov	%gs:BINCFI_SS_SSP, %rcx
	mov	%rcx, %gs:BINCFI_SS_SAVED
	xor	%r8d, %r8d			# the thread's first stack pointer
	cmp	$56, %eax
	jne	1f
	mov	%rdi, %rcx			# clone(flags, stack, ...)
	mov	%rsi, %r8
	jmp	3f
1:	cmp	$435, %eax
	jne	2f
	mov	(%rdi), %rcx			# clone3(struct clone_args *): flags
	mov	40(%rdi), %r8			# stack
	test	%r8, %r8
	jz	3f
	add	48(%rdi), %r8			# + stack_size
	jmp	3f
2:	mov	$0x4100, %ecx			# vfork: CLONE_VM | CLONE_VFORK
3:	and	$0x4100, %ecx
	cmp	$0x100, %ecx
	jne	5f				# CF a copy, neither a vfork child
	test	%r8, %r8
	jz	4f
	cmpq	$0, __bincfi_link_child(%rip)
	je	4f
	pushq	$-1				# every signal
	.cfi_adjust_cfa_offset 8
	mov	%rsp, %rsi
	push	%rsi				# the old mask's place
	.cfi_adjust_cfa_offset 8
	mov	%rsp, %rdx
	mov	$2, %edi			# SIG_SETMASK
	mov	$8, %r10d
	mov	$14, %eax			# rt_sigprocmask
	syscall
	pop	%rcx
	.cfi_adjust_cfa_offset -8
	add	$8, %rsp
	.cfi_adjust_cfa_offset -8
	mov	%rcx, %gs:BINCFI_SS_MASK
	mov	%rcx, -8(%r8)
	xor	%edx, %edx			# below the mask, the thread's stack size: clone3's,
	cmpl	$435, 56(%rsp)			#   else 0 (RLIMIT_STACK), as the kernel sizes a CET
	jne	6f				#   thread's shadow stack (docs/cases.md SS-13)
	mov	24(%rsp), %rdx			# the caller's struct clone_args
	mov	48(%rdx), %rdx			# stack_size
6:	mov	%rdx, -16(%r8)
	xor	%ecx, %ecx			# ZF
	jmp	5f
4:	or	$-1, %ecx			# SF
5:	pop	%r11
	.cfi_adjust_cfa_offset -8
	pop	%r10
	.cfi_adjust_cfa_offset -8
	pop	%r8
	.cfi_adjust_cfa_offset -8
	pop	%rdi
	.cfi_adjust_cfa_offset -8
	pop	%rsi
	.cfi_adjust_cfa_offset -8
	pop	%rdx
	.cfi_adjust_cfa_offset -8
	pop	%rcx
	.cfi_adjust_cfa_offset -8
	pop	%rax
	.cfi_adjust_cfa_offset -8
	ret
	.cfi_endproc

# The parent's side after creating a thread (BINCFI_CLONE, ZF), 128 bytes below the site's
# stack pointer: the signal mask __bincfi_clone_parent saved comes back. Preserves every
# register but the flags.
	.type	__bincfi_clone_unblock, @function
__bincfi_clone_unblock:
	.cfi_startproc
	push	%rax
	.cfi_adjust_cfa_offset 8
	push	%rcx
	.cfi_adjust_cfa_offset 8
	push	%rdx
	.cfi_adjust_cfa_offset 8
	push	%rsi
	.cfi_adjust_cfa_offset 8
	push	%rdi
	.cfi_adjust_cfa_offset 8
	push	%r10
	.cfi_adjust_cfa_offset 8
	push	%r11
	.cfi_adjust_cfa_offset 8
	pushq	%gs:BINCFI_SS_MASK
	.cfi_adjust_cfa_offset 8
	mov	%rsp, %rsi
	xor	%edx, %edx
	mov	$2, %edi			# SIG_SETMASK
	mov	$8, %r10d
	mov	$14, %eax			# rt_sigprocmask
	syscall
	add	$8, %rsp
	.cfi_adjust_cfa_offset -8
	pop	%r11
	.cfi_adjust_cfa_offset -8
	pop	%r10
	.cfi_adjust_cfa_offset -8
	pop	%rdi
	.cfi_adjust_cfa_offset -8
	pop	%rsi
	.cfi_adjust_cfa_offset -8
	pop	%rdx
	.cfi_adjust_cfa_offset -8
	pop	%rcx
	.cfi_adjust_cfa_offset -8
	pop	%rax
	.cfi_adjust_cfa_offset -8
	ret
	.cfi_endproc


# The child of a clone-family system call (%rax = 0; every other register as the kernel left
# it; 8(%rsp) = the flags __bincfi_clone_parent set, 144(%rsp) its first stack pointer): the
# loader's handler (link page) gives a thread its own shadow stack and its signal mask back,
# and a vfork child a copy of the top entry.
# Preserves every register and the flags.
	.type	__bincfi_clone_child, @function
__bincfi_clone_child:
	.cfi_startproc
	mov	__bincfi_link_child(%rip), %rcx
	test	%rcx, %rcx
	jz	1f
	jmp	*%rcx
1:	ret
	.cfi_endproc

# The module was not loaded by the binCFI loader (its link page is empty, and writable):
# say so once. Preserves every register but %rcx and flags.
.Lbincfi_wrong_loader:
	.cfi_startproc
	movb	$1, __bincfi_link_warned(%rip)
	push	%rax
	.cfi_adjust_cfa_offset 8
	push	%rdi
	.cfi_adjust_cfa_offset 8
	push	%rsi
	.cfi_adjust_cfa_offset 8
	push	%rdx
	.cfi_adjust_cfa_offset 8
	push	%r11
	.cfi_adjust_cfa_offset 8
	mov	$2, %edi
	lea	.Lbincfi_msg_loader(%rip), %rsi
	mov	$(.Lbincfi_msg_loader_end - .Lbincfi_msg_loader), %edx
	mov	$1, %eax			# write(2, msg, len)
	syscall
	pop	%r11
	.cfi_adjust_cfa_offset -8
	pop	%rdx
	.cfi_adjust_cfa_offset -8
	pop	%rsi
	.cfi_adjust_cfa_offset -8
	pop	%rdi
	.cfi_adjust_cfa_offset -8
	pop	%rax
	.cfi_adjust_cfa_offset -8
	ret
	.cfi_endproc

# Append the NUL-terminated string at %rsi to the buffer at %rdi (advances %rdi).
.Lbincfi_puts:
	movb	(%rsi), %al
	test	%al, %al
	jz	1f
	movb	%al, (%rdi)
	inc	%rsi
	inc	%rdi
	jmp	.Lbincfi_puts
1:	ret

# Append %rsi as 0x-prefixed hex without leading zeros (advances %rdi).
.Lbincfi_puthex:
	movw	$0x7830, (%rdi)
	add	$2, %rdi
	mov	$60, %ecx
	xor	%r8d, %r8d
1:	mov	%rsi, %rax
	shr	%cl, %rax
	and	$15, %eax
	or	%eax, %r8d
	test	%ecx, %ecx
	jz	2f
	test	%r8d, %r8d
	jz	3f
2:	lea	.Lbincfi_hex(%rip), %rdx
	movb	(%rdx,%rax), %al
	movb	%al, (%rdi)
	inc	%rdi
3:	sub	$4, %ecx
	jns	1b
	ret

.Lbincfi_hex:		.ascii	"0123456789abcdef"
.Lbincfi_msg_head:	.asciz	"binCFI: CFI violation: "
.Lbincfi_msg_at:	.asciz	" at "
.Lbincfi_msg_to:	.asciz	" to "
.Lbincfi_kind_ret:	.asciz	"ret"
.Lbincfi_kind_plt:	.asciz	"plt"
.Lbincfi_kind_icall:	.asciz	"icall"
.Lbincfi_kind_ij:	.asciz	"ijmp"
.Lbincfi_kind_tail:	.asciz	"tail call"
.Lbincfi_kind_jtab:	.asciz	"jump table"
.Lbincfi_kind_ss:	.asciz	"ret (return address changed; shadow stack)"
.Lbincfi_kind_retjmp:	.asciz	"ret (a jump: push; ret)"
.Lbincfi_kind_jit:	.asciz	"JIT call (return address outside its engine's JIT code)"
.Lbincfi_msg_loader:	.ascii	"binCFI: WARNING: not loaded by the binCFI loader: "
			.ascii	"control transfers to other modules are not checked\n"
.Lbincfi_msg_loader_end:
	.balign 16

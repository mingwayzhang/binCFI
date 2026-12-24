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
#            (__bincfi_ret_sw in functions that switch stacks: see the shadow stack below)
#   call     call .Lk_S; .Lr_S: ...   with the stub .Lk_S (rewrite/emit.py): in mode 1 it
#            pushes on the shadow stack (call __bincfi_ss_push), then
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
# The shadow stack (M5c; docs/design.md). The link page's byte __bincfi_link_mode is the
# process-wide return mode, written by the loader: 1, the shadow stack; 0, the table check
# alone (no binCFI loader, a %gs conflict, or the debug loader's BINCFI_DEBUG_RET=table).
# In mode 1 every thread has a ring at its %gs base: a header page (BINCFI_SS_* offsets)
# and then 16-byte entries {u64 R', u32 R'-R, u32 slot}, where slot is the low 32 bits of
# the address of the return-address slot. The header's `top` is the byte offset of the top
# entry from the first one, masked by `mask` (the ring wraps; the oldest entries are lost).
# A popped or discarded entry gets slot 0, which marks "nothing below is known": a ring
# whose entries all went never loops. A call stub pushes (after discarding entries at or
# below the new slot: frames that are gone); a return whose slot is the top entry's and
# whose R matches pops and goes to R' without a table lookup; an R that differs is a
# violation; a frame the ring does not track (a signal handler's return to the restorer)
# gets the table check. Returns in functions that switch stacks (setcontext, swapcontext,
# code without unwind information: analysis/targets.py switch_returns) call
# __bincfi_ret_sw, which is lenient: an R that differs is dropped and table-checked, and a
# return that matches no entry hides the whole ring under an empty entry (its entries may
# belong to another stack). __bincfi_ij also drops the entries below its F (longjmp,
# exception landing pads). Clone-family `syscall`s are inline (BINCFI_CLONE): a thread gets
# its own ring, a vfork child an empty entry over its parent's. Comparisons of slots are
# signed 32-bit differences: a thread's stack is far smaller than 2 GiB.
	.set	BINCFI_SS_TOP, 0
	.set	BINCFI_SS_MASK, 8
	.set	BINCFI_SS_SAVED, 16		# top saved by the parent around a clone (vfork)
	.set	BINCFI_SS_ENT, 4096		# entries: R' at +0, R'-R at +8, slot at +12
	.set	BINCFI_SS_DELTA, BINCFI_SS_ENT+8
	.set	BINCFI_SS_SLOT, BINCFI_SS_ENT+12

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

# A function-boundary routine (ret, plt, icall): 8(%rsp) := the translation of the target
# found in `table`; targets outside the module go to the dispatcher in `slot`.
.macro BINCFI_BOUNDARY name, kind, table, shift, mask, slot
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
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	ret
.Lbother\@:
	BINCFI_OTHER \slot, .Lbbad\@
	jmp	.Lbfound\@
.Lbinside\@:
	BINCFI_INSIDE \slot, .Lbbad\@
	jmp	.Lbfound\@
.Lbbad\@:
	lea	\kind(%rip), %rdi
	jmp	.Lbincfi_report
	.cfi_endproc
.endm

	BINCFI_BOUNDARY __bincfi_ret_table, .Lbincfi_kind_ret, __bincfi_mtt_ret, __bincfi_ret_shift, __bincfi_ret_mask, __bincfi_link_ret

# Returns: `call __bincfi_ret; nopl; ret` (8(%rsp) = R at slot p = %rsp+8). Mode 1 checks
# the ring first. `lenient` is for returns in functions that switch stacks (setcontext,
# swapcontext, coroutine switches) and in code without unwind information
# (analysis.targets.switch_returns): there a top entry at p with another R belongs to a frame
# the switch abandoned, so it is dropped and the table check decides.
.macro BINCFI_SS_RET name, lenient
	.type	\name, @function
\name:
	.cfi_startproc
	cmpb	$1, __bincfi_link_mode(%rip)
	jne	__bincfi_ret_table
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%rdx, -24(%rsp)
	mov	%gs:BINCFI_SS_TOP, %rax
	lea	8(%rsp), %rcx			# p
1:	mov	%gs:BINCFI_SS_SLOT(%rax), %edx
	sub	%ecx, %edx			# slot - p
	jne	3f
	mov	%gs:BINCFI_SS_ENT(%rax), %rdx	# R'
	mov	%gs:BINCFI_SS_DELTA(%rax), %ecx
	neg	%rcx
	add	%rdx, %rcx			# R' - (R' - R) = R
	cmp	%rcx, 8(%rsp)
	jne	5f
	mov	%rdx, 8(%rsp)			# the original ret pops R'
	movl	$0, %gs:BINCFI_SS_SLOT(%rax)	# pop
	sub	$16, %rax
	and	%gs:BINCFI_SS_MASK, %rax
	mov	%rax, %gs:BINCFI_SS_TOP
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	ret
3:	jg	6f				# slot above p: a frame the ring does not track
	cmpl	$0, %gs:BINCFI_SS_SLOT(%rax)
	je	6f				# nothing below is known
4:	movl	$0, %gs:BINCFI_SS_SLOT(%rax)	# below p: a frame that is gone (longjmp, a
	sub	$16, %rax			# callee that left by a jump): drop it
	and	%gs:BINCFI_SS_MASK, %rax
	mov	%rax, %gs:BINCFI_SS_TOP
	jmp	1b
5:
.if \lenient
	movl	$0, %gs:BINCFI_SS_SLOT(%rax)
	sub	$16, %rax
	and	%gs:BINCFI_SS_MASK, %rax
	mov	%rax, %gs:BINCFI_SS_TOP
.else
	lea	.Lbincfi_kind_ss(%rip), %rdi	# the return address was changed: a violation
	jmp	.Lbincfi_report
.endif
6:
.if \lenient
	cmpl	$0, %gs:BINCFI_SS_SLOT(%rax)	# a switch to a frame the ring does not track:
	je	7f				# hide every entry under an empty one. They may
	add	$16, %rax			# belong to another stack, or to a dead frame at
	and	%gs:BINCFI_SS_MASK, %rax	# the very slot of a frame no call made (a
	movl	$0, %gs:BINCFI_SS_SLOT(%rax)	# makecontext entry returning to
	mov	%rax, %gs:BINCFI_SS_TOP		# __start_context; docs/cases.md SS-2)
7:
.endif
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	jmp	__bincfi_ret_table
	.cfi_endproc
.endm

	BINCFI_SS_RET __bincfi_ret, 0
	BINCFI_SS_RET __bincfi_ret_sw, 1

# A call stub's push (rewrite/emit.py _call_with_stub): entered by
# `call` from the stub, whose next instruction is `subq $(R'-R), (%rsp)` with a 32-bit
# immediate (48 81 2c 24 imm32). (%rsp) = that instruction, 8(%rsp) = R', the new slot s =
# %rsp+8. First drops the entries at or below s (frames that are gone), then pushes.
	.type	__bincfi_ss_push, @function
__bincfi_ss_push:
	.cfi_startproc
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%rdx, -24(%rsp)
	lea	8(%rsp), %rcx			# s
	mov	%gs:BINCFI_SS_TOP, %rax
1:	mov	%gs:BINCFI_SS_SLOT(%rax), %edx
	sub	%ecx, %edx
	jg	2f				# a live frame above
	cmpl	$0, %gs:BINCFI_SS_SLOT(%rax)
	je	2f
	movl	$0, %gs:BINCFI_SS_SLOT(%rax)
	sub	$16, %rax
	and	%gs:BINCFI_SS_MASK, %rax
	jmp	1b
2:	add	$16, %rax			# top first, then the entry
	and	%gs:BINCFI_SS_MASK, %rax
	mov	%rax, %gs:BINCFI_SS_TOP
	mov	8(%rsp), %rdx
	mov	%rdx, %gs:BINCFI_SS_ENT(%rax)
	mov	(%rsp), %rdx
	mov	4(%rdx), %edx			# the stub's subq immediate: R' - R
	mov	%edx, %gs:BINCFI_SS_DELTA(%rax)
	mov	%ecx, %gs:BINCFI_SS_SLOT(%rax)
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	ret
	.cfi_endproc

	BINCFI_BOUNDARY __bincfi_plt, .Lbincfi_kind_plt, __bincfi_mtt_call, __bincfi_call_shift, __bincfi_call_mask, __bincfi_link_call
	BINCFI_BOUNDARY __bincfi_icall, .Lbincfi_kind_icall, __bincfi_mtt_call, __bincfi_call_shift, __bincfi_call_mask, __bincfi_link_call

# An indirect-jump routine (the "jumps" protocol above), flags saved with lahf/seto. Looks
# the target up in the CALL table and, with `both` = 1, then in the RET table; targets
# outside the module go to the dispatcher in `slot`. `kind` names the policy in a violation
# report.
.macro BINCFI_JUMP name, kind, slot, both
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
.if \both
	# An unlabelled jump may switch stacks (longjmp, an unwinder installing a landing pad's
	# context): the frames below its stack pointer F are gone. Their entries are dropped
	# now, so a frame the ring does not track (a signal frame placed over them) cannot meet
	# a stale entry at its slot later.
	cmpb	$1, __bincfi_link_mode(%rip)
	jne	72f
	lea	144(%rsp), %rcx			# F
	mov	%gs:BINCFI_SS_TOP, %rax
71:	mov	%gs:BINCFI_SS_SLOT(%rax), %edx
	test	%edx, %edx
	jz	72f
	sub	%ecx, %edx
	jge	72f				# at or above F: live
	movl	$0, %gs:BINCFI_SS_SLOT(%rax)
	sub	$16, %rax
	and	%gs:BINCFI_SS_MASK, %rax
	mov	%rax, %gs:BINCFI_SS_TOP
	jmp	71b
72:
.endif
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
	BINCFI_OTHER \slot, .Ljbad\@
	jmp	.Ljfound\@
.Ljinside\@:					# in a hole of this module's span (the vDSO)?
	BINCFI_INSIDE \slot, .Ljbad\@
	jmp	.Ljfound\@
.Ljbad\@:
	lea	\kind(%rip), %rdi
	jmp	.Lbincfi_report
	.cfi_endproc
.endm

	BINCFI_JUMP __bincfi_tail, .Lbincfi_kind_tail, __bincfi_link_call, 0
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
# __bincfi_syscall: in mode 1 the parent saves its ring's top and the number first, and
# restores the top afterwards (a vfork child shares the ring and the parent's memory); the
# child (%rax = 0) runs __bincfi_clone_child before anything else, below the red zone. %rcx,
# %r11 and the flags are free around a `syscall`. cfi128, cfi136, cfi0: unwind rows for the
# child's path, after %rsp moves by 128, then 136, then back (rewrite/emit.py at a site;
# __bincfi_syscall below).
.macro BINCFI_CLONE nr, cfi128="", cfi136="", cfi0=""
	cmpb	$1, __bincfi_link_mode(%rip)
	jne	83f
	mov	%gs:BINCFI_SS_TOP, %rcx
	mov	%rcx, %gs:BINCFI_SS_SAVED
.if \nr == 56
	mov	%rdi, %rcx			# clone's flags
.elseif \nr == 435
	mov	(%rdi), %rcx			# clone3's: clone_args.flags
.else
	mov	$0x4100, %ecx			# vfork: CLONE_VM | CLONE_VFORK
.endif
	and	$0x4100, %ecx
	cmp	$0x100, %ecx			# the child inherits these flags: CF a copy (no
	syscall					# CLONE_VM), ZF a thread, neither a vfork child
	mov	%rax, %rcx
	jrcxz	82f
	mov	%gs:BINCFI_SS_SAVED, %rcx	# the parent, or an error
	mov	%rcx, %gs:BINCFI_SS_TOP
	jmp	84f
82:	lea	-128(%rsp), %rsp		# the child. Nothing it reads may be in memory
	\cfi128
	pushfq					# its parent can change meanwhile (clone_args,
	\cfi136
	call	__bincfi_clone_child		# the parent's ring header; docs/cases.md SS-3)
	lea	136(%rsp), %rsp
	\cfi0
	jmp	84f
83:	syscall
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
	je	4f				# through this routine
	cmp	$435, %eax
	je	5f
	mov	__bincfi_link_sys(%rip), %rcx
	test	%rcx, %rcx
	jz	1f
	jmp	*%rcx
1:	cmp	$15, %eax			# rt_sigreturn reads the signal frame at %rsp:
	jne	2f				# make it at the site's %rsp (it does not return)
	lea	136(%rsp), %rsp
2:	syscall
	ret
3:	BINCFI_CLONE 56, ".cfi_remember_state; .cfi_adjust_cfa_offset 128", ".cfi_adjust_cfa_offset 8", ".cfi_restore_state"
	ret
4:	BINCFI_CLONE 58, ".cfi_remember_state; .cfi_adjust_cfa_offset 128", ".cfi_adjust_cfa_offset 8", ".cfi_restore_state"
	ret
5:	BINCFI_CLONE 435, ".cfi_remember_state; .cfi_adjust_cfa_offset 128", ".cfi_adjust_cfa_offset 8", ".cfi_restore_state"
	ret
	.cfi_endproc


# The child of a clone-family system call in mode 1 (%rax = 0; every other register as the
# kernel left it; 8(%rsp) = the flags BINCFI_CLONE set at the system call): the loader's handler (link page)
# gives a thread its own ring, and a vfork child an empty top over the shared ring.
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
.Lbincfi_msg_loader:	.ascii	"binCFI: WARNING: not loaded by the binCFI loader: "
			.ascii	"control transfers to other modules are not checked\n"
.Lbincfi_msg_loader_end:
	.balign 16

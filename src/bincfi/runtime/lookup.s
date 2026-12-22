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
# Calling protocol (format 5). Every routine is called from its site and returns there, so
# calls and returns pair and the return stack buffer predicts every return. The call is
# followed by a 7-byte `nopl <site>(%rax)` (0f 1f 80, then the original site's module offset)
# that a violation report reads. On entry, (%rsp) points at that nop and 8(%rsp) holds the
# original branch target. "F" is the stack pointer the original branch would have left at
# its target.
#
#   ret      call __bincfi_ret; nopl; ret [$n]                     F = rsp+16
#            8(%rsp) := the return address's translation, which the original `ret` pops
#   plt      pushq OP; call __bincfi_plt; nopl;                    F = rsp+16
#            lea 8(%rsp),%rsp; jmp *-8(%rsp)
#   icall    in the call's stub, after it has set the original return address:
#            pushq OP; call __bincfi_icall; nopl;                  F = rsp+8
#            lea 8(%rsp),%rsp; jmp *-8(%rsp)
#            8(%rsp) := the target's translation, which the site jumps to
#   jumps    lea -128(%rsp),%rsp; pushq OP; call __bincfi_{tail,jtab,ij}; nopl;   F = rsp+144
#            lea 136(%rsp),%rsp; <the original jmp>
#            a target in this module is only checked: the routine preserves every register
#            and the flags, and the original jump runs again and enters its target through
#            the target's overlay jmp (rewrite/overlay.py). Its operand is a register, or
#            memory the jump reads again (a jump table, a vtable).
#
# The jump routines end with `ret $128` to the translated target instead (which keeps the
# return stack buffer aligned but is mispredicted) for a target in another module, whose
# overlay this module cannot vouch for, and for every target in a module where some target
# has no overlay jmp (rewrite/rewriter.py checks): that module is assembled with
# __bincfi_jump_reexec = 0.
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

	.balign 16

# %rax = absolute target outside the module. Leaves the translated target in %rax (the
# target itself without a binCFI loader, after warning once), or jumps to `bad`.
.macro BINCFI_OTHER slot, bad
	mov	\slot(%rip), %rcx
	test	%rcx, %rcx
	jz	65f
	lea	-128(%rsp), %rsp
	call	*%rcx
	lea	128(%rsp), %rsp
	test	%rax, %rax
	jz	\bad
	jmp	66f
65:	cmpb	$0, __bincfi_link_warned(%rip)
	jne	66f
	lea	-128(%rsp), %rsp
	call	.Lbincfi_wrong_loader
	lea	128(%rsp), %rsp
66:
.endm

# %rax = absolute target. Leaves the absolute translated target in %rax, or jumps to
# `other` (target outside this module, %rax unchanged) or `bad` (target inside this module
# but not in the table). Clobbers %rcx, %rdx and flags.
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
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%rdx, -24(%rsp)
	mov	8(%rsp), %rax
	BINCFI_LOOKUP \table, \shift, \mask, .Lbother\@, .Lbbad\@
.Lbfound\@:
	mov	%rax, 8(%rsp)
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	ret
.Lbother\@:
	BINCFI_OTHER \slot, .Lbbad\@
	jmp	.Lbfound\@
.Lbbad\@:
	lea	\kind(%rip), %rdi
	jmp	.Lbincfi_report
.endm

	BINCFI_BOUNDARY __bincfi_ret, .Lbincfi_kind_ret, __bincfi_mtt_ret, __bincfi_ret_shift, __bincfi_ret_mask, __bincfi_link_ret
	BINCFI_BOUNDARY __bincfi_plt, .Lbincfi_kind_plt, __bincfi_mtt_call, __bincfi_call_shift, __bincfi_call_mask, __bincfi_link_call
	BINCFI_BOUNDARY __bincfi_icall, .Lbincfi_kind_icall, __bincfi_mtt_call, __bincfi_call_shift, __bincfi_call_mask, __bincfi_link_call

# An indirect-jump routine (the "jumps" protocol above), flags saved with lahf/seto. Looks
# the target up in the CALL table and, with `both` = 1, then in the RET table; targets
# outside the module go to the dispatcher in `slot`. `kind` names the policy in a violation
# report.
.macro BINCFI_JUMP name, kind, slot, both
	.type	\name, @function
\name:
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
	BINCFI_LOOKUP __bincfi_mtt_call, __bincfi_call_shift, __bincfi_call_mask, .Ljother\@, .Ljbad\@
.endif
.Ljfound\@:
.if __bincfi_jump_reexec
	mov	-32(%rsp), %rax
	add	$0x7f, %al			# OF := (%al == 1)
	sahf
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	ret					# the site runs the original jump again
.endif
.Ljfar\@:					# %rax = translation: jump there directly
	mov	%rax, 8(%rsp)
	mov	-32(%rsp), %rax
	add	$0x7f, %al
	sahf
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	lea	8(%rsp), %rsp
	ret	$128
.if \both
.Ljret\@:					# not a CALL-class target: a return split into
	mov	8(%rsp), %rax			# pop and jmp, longjmp, a context switch
	BINCFI_LOOKUP __bincfi_mtt_ret, __bincfi_ret_shift, __bincfi_ret_mask, .Ljbad\@, .Ljbad\@
	jmp	.Ljfound\@
.endif
.Ljother\@:					# another module, whose overlay this one cannot (RW-8)
	BINCFI_OTHER \slot, .Ljbad\@		# vouch for: always to the translation
	jmp	.Ljfar\@
.Ljbad\@:
	lea	\kind(%rip), %rdi
	jmp	.Lbincfi_report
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

# A hooked `syscall` instruction (rewrite/ldso.py), called 128 bytes below the site's stack
# pointer, with the system call's contract: number in %rax, arguments in %rdi, %rsi, %rdx,
# %r10, %r8, %r9; result in %rax; %rcx and %r11 clobbered. The loader's handler is in the
# link page; without the binCFI loader, the system call is made as it was.
	.type	__bincfi_syscall, @function
__bincfi_syscall:
	mov	__bincfi_link_sys(%rip), %rcx
	test	%rcx, %rcx
	jz	1f
	jmp	*%rcx
1:	syscall
	ret

# The module was not loaded by the binCFI loader (its link page is empty, and writable):
# say so once. Preserves every register but %rcx and flags.
.Lbincfi_wrong_loader:
	movb	$1, __bincfi_link_warned(%rip)
	push	%rax
	push	%rdi
	push	%rsi
	push	%rdx
	push	%r11
	mov	$2, %edi
	lea	.Lbincfi_msg_loader(%rip), %rsi
	mov	$(.Lbincfi_msg_loader_end - .Lbincfi_msg_loader), %edx
	mov	$1, %eax			# write(2, msg, len)
	syscall
	pop	%r11
	pop	%rdx
	pop	%rsi
	pop	%rdi
	pop	%rax
	ret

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
.Lbincfi_msg_loader:	.ascii	"binCFI: WARNING: not loaded by the binCFI loader: "
			.ascii	"control transfers to other modules are not checked\n"
.Lbincfi_msg_loader_end:
	.balign 16

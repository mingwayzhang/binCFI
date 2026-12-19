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
# Calling protocol. Every instrumented branch ends in `call __bincfi_<kind>` followed by
# `.long <original site offset>` (indirect calls add `.long <original return offset>`). The
# routines never return to that call; the pushed address only locates the .long data. On
# entry, (%rsp) is that address and 8(%rsp) the original branch target. "F" is the stack
# pointer the original branch would have left at its target.
#
#   ret      site: call __bincfi_ret                         F = rsp+16
#   plt      site: pushq OP; call __bincfi_plt               F = rsp+16
#   icall    site: pushq OP; call __bincfi_icall             F = rsp+8; (F) := original return
#   ijmp     site: lea -128(%rsp),%rsp; pushq OP; call __bincfi_ij   F = rsp+144
#
# ret, plt and icall are function-boundary transfers: memory below the stack pointer is dead
# there (the SysV red zone belongs to a leaf function, and a call or return ends it), and
# flags are not preserved across calls. They save scratch registers just below %rsp and
# finish with `jmp *-8(%rsp)` after restoring %rsp to F. An indirect jump can sit in a leaf
# function whose red zone [F-128, F) is live, and flags may be live too: the site moves
# below the red zone first, the routine saves the flags, and finishes with `ret $128`, which
# pops the translated target and restores %rsp to F in one instruction.
#
# Signal safety: the kernel builds a signal frame 128 bytes below the interrupted %rsp, so
# anything within 128 bytes below %rsp survives a signal. All scratch slots, and the
# translated target read by the final `jmp *-8(%rsp)`, are within that distance.
#
# Targets outside the module are other modules' business. In M2 they are let through; M3
# replaces .L*_other with a lookup in the global translation table kept by ld.so.

	.balign 16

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

	.type	__bincfi_ret, @function
__bincfi_ret:
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%rdx, -24(%rsp)
	mov	8(%rsp), %rax
	BINCFI_LOOKUP __bincfi_mtt_ret, __bincfi_ret_shift, __bincfi_ret_mask, .Lret_out, .Lret_bad
	mov	%rax, 8(%rsp)
.Lret_out:
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	lea	16(%rsp), %rsp
	jmp	*-8(%rsp)
.Lret_bad:
	lea	.Lbincfi_kind_ret(%rip), %rdi
	jmp	.Lbincfi_report

	.type	__bincfi_plt, @function
__bincfi_plt:
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%rdx, -24(%rsp)
	mov	8(%rsp), %rax
	BINCFI_LOOKUP __bincfi_mtt_call, __bincfi_call_shift, __bincfi_call_mask, .Lplt_out, .Lplt_bad
	mov	%rax, 8(%rsp)
.Lplt_out:
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	lea	16(%rsp), %rsp
	jmp	*-8(%rsp)
.Lplt_bad:
	lea	.Lbincfi_kind_plt(%rip), %rdi
	jmp	.Lbincfi_report

	.type	__bincfi_icall, @function
__bincfi_icall:
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%rdx, -24(%rsp)
	mov	8(%rsp), %rax
	mov	%rax, -32(%rsp)			# target, kept for the report
	mov	(%rsp), %rdx
	mov	4(%rdx), %edx			# original return offset
	lea	__bincfi_base(%rip), %rcx
	add	%rcx, %rdx
	mov	%rdx, 8(%rsp)			# transparent call: the original return address
	BINCFI_LOOKUP __bincfi_mtt_call, __bincfi_call_shift, __bincfi_call_mask, .Licall_out, .Licall_bad
.Licall_out:
	mov	%rax, (%rsp)
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	lea	8(%rsp), %rsp
	jmp	*-8(%rsp)
.Licall_bad:
	mov	-32(%rsp), %rax
	mov	%rax, 8(%rsp)
	lea	.Lbincfi_kind_icall(%rip), %rdi
	jmp	.Lbincfi_report

	.type	__bincfi_ij, @function
__bincfi_ij:
	mov	%rax, -8(%rsp)
	mov	%rcx, -16(%rsp)
	mov	%rdx, -24(%rsp)
	lahf					# SF ZF AF PF CF -> %ah
	seto	%al				# OF -> %al
	mov	%rax, -32(%rsp)
	mov	8(%rsp), %rax
	BINCFI_LOOKUP __bincfi_mtt_ret, __bincfi_ret_shift, __bincfi_ret_mask, .Lij_out, .Lij_bad
	mov	%rax, 8(%rsp)
.Lij_out:
	mov	-32(%rsp), %rax
	add	$0x7f, %al			# OF := (%al == 1)
	sahf
	mov	-8(%rsp), %rax
	mov	-16(%rsp), %rcx
	mov	-24(%rsp), %rdx
	lea	8(%rsp), %rsp
	ret	$128
.Lij_bad:
	lea	.Lbincfi_kind_ij(%rip), %rdi
	jmp	.Lbincfi_report

# CFI violation: print "binCFI: CFI violation: <kind> at <site> to <target>" with raw
# system calls and abort (SIGABRT with the default action, as abort(3) does). %rdi = kind
# string; (%rsp) = site record, 8(%rsp) = target. Never returns.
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
	mov	(%r13), %esi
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
	.balign 16

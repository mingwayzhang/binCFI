# SPDX-License-Identifier: 0BSD
# binCFI runtime inside the instrumented ld.so: assembly entry points (see rt.c).
#
# Pasted into ld.so's generated assembly after rt.c's compiled code. The module defines
# __bincfi_rt_entry (the translated original entry point) before this file.

	.balign 16

# ld.so's new entry point. The kernel starts the process here with the initial stack
# (argc, argv, envp, auxv) at %rsp and %rdx = 0; rt_init registers the modules the kernel
# mapped and fills their link pages, then ld.so's own entry point runs as before.
	.type	__bincfi_rt_start, @function
__bincfi_rt_start:
	mov	%rsp, %r12			# callee-saved: survive rt_init
	mov	%rdx, %rbx
	mov	%rsp, %rdi
	and	$-16, %rsp
	call	rt_init
	mov	%r12, %rsp
	mov	%rbx, %rdx
	xor	%ebx, %ebx			# the registers the kernel zeroed
	xor	%r12d, %r12d
	jmp	__bincfi_rt_entry

# Cross-module dispatchers, called from every rewritten module's lookup routines (through
# its link page) 128 bytes below their stack pointer. %rax = target in; translated target
# or 0 out. May clobber %rcx, %rdx and flags; everything else is preserved.
.macro BINCFI_DISPATCH name, cls
	.type	\name, @function
\name:
	push	%rsi
	push	%rdi
	push	%r8
	push	%r9
	push	%r10
	push	%r11
	push	%rbp
	mov	%rsp, %rbp
	and	$-16, %rsp
	mov	%rax, %rdi
	mov	$\cls, %esi
	call	rt_dispatch
	mov	%rbp, %rsp
	pop	%rbp
	pop	%r11
	pop	%r10
	pop	%r9
	pop	%r8
	pop	%rdi
	pop	%rsi
	ret
.endm
	BINCFI_DISPATCH __bincfi_dispatch_ret, 0
	BINCFI_DISPATCH __bincfi_dispatch_call, 1
	BINCFI_DISPATCH __bincfi_dispatch_ijmp, 2

# Replacements for ld.so's `syscall` instructions (openat, mmap, munmap, close), called
# 128 bytes below the site's stack pointer. Same contract as `syscall`: arguments in %rdi,
# %rsi, %rdx, %r10, %r8, %r9; result in %rax; %rcx and %r11 clobbered; all else preserved.
.macro BINCFI_SYSHOOK name, fn
	.type	\name, @function
\name:
	push	%rdi
	push	%rsi
	push	%rdx
	push	%r8
	push	%r9
	push	%r10
	push	%rbp
	mov	%rsp, %rbp
	and	$-16, %rsp
	mov	%r10, %rcx
	call	\fn
	mov	%rbp, %rsp
	pop	%rbp
	pop	%r10
	pop	%r9
	pop	%r8
	pop	%rdx
	pop	%rsi
	pop	%rdi
	ret
.endm
	BINCFI_SYSHOOK __bincfi_sys_openat, rt_openat
	BINCFI_SYSHOOK __bincfi_sys_mmap, rt_mmap
	BINCFI_SYSHOOK __bincfi_sys_munmap, rt_munmap
	BINCFI_SYSHOOK __bincfi_sys_close, rt_close

# Every module's hooked system calls (lookup.s __bincfi_syscall jumps here through the link
# page; ld.so's own execve calls its __bincfi_syscall too). The `syscall` contract, with the
# number in %rax: rt_syscall(nr, a1, a2, a3, a4, a5, a6).
	.type	__bincfi_sys_generic, @function
__bincfi_sys_generic:
	push	%rdi
	push	%rsi
	push	%rdx
	push	%r8
	push	%r9
	push	%r10
	push	%rbp
	mov	%rsp, %rbp
	and	$-16, %rsp
	sub	$8, %rsp
	push	%r9				# a6, on the stack
	mov	%r8, %r9
	mov	%r10, %r8
	mov	%rdx, %rcx
	mov	%rsi, %rdx
	mov	%rdi, %rsi
	mov	%rax, %rdi
	call	rt_syscall
	mov	%rbp, %rsp
	pop	%rbp
	pop	%r10
	pop	%r9
	pop	%r8
	pop	%rdx
	pop	%rsi
	pop	%rdi
	ret
	.balign 16

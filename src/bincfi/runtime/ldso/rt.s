# SPDX-License-Identifier: 0BSD
# binCFI runtime inside the instrumented ld.so: assembly entry points (see rt.c).
#
# Pasted into ld.so's generated assembly after rt.c's compiled code. The module defines
# __bincfi_rt_entry (the translated original entry point) before this file.

	.balign 16

# ld.so's new entry point. The kernel starts the process here with the initial stack
# (argc, argv, envp, auxv) at %rsp and %rdx = 0; rt_init registers the modules the kernel
# mapped and fills their link pages, then ld.so's own entry point runs as before, on the
# stack rt_init returns (the same, or above a `--argv0 A` it took off: docs/cases.md LDR-13).
	.type	__bincfi_rt_start, @function
__bincfi_rt_start:
	mov	%rdx, %rbx			# callee-saved: survives rt_init
	mov	%rsp, %rdi
	and	$-16, %rsp
	call	rt_init
	mov	%rax, %rsp
	mov	%rbx, %rdx
	xor	%ebx, %ebx			# the registers the kernel zeroed
	jmp	__bincfi_rt_entry

# Cross-module dispatchers, called from every rewritten module's lookup routines (through
# its link page) 128 bytes below their stack pointer. %rax = target in; translated target
# or 0 out. May clobber %rcx, %rdx and flags; everything else is preserved, except %r10 for
# a libffi closure, which gets the trampoline's address (rt.c ffi_target: rt_dispatch writes
# the saved %r10, at 16(%rbp)).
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
	lea	16(%rbp), %rdx			# the saved %r10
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

# vDSO trampolines (rt.c vdso_tramp): a call or jump from rewritten code to the vDSO's
# function i goes to trampoline i instead (16 bytes apart, rt.c NVDSO and VDSO_STRIDE). It
# calls the function with the arguments untouched; the function returns to the trampoline,
# which then returns to its caller like any rewritten function: through this module's
# __bincfi_ret (lookup.s), which pops the caller's shadow-stack entry or checks the return
# address in the RET table. So the vDSO never returns into original code, and its return
# pairs with the trampoline's call. The functions take their arguments in registers only;
# %rax and %r11 are free at a function's entry; __bincfi_ret preserves %rax and %rdx.
	.balign	16
__bincfi_vdso_tramp:
	.irp	i, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
	.balign	16				# each entry is at most 11 bytes
	mov	$\i, %r11d
	jmp	.Lbincfi_vdso_common
	.endr
.Lbincfi_vdso_common:				# %rsp = 8 mod 16, as at any function's entry
	lea	__bincfi_rt_state+16(%rip), %rax	# rt.c struct state.vdso_fn
	sub	$8, %rsp
	call	*(%rax,%r11,8)
	add	$8, %rsp			# (%rsp) = the caller's original return address
	call	__bincfi_ret
	.byte	0x0f, 0x1f, 0x80		# nopl: the site, for a violation report
	.long	.Lbincfi_vdso_common-__bincfi_base
	ret

# A clone-family child's first code in mode 1 (lookup.s __bincfi_clone_child jumps here
# through the link page): rt_clone_child gives a thread its own ring, or a vfork child an
# empty top. %rdi is the system call's first argument (clone's flags, clone3's arguments).
# Preserves every register and the flags.
	.type	__bincfi_child_init, @function
__bincfi_child_init:
	pushf
	push	%rax
	push	%rcx
	push	%rdx
	push	%rsi
	push	%rdi
	push	%r8
	push	%r9
	push	%r10
	push	%r11
	push	%rbp
	mov	%rsp, %rbp
	mov	96(%rsp), %rdi			# the flags the site pushed (lookup.s BINCFI_CLONE)
	and	$-16, %rsp
	call	rt_clone_child
	mov	%rbp, %rsp
	pop	%rbp
	pop	%r11
	pop	%r10
	pop	%r9
	pop	%r8
	pop	%rdi
	pop	%rsi
	pop	%rdx
	pop	%rcx
	pop	%rax
	popf
	ret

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
	cmp	$15, %eax
	je	.Lbincfi_sigreturn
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

# rt_sigreturn (15): the kernel reads the signal frame at %rsp, so the system call must be
# made with the site's %rsp (128 bytes of red zone and the return address above ours). The
# frame's RIP is translated first (rt.c rt_sigreturn_fix). rt_sigreturn restores every
# register from the frame and does not return; if the frame is bad, the kernel sends SIGSEGV.
.Lbincfi_sigreturn:
	lea	136(%rsp), %rsp			# the site's %rsp: the frame's ucontext
	mov	%rsp, %rbx
	mov	%rsp, %rdi
	and	$-16, %rsp
	call	rt_sigreturn_fix
	mov	%rbx, %rsp
	mov	$15, %eax
	syscall
	ud2
	.balign 16

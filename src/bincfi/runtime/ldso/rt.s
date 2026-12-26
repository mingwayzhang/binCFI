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
	.cfi_startproc
	.cfi_undefined rip			# the outermost frame
	mov	%rdx, %rbx			# callee-saved: survives rt_init
	mov	%rsp, %rdi
	and	$-16, %rsp
	call	rt_init
	mov	%rax, %rsp
	mov	%rbx, %rdx
	xor	%ebx, %ebx			# the registers the kernel zeroed
	jmp	__bincfi_rt_entry
	.cfi_endproc

# push and pop with their unwind rows: the slot of each saved register (an unwinder takes
# the caller's %rbp from there; docs/cases.md LDR-17), dropped at the pop, where the slot
# goes below %rsp and a signal frame may overwrite it
.macro BINCFI_PUSH regs:vararg
	.irp	r, \regs
	push	\r
	.cfi_adjust_cfa_offset 8
	.cfi_rel_offset \r, 0
	.endr
.endm
.macro BINCFI_POP regs:vararg
	.irp	r, \regs
	pop	\r
	.cfi_adjust_cfa_offset -8
	.cfi_restore \r
	.endr
.endm

# The handler the kernel enters for every handler of a rewritten module (rt.c
# sigaction_hook). rt_sig_enter shows a system call the generic hook makes as made at its site
# (docs/cases.md LDR-18), and returns the handler's translation, entered with the frame as the kernel built it (%rsp at
# the restorer's address, the handler's return address) and the registers as the kernel set
# them (%rdi, %rsi, %rdx; %rax = 0), and %r10 as a libffi closure's entry expects it.
	.type	__bincfi_sig_tramp, @function
__bincfi_sig_tramp:
	.cfi_startproc				# the return address is the restorer's (a signal frame)
	BINCFI_PUSH %rdi, %rsi, %rdx, %rbp
	mov	%rsp, %rbp
	.cfi_def_cfa_register rbp
	and	$-16, %rsp
	lea	40(%rbp), %rsi			# the frame's ucontext, above the restorer's address
	call	rt_sig_enter			# (%rdi = the signal)
	mov	%rax, %r11			# the handler's translation
	mov	%rdx, %r10			# a libffi closure's trampoline, else 0 (docs/cases.md LDR-21)
	mov	%rbp, %rsp
	.cfi_def_cfa_register rsp
	BINCFI_POP %rbp, %rdx, %rsi, %rdi
	xor	%eax, %eax
	jmp	*%r11
	.cfi_endproc


# Cross-module dispatchers, called from every rewritten module's lookup routines (through
# its link page) 128 bytes below their stack pointer. %rax = target in; translated target
# or 0 out. May clobber %rcx, %rdx and flags; everything else is preserved, except %r10 for
# a libffi closure, which gets the trampoline's address (rt.c ffi_target: rt_dispatch writes
# the saved %r10, at 16(%rbp)).
.macro BINCFI_DISPATCH name, cls
	.type	\name, @function
\name:
	.cfi_startproc
	BINCFI_PUSH %rsi, %rdi, %r8, %r9, %r10, %r11, %rbp
	mov	%rsp, %rbp
	.cfi_def_cfa_register rbp
	and	$-16, %rsp
	mov	%rax, %rdi
	mov	$\cls, %esi
	lea	16(%rbp), %rdx			# the saved %r10
	mov	56(%rbp), %rcx			# the calling routine's return address
	call	rt_dispatch
	mov	%rbp, %rsp
	.cfi_def_cfa_register rsp
	BINCFI_POP %rbp, %r11, %r10, %r9, %r8, %rdi, %rsi
	ret
	.cfi_endproc
.endm
	BINCFI_DISPATCH __bincfi_dispatch_ret, 0
	BINCFI_DISPATCH __bincfi_dispatch_call, 1
	BINCFI_DISPATCH __bincfi_dispatch_ijmp, 2
	BINCFI_DISPATCH __bincfi_dispatch_jcall, 3	# a JIT engine module's icall and tail (lookup.s)
	BINCFI_DISPATCH __bincfi_dispatch_jijmp, 4	# a JIT engine module's ijmp (runtime/jit.s)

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
	.cfi_startproc
	.irp	i, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
	.balign	16				# each entry is at most 11 bytes
	mov	$\i, %r11d
	jmp	.Lbincfi_vdso_common
	.endr
.Lbincfi_vdso_common:				# %rsp = 8 mod 16, as at any function's entry
	lea	__bincfi_rt_state+16(%rip), %rax	# rt.c struct state.vdso_fn
	sub	$8, %rsp
	.cfi_adjust_cfa_offset 8
	call	*(%rax,%r11,8)
	add	$8, %rsp			# (%rsp) = the caller's original return address
	.cfi_adjust_cfa_offset -8
	call	__bincfi_ret
	.byte	0x0f, 0x1f, 0x80		# nopl: the site, for a violation report
	.long	.Lbincfi_vdso_common-__bincfi_base
	ret
	.cfi_endproc

# A clone-family child's first code (lookup.s __bincfi_clone_child jumps here through the
# link page): rt_clone_child gives a thread its own shadow stack and its signal mask back, or
# a vfork child a copy of the top entry. Preserves every register and the flags.
	.type	__bincfi_child_init, @function
__bincfi_child_init:
	.cfi_startproc
	pushf
	.cfi_adjust_cfa_offset 8
	BINCFI_PUSH %rax, %rcx, %rdx, %rsi, %rdi, %r8, %r9, %r10, %r11, %rbp
	mov	%rsp, %rbp
	.cfi_def_cfa_register rbp
	mov	96(%rsp), %rdi			# the flags the site pushed (lookup.s BINCFI_CLONE)
	lea	224(%rsp), %rsi			# the word below the first stack pointer (a thread's mask,
						#   and below it its stack size)
	and	$-16, %rsp
	call	rt_clone_child
	mov	%rbp, %rsp
	.cfi_def_cfa_register rsp
	BINCFI_POP %rbp, %r11, %r10, %r9, %r8, %rdi, %rsi, %rdx, %rcx, %rax
	popf
	.cfi_adjust_cfa_offset -8
	ret
	.cfi_endproc

# The shadow stack's hooks (lookup.s BINCFI_SS_HOOK jumps here through the link page, with
# the operation pushed above its call's return address): rt_ss_hook(op, %rdi, %rsi, the
# site's %rsp). Preserves every register and the flags.
	.type	__bincfi_ss_entry, @function
__bincfi_ss_entry:
	.cfi_startproc
	.cfi_def_cfa_offset 16			# the operation, then the return address
	pushf
	.cfi_adjust_cfa_offset 8
	BINCFI_PUSH %rax, %rcx, %rdx, %rsi, %rdi, %r8, %r9, %r10, %r11, %rbp
	mov	%rsp, %rbp
	.cfi_def_cfa_register rbp
	mov	%rsi, %rdx
	mov	%rdi, %rsi
	mov	88(%rbp), %rdi			# the operation
	lea	104(%rbp), %rcx			# the site's %rsp
	and	$-16, %rsp
	call	rt_ss_hook
	mov	%rbp, %rsp
	.cfi_def_cfa_register rsp
	BINCFI_POP %rbp, %r11, %r10, %r9, %r8, %rdi, %rsi, %rdx, %rcx, %rax
	popf
	.cfi_adjust_cfa_offset -8
	lea	8(%rsp), %rsp			# the operation
	.cfi_adjust_cfa_offset -8
	ret
	.cfi_endproc

# Replacements for ld.so's `syscall` instructions (openat, mmap, munmap, close), called
# 128 bytes below the site's stack pointer. Same contract as `syscall`: arguments in %rdi,
# %rsi, %rdx, %r10, %r8, %r9; result in %rax; %rcx and %r11 clobbered; all else preserved.
.macro BINCFI_SYSHOOK name, fn
	.type	\name, @function
\name:
	.cfi_startproc
	BINCFI_PUSH %rdi, %rsi, %rdx, %r8, %r9, %r10, %rbp
	mov	%rsp, %rbp
	.cfi_def_cfa_register rbp
	and	$-16, %rsp
	mov	%r10, %rcx
	call	\fn
	mov	%rbp, %rsp
	.cfi_def_cfa_register rsp
	BINCFI_POP %rbp, %r10, %r9, %r8, %rdx, %rsi, %rdi
	ret
	.cfi_endproc
.endm
	BINCFI_SYSHOOK __bincfi_sys_openat, rt_openat
	BINCFI_SYSHOOK __bincfi_sys_mmap, rt_mmap
	BINCFI_SYSHOOK __bincfi_sys_munmap, rt_munmap
	BINCFI_SYSHOOK __bincfi_sys_close, rt_close

# Every module's hooked system calls (lookup.s __bincfi_syscall jumps here through the link
# page; ld.so's own execve calls its __bincfi_syscall too), with the `syscall` contract and
# the number in %rax. The system call itself is made here, at __bincfi_sys_plain, with the
# site's registers but %rsp, %rcx and the flags, below its red zone and return address: for a
# number rt_syscall does not handle (rt.c rt_followed; the sites whose number is not a
# constant, among them the one glibc 2.41 and later make every cancellable system call at),
# and for one it passes on unchanged (RT_PASS, -4096). A signal that interrupts it shows its
# handler the site's state (rt.c rt_sig_enter). rt_syscall(nr, a1, a2, a3, a4, a5, a6) makes
# the others. The kernel takes the number from %eax.
	.type	__bincfi_sys_generic, @function
__bincfi_sys_generic:
	.cfi_startproc
	cmp	$15, %eax
	je	.Lbincfi_sigreturn
	cmp	$384, %eax			# rt_followed's bits
	jae	__bincfi_sys_plain
	mov	%eax, %ecx
	bt	%rcx, rt_followed(%rip)
	jc	1f
	.type	__bincfi_sys_plain, @function
__bincfi_sys_plain:
	syscall
	ret
1:	BINCFI_PUSH %rax, %rdi, %rsi, %rdx, %r8, %r9, %r10, %rbp
	mov	%rsp, %rbp
	.cfi_def_cfa_register rbp
	and	$-16, %rsp
	pushq	64(%rbp)			# the site's return address (jit.c jit_requester)
	push	%r9				# a6, on the stack
	mov	%r8, %r9
	mov	%r10, %r8
	mov	%rdx, %rcx
	mov	%rsi, %rdx
	mov	%rdi, %rsi
	mov	%eax, %edi			# the number the kernel would see
	call	rt_syscall
	mov	%rbp, %rsp
	.cfi_def_cfa_register rsp
	BINCFI_POP %rbp, %r10, %r9, %r8, %rdx, %rsi, %rdi
	cmp	$-4096, %rax			# RT_PASS
	je	2f
	.cfi_remember_state
	lea	8(%rsp), %rsp			# the number
	.cfi_adjust_cfa_offset -8
	ret
	.cfi_restore_state
2:	pop	%rax
	.cfi_adjust_cfa_offset -8
	jmp	__bincfi_sys_plain
	.cfi_endproc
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

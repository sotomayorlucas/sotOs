/*
 * vmx.S -- entering a guest and coming back from it.
 *
 * vmx_launch(g) / vmx_resume(g) load the guest's general registers from *g and run VMLAUNCH / VMRESUME.  They RETURN to their
 * caller once the guest exits: vmx_exit_entry (the VMCS host RIP) saves the guest registers back into *g and returns 0.  If the
 * entry itself fails (CF or ZF set) they return 1 and the caller reads VM_INSTRUCTION_ERROR.
 * The stack at a VM exit is the one VMCS HOST_RSP names: the stack as it was when the entry wrote it, so the exit stub finds
 * *g's address where the entry pushed it, and the callee-saved registers under it.
 */
	.intel_syntax noprefix
	.text

.macro ENTER insn
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	push	rdi				/* *g: the exit stub finds it at [rsp] */
	mov	eax, 0x6C14			/* HOST_RSP */
	mov	rdx, rsp
	vmwrite	rax, rdx
	mov	rax, [rdi + 0]
	mov	rcx, [rdi + 8]
	mov	rdx, [rdi + 16]
	mov	rbx, [rdi + 24]
	mov	rbp, [rdi + 32]
	mov	rsi, [rdi + 40]
	mov	r8, [rdi + 56]
	mov	r9, [rdi + 64]
	mov	r10, [rdi + 72]
	mov	r11, [rdi + 80]
	mov	r12, [rdi + 88]
	mov	r13, [rdi + 96]
	mov	r14, [rdi + 104]
	mov	r15, [rdi + 112]
	mov	rdi, [rdi + 48]
	\insn
	pop	rdi				/* only reached when the entry failed */
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	mov	eax, 1
	ret
.endm

	.globl	vmx_launch
vmx_launch:
	ENTER	vmlaunch

	.globl	vmx_resume
vmx_resume:
	ENTER	vmresume

	.balign	16
	.globl	vmx_exit_entry
vmx_exit_entry:
	xchg	[rsp], rdi			/* rdi = *g, [rsp] = the guest's rdi */
	mov	[rdi + 0], rax
	mov	[rdi + 8], rcx
	mov	[rdi + 16], rdx
	mov	[rdi + 24], rbx
	mov	[rdi + 32], rbp
	mov	[rdi + 40], rsi
	mov	[rdi + 56], r8
	mov	[rdi + 64], r9
	mov	[rdi + 72], r10
	mov	[rdi + 80], r11
	mov	[rdi + 88], r12
	mov	[rdi + 96], r13
	mov	[rdi + 104], r14
	mov	[rdi + 112], r15
	pop	rax				/* the guest's rdi */
	mov	[rdi + 48], rax
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	xor	eax, eax
	ret

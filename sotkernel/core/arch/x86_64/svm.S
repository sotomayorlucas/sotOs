/*
 * svm.S -- entering a guest and coming back from it, on AMD.
 *
 * svm_run(g, vmcb_pa, host_pa).  VMRUN saves and restores only part of the host (rip, rsp, rax, the flags, CR0/3/4, EFER, the code and
 * stack segments); FS, GS, TR, LDTR, KernelGSBase, STAR/LSTAR/CSTAR/SFMASK and SYSENTER are VMSAVE/VMLOAD's, and the general
 * registers are nobody's.  So: VMSAVE the host's into host_pa, VMLOAD the guest's, load the guest's registers from *g, VMRUN; at the
 * exit rax is the guest VMCB's address again (the host's rax comes back), VMSAVE the guest, store its registers into *g, VMLOAD the
 * host.  Between the two VMLOADs the kernel's GS base is the guest's: the caller runs this with GIF clear, so not even an NMI lands
 * in that window.  The guest's rax and rsp are in the VMCB, not in *g.
 */
	.intel_syntax noprefix
	.text

	.globl	svm_run
svm_run:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	push	rdi				/* *g */
	push	rsi				/* the guest VMCB */
	push	rdx				/* the host save area */
	mov	rax, rdx
	vmsave	rax
	mov	rax, rsi
	vmload	rax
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
	vmrun	rax
	vmsave	rax				/* rax: the guest VMCB again */
	push	rdi				/* the guest's rdi; [rsp+8] host area, [rsp+16] guest VMCB, [rsp+24] *g */
	mov	rdi, [rsp + 24]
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
	pop	rax
	mov	[rdi + 48], rax
	pop	rax				/* the host save area */
	vmload	rax
	pop	rax				/* the guest VMCB */
	pop	rdi
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

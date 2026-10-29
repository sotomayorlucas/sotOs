/*
 * vmx_guest.S -- the guest vmx.c runs: a 64-bit program at guest-virtual 0x1000, with its stack at 0x2ff8.  It reports to the
 * host through VMCALL (eax = op): 1 = CPUID leaf 1 ecx (in ebx), 2 = CPUID leaf 0x40000000 eax (in ebx), 3 = the smallest
 * `rdtsc; cpuid; rdtsc` it measured (min in rbx, sum in r8, max in r9, over VMX_SAMPLES samples), 4 = done.  The third report
 * is made three times: the host changes how it hides the VM exit's cost between them.
 */
#include "vmx.h"
	.intel_syntax noprefix
	.text

	.globl	vmx_guest_start, vmx_guest_end
vmx_guest_start:
	mov	eax, 1
	xor	ecx, ecx
	cpuid
	mov	ebx, ecx
	mov	eax, 1
	vmcall

	mov	eax, 0x40000000
	xor	ecx, ecx
	cpuid
	mov	ebx, eax
	mov	eax, 2
	vmcall

	mov	r13d, 3				/* three measurements */
phase:
	mov	r15, -1				/* smallest so far */
	xor	r8d, r8d			/* sum */
	xor	r9d, r9d			/* largest */
	mov	r14d, VMX_SAMPLES
sample:
	lfence
	rdtsc
	shl	rdx, 32
	or	rax, rdx
	mov	r12, rax
	xor	eax, eax
	xor	ecx, ecx
	cpuid
	lfence
	rdtsc
	shl	rdx, 32
	or	rax, rdx
	sub	rax, r12
	add	r8, rax
	cmp	rax, r9
	cmova	r9, rax
	cmp	rax, r15
	cmovb	r15, rax
	dec	r14d
	jnz	sample
	mov	rbx, r15
	mov	eax, 3
	vmcall
	dec	r13d
	jnz	phase

	mov	eax, 4
	vmcall
	hlt
vmx_guest_end:

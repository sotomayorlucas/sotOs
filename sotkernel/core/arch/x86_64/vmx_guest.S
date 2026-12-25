/*
 * vmx_guest.S -- the guest vmx.c runs: a 64-bit program at guest-virtual 0x1000, with its stack at 0x2ff8.  It reports to the
 * host through VMCALL (eax = op): 1 = CPUID leaf 1 ecx (in ebx), 2 = CPUID leaf 0x40000000 eax (in ebx), (AMD only) 5 = CPUID 0x80000001 ecx, 3 = the smallest
 * `rdtsc; cpuid; rdtsc` it measured over VMX_SAMPLES samples, in two sets, because the host may treat every other sample differently
 * (min in rbx, sum in r8, max in r9 for samples 0, 2, 4...; r10, r11, rsi for samples 1, 3, 5...), 4 = done.  The third report
 * is made VMX_PHASES times: the host changes how it hides the VM exit's cost between them.
 */
#include "vmx.h"
#ifndef GUEST_SVM			/* svm_guest.S includes this file with GUEST_SVM: the same program, VMMCALL instead of VMCALL */
#define HCALL		vmcall
#define G_START		vmx_guest_start
#define G_END		vmx_guest_end
#endif
	.intel_syntax noprefix
	.text

	.globl	G_START, G_END
G_START:
	mov	eax, 1
	xor	ecx, ecx
	cpuid
	mov	ebx, ecx
	mov	eax, 1
	HCALL

	mov	eax, 0x40000000
	xor	ecx, ecx
	cpuid
	mov	ebx, eax
	mov	eax, 2
	HCALL
#ifdef GUEST_SVM
	mov	eax, 0x80000001			/* 5 = CPUID 0x80000001 ecx (in ebx): bit 2 is SVM */
	xor	ecx, ecx
	cpuid
	mov	ebx, ecx
	mov	eax, 5
	HCALL
#endif

	mov	r13d, VMX_PHASES		/* one measurement per phase */
phase:
	mov	r15, -1				/* smallest so far */
	xor	r8d, r8d			/* sum */
	xor	r9d, r9d			/* largest */
	mov	r10, -1				/* ...and the same three for the other half of the samples */
	xor	r11d, r11d
	xor	esi, esi
	mov	r14d, VMX_SAMPLES		/* even: the two sets end where they began */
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
	xchg	r15, r10			/* the next sample goes to the other set */
	xchg	r8, r11
	xchg	r9, rsi
	dec	r14d
	jnz	sample
	mov	rbx, r15
	mov	eax, 3
	HCALL
	dec	r13d
	jnz	phase

	mov	eax, 4
	HCALL
	hlt
G_END:

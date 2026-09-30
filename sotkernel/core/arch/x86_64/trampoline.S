/*
 * trampoline.S -- what an application processor runs after INIT-SIPI: 16-bit real mode -> 32-bit
 * protected -> 64-bit long mode, then a call to the entry point the BSP stored in tramp_entry.  It is
 * copied to physical 0x8000 (below 1 MiB, page aligned: the SIPI vector is 0x08) before the kernel
 * page tables replace the boot identity map, and it runs on the boot page tables (pml4, W+X, transient);
 * ap_entry() switches to the kernel's before touching anything else.
 *
 * The data block sits at FIXED offsets at the start of the blob so every address the code needs is an
 * assembler constant (the assembler rejects label differences inside a memory operand).
 */
	.intel_syntax noprefix
	.set	TRAMP, 0x8000
	.set	T_CR3, 0x10
	.set	T_STACK, 0x18
	.set	T_ENTRY, 0x20
	.set	T_GDT, 0x28			/* 4 descriptors = 32 bytes */
	.set	T_GDT_DESC, 0x48		/* limit (2) + base (4) */
	.set	T_CODE, 0x50

	.section .tramp_blob, "a", @progbits
	.globl	ap_tramp_start, ap_tramp_end, tramp_cr3, tramp_stack, tramp_entry
	.code16
ap_tramp_start:
	jmp	tramp_code			/* the data block is in the way */
	.org	T_CR3
tramp_cr3:	.quad	0
tramp_stack:	.quad	0
tramp_entry:	.quad	0
	.org	T_GDT
	.quad	0
	.quad	0x00CF9A000000FFFF		/* 0x08: 32-bit code, flat */
	.quad	0x00CF92000000FFFF		/* 0x10: data, flat */
	.quad	0x00209A0000000000		/* 0x18: 64-bit code */
	.org	T_GDT_DESC
	.word	31
	.long	TRAMP + T_GDT
	.org	T_CODE

tramp_code:
	cli
	cld
	mov	ax, cs
	mov	ds, ax
	lgdt	[T_GDT_DESC]
	mov	eax, cr0
	or	eax, 1				/* PE */
	mov	cr0, eax
	.byte	0x66, 0xEA			/* jmp far 0x08:tramp_prot (32-bit offset) */
	.long	tramp_prot - ap_tramp_start + TRAMP
	.word	0x08

	.code32
tramp_prot:
	mov	ax, 0x10
	mov	ds, ax
	mov	es, ax
	mov	ss, ax
	mov	eax, cr4
	or	eax, 0x20			/* PAE */
	mov	cr4, eax
	mov	eax, [TRAMP + T_CR3]
	mov	cr3, eax
	mov	ecx, 0xC0000080			/* IA32_EFER */
	rdmsr
	or	eax, 0x900			/* LME | NXE */
	wrmsr
	mov	eax, cr0
	or	eax, 0x80010001			/* PG | WP | PE */
	mov	cr0, eax
	.byte	0xEA				/* jmp far 0x18:tramp_long */
	.long	tramp_long - ap_tramp_start + TRAMP
	.word	0x18

	.code64
tramp_long:
	mov	ax, 0x10
	mov	ds, ax
	mov	es, ax
	mov	ss, ax
	xor	eax, eax
	mov	fs, ax
	mov	gs, ax
	mov	rsp, [rip + tramp_stack]	/* rip-relative: the copy at 0x8000 keeps the same layout */
	mov	rax, [rip + tramp_entry]
	xor	ebp, ebp
	call	rax
1:	hlt
	jmp	1b
ap_tramp_end:

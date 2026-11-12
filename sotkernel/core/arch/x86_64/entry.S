/*
 * entry.S -- boot entry.  QEMU (and Xen) start a PVH kernel in 32-bit protected mode with paging off
 * and %ebx pointing to a struct hvm_start_info.  We build an identity map of the first 4 GiB with
 * 2 MiB pages (kmain() replaces it with W^X mappings), enter long mode and call kmain(start_info).
 */
	.intel_syntax noprefix

	.set	PVH_NOTE_TYPE, 18		/* XEN_ELFNOTE_PHYS32_ENTRY */

	/* Multiboot2 header (GRUB, on UEFI or BIOS machines): the same 32-bit protected-mode entry as PVH, with eax = 0x36d76289 and
	 * ebx = the boot information.  It asks for a 32-bit framebuffer (optional) because real machines may have no serial port. */
	.set	MB2_MAGIC, 0xE85250D6
	.section .mb2hdr, "a", @progbits
	.balign 8
mb2_start:
	.long	MB2_MAGIC
	.long	0				/* i386 */
	.long	mb2_end - mb2_start
	.long	-(MB2_MAGIC + 0 + (mb2_end - mb2_start))
	.balign 8
	.short	3, 0				/* entry address */
	.long	12
	.long	_start_mb2
	.balign 8
	.short	6, 0				/* modules page aligned */
	.long	8
	.balign 8
	.short	5, 1				/* framebuffer, optional */
	.long	20
	.long	1024, 768, 32
	.balign 8
	.short	0, 0				/* end */
	.long	8
mb2_end:

	.section .note.Xen, "a", @note
	.balign 4
	.long	2f - 1f				/* namesz */
	.long	4f - 3f				/* descsz */
	.long	PVH_NOTE_TYPE
1:	.asciz	"Xen"
2:	.balign 4
3:	.long	_start32
4:	.balign 4

	.section .boot, "ax", @progbits
	.code32
	.globl	_start32
_start32:
	cli
	mov	dword ptr [boot_proto], 1	/* PVH: ebx = struct hvm_start_info */
	jmp	1f
	.globl	_start_mb2
_start_mb2:
	cli
	mov	dword ptr [boot_proto], 2	/* Multiboot2: ebx = boot information */
1:	mov	esi, ebx			/* keep the boot information pointer across the switch */
	mov	esp, offset boot_stack_top

	/* Boot tables: the first 4 GiB by 2 MiB pages, seen three ways -- identity (this code runs there), at PHYS_MAP (the direct
	 * map kmain uses from the start), and the first 2 GiB again at KVMA (where the kernel image is linked).
	 * pml4[0] and pml4[256] -> pdpt; pml4[511] -> pdpt_hi, whose entries 510 and 511 point at pd[0] and pd[1]. */
	mov	eax, offset pdpt
	or	eax, 0x3			/* present | writable */
	mov	[pml4], eax
	mov	[pml4 + 256 * 8], eax
	mov	eax, offset pdpt_hi
	or	eax, 0x3
	mov	[pml4 + 511 * 8], eax
	xor	ecx, ecx
1:	mov	eax, ecx
	shl	eax, 12				/* pd[i] is 4096 bytes */
	add	eax, offset pd
	or	eax, 0x3
	mov	[pdpt + ecx * 8], eax
	inc	ecx
	cmp	ecx, 4
	jb	1b
	mov	eax, offset pd
	or	eax, 0x3
	mov	[pdpt_hi + 510 * 8], eax
	mov	eax, offset pd + 4096
	or	eax, 0x3
	mov	[pdpt_hi + 511 * 8], eax
	xor	ecx, ecx			/* ecx = global 2 MiB page index, 0..2047 */
2:	mov	eax, ecx
	shl	eax, 21				/* physical address of the page */
	or	eax, 0x83			/* present | writable | page size */
	mov	[pd + ecx * 8], eax
	mov	dword ptr [pd + ecx * 8 + 4], 0
	inc	ecx
	cmp	ecx, 2048
	jb	2b

	mov	eax, cr4
	or	eax, 0x20			/* PAE */
	mov	cr4, eax
	mov	eax, offset pml4
	mov	cr3, eax
	mov	ecx, 0xC0000080			/* IA32_EFER */
	rdmsr
	or	eax, 0x900			/* LME | NXE */
	wrmsr
	lgdt	[gdt_desc]
	mov	eax, cr0
	or	eax, 0x80010001			/* PG | WP | PE */
	mov	cr0, eax
	ljmp	0x08, offset long_entry

	.code64
long_entry:
	mov	ax, 0x10
	mov	ds, ax
	mov	es, ax
	mov	ss, ax
	xor	eax, eax
	mov	fs, ax
	mov	gs, ax
	movabs	rax, offset long_high		/* up to the kernel's own addresses */
	jmp	rax

	.text
long_high:
	movabs	rsp, offset kboot_stack_top
	mov	edi, esi			/* System V: arg0 = hvm_start_info (physical, zero-extended) */
	xor	ebp, ebp
	call	kmain
3:	cli
	hlt
	jmp	3b

	.globl	call_on_stack
/* void call_on_stack(uint64_t stack_top, void (*fn)(uint64_t), uint64_t arg): switch stacks and never return */
call_on_stack:
	mov	rsp, rdi
	mov	rdi, rdx
	xor	ebp, ebp
	call	rsi
1:	cli
	hlt
	jmp	1b

	.section .boot_data, "aw", @progbits
	.balign 16
gdt:	.quad	0				/* null */
	.quad	0x00209A0000000000		/* 0x08: 64-bit code, DPL 0 */
	.quad	0x0000920000000000		/* 0x10: data, DPL 0 */
gdt_end:
gdt_desc:
	.word	gdt_end - gdt - 1
	.long	gdt

	.section .boot_bss, "aw", @nobits
	.balign 4096
	.globl	pml4
pml4:	.space	4096
pdpt:	.space	4096
pdpt_hi: .space	4096
pd:	.space	4096 * 4
	.balign 16
	.space	4096
boot_stack_top:

	.section .bss
	.balign 16
	.space	16384
kboot_stack_top:

	.section .boot_data, "aw", @progbits
	.balign 4
	.globl	boot_proto
boot_proto:
	.long	0

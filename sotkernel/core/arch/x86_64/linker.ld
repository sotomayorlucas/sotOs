/* Two halves.  The boot code, the boot page tables and the boot stack live at 1 MiB and run where they are loaded (paging is
 * off when they start).  Everything else is linked in the top 2 GiB (KVMA) and loaded right after them, so the CPU jumps up
 * once the tables exist.  Every high section starts on a page so paging gives each its own permissions (text R+X, rodata R,
 * data and bss R+W, never W+X). */
ENTRY(_start32)
KVMA = 0xFFFFFFFF80000000;
PHDRS { boot PT_LOAD FLAGS(7); text PT_LOAD FLAGS(5); rodata PT_LOAD FLAGS(4); data PT_LOAD FLAGS(6); note PT_NOTE; }
SECTIONS
{
	. = 1M;
	__boot_start = .;
	.mb2hdr : { *(.mb2hdr) } :boot
	.note.Xen : { *(.note.Xen) } :boot :note
	.boot : { *(.boot) } :boot
	.boot_data : { *(.boot_data) } :boot
	. = ALIGN(4096);
	.boot_bss : { *(.boot_bss) } :boot
	. = ALIGN(4096);
	__boot_end = .;
	. += KVMA;
	__text_start = .;
	.text : AT(ADDR(.text) - KVMA) { *(.text .text.*) } :text
	. = ALIGN(4096);
	__text_end = .;
	__rodata_start = .;
	.rodata : AT(ADDR(.rodata) - KVMA) { *(.rodata .rodata.*) *(.tramp_blob) } :rodata
	. = ALIGN(4096);
	__rodata_end = .;
	__data_start = .;
	.data : AT(ADDR(.data) - KVMA) { *(.data .data.*) } :data
	. = ALIGN(4096);
	__bss_start = .;
	.bss : AT(ADDR(.bss) - KVMA) { *(.bss .bss.*) *(COMMON) } :data
	. = ALIGN(4096);
	__data_end = .;
	__kernel_end = .;
	/DISCARD/ : { *(.comment) *(.eh_frame) *(.note.GNU-stack) }
}

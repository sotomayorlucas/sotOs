/* One image, identity mapped at 1 MiB.  Every section starts on a page so paging can give each its own
 * permissions (text R+X, rodata R, data and bss R+W, never W+X). */
ENTRY(_start32)
PHDRS { boot PT_LOAD FLAGS(5); text PT_LOAD FLAGS(5); rodata PT_LOAD FLAGS(4); data PT_LOAD FLAGS(6); note PT_NOTE; }
SECTIONS
{
	. = 1M;
	__boot_start = .;
	.note.Xen : { *(.note.Xen) } :boot :note
	.boot : { *(.boot) } :boot
	. = ALIGN(4096);
	__text_start = .;
	.text : { *(.text .text.*) } :text
	. = ALIGN(4096);
	__text_end = .;
	__rodata_start = .;
	.rodata : { *(.rodata .rodata.*) *(.tramp_blob) } :rodata
	. = ALIGN(4096);
	__rodata_end = .;
	__data_start = .;
	.boot_data : { *(.boot_data) } :data
	.data : { *(.data .data.*) } :data
	. = ALIGN(4096);
	__bss_start = .;
	.bss : { *(.bss .bss.*) *(COMMON) } :data
	. = ALIGN(4096);
	__data_end = .;
	__kernel_end = .;
	/DISCARD/ : { *(.comment) *(.eh_frame) *(.note.GNU-stack) }
}

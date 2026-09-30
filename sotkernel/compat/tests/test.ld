ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); rodata PT_LOAD FLAGS(4); data PT_LOAD FLAGS(6); tls PT_TLS; }
SECTIONS
{
	. = 0x400000;
	.text : { *(.text .text.*) } :text
	. = ALIGN(4096);
	.rodata : { *(.rodata .rodata.*) } :rodata
	. = ALIGN(4096);
	.tdata : { __tdata_start = .; *(.tdata .tdata.*) __tdata_end = .; } :data :tls
	.tbss : { *(.tbss .tbss.*) *(.tcommon) __tbss_end = .; } :data :tls
	.data : { *(.data .data.*) } :data
	.bss : { *(.bss .bss.*) *(COMMON) } :data
	/DISCARD/ : { *(.comment) *(.eh_frame) *(.note.*) }
}

/* ring0.ld -- 4 KiB ending at 1 MiB (and, as the monitor maps it, at 4 GiB): code from 0xFF000, the reset vector in the last 16 bytes */
OUTPUT_FORMAT(binary)
SECTIONS
{
	. = 0xFF000;
	.text : { *(.text) }
	. = 0xFFFF0;
	.reset : { *(.reset) }
	start16_rm = start16 - 0xF0000;		/* what real mode calls them: offsets in segment F000 */
	gdt_ptr_rm = gdt_ptr - 0xF0000;
	/DISCARD/ : { *(.note*) *(.comment) *(.eh_frame) }
}

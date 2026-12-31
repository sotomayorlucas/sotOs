/* Proceso Linux estático (aarch64 o riscv64), cargado en 0x400000 como hace el enlazador de Linux.
 * Las secciones .srodata, .sdata y .sbss son los datos "chicos" que GCC separa en RISC-V; en
 * aarch64 no existen. No se define __global_pointer$: sin él el enlazador no relaja accesos a
 * través de gp, y el arranque (arch/riscv64/crt0.S) no tiene que inicializarlo. */
ENTRY(_start)
PHDRS
{
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}
SECTIONS
{
    . = 0x400000 + SIZEOF_HEADERS;
    .text   : { *(.text .text.*) } :text
    .rodata : { *(.rodata .rodata.*) *(.srodata .srodata.*) } :text
    . = ALIGN(0x10000);
    .data   : { *(.data .data.*) *(.sdata .sdata.*) } :data
    .bss    : { *(.sbss .sbss.*) *(.bss .bss.*) *(COMMON) } :data
    _end = .;
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}

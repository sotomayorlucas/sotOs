/* Proceso Linux estático (aarch64 o riscv64) escrito en C++ (dnp3/dnp3_outstation.cpp). Igual que
 * link.ld, más la lista de constructores estáticos, que el programa corre al entrar a
 * main (dnp3/cxx_support.cpp): el arranque de la libc mínima no sabe de C++. */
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
    .init_array : {
        __init_array_start = .;
        KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*)))
        KEEP(*(.init_array))
        __init_array_end = .;
    } :data
    .data   : { *(.data .data.*) *(.sdata .sdata.*) } :data
    .bss    : { *(.sbss .sbss.*) *(.bss .bss.*) *(COMMON) } :data
    _end = .;
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}

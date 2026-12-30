/* SPDX-License-Identifier: MIT */
/* El contenedor .cvm1 del contrato de pedidos, embebido para comic-vm. */
    .section .rodata
    .global request_cvm1
    .global request_cvm1_end
    .balign 16
request_cvm1:
    .incbin CVM1_PATH
request_cvm1_end:

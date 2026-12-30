/* SPDX-License-Identifier: MIT */
/* La imagen ELF del programa invitado, embebida en el servidor de ABI.
 * TODO(clementina): tomarla de sotFS en vez de fijarla en el build. */
    .section .rodata
    .global guest_image
    .global guest_image_end
    .balign 16
guest_image:
    .incbin GUEST_IMAGE_PATH
guest_image_end:

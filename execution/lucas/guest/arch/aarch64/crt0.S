/* SPDX-License-Identifier: MIT
 * Punto de entrada de un proceso Linux aarch64 estático.
 * Al entrar, sp apunta a: argc, argv[0..argc-1], NULL, envp..., NULL, auxv.
 */
    .text
    .global _start
_start:
    mov     x29, #0
    mov     x30, #0
    mov     x0, sp              /* puntero a argc */
    and     sp, x0, #-16
    bl      linux_start
    brk     #1                  /* linux_start no vuelve */

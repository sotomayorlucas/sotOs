/* SPDX-License-Identifier: MIT
 * Punto de entrada de un proceso Linux riscv64 estático.
 * Al entrar, sp apunta a: argc, argv[0..argc-1], NULL, envp..., NULL, auxv.
 * No se inicializa gp: el programa se enlaza sin relajación por gp (link.ld no
 * define __global_pointer$), así que ningún acceso depende de él.
 */
    .text
    .global _start
_start:
    li      fp, 0
    li      ra, 0
    mv      a0, sp              /* puntero a argc */
    andi    sp, sp, -16
    call    linux_start
    ebreak                      /* linux_start no vuelve */

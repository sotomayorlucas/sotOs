/* SPDX-License-Identifier: MIT
 * Llamadas al sistema de Linux para aarch64, crudas.
 *
 * Es la ABI de Linux y nada más: número en x8, argumentos en x0..x5, `svc #0`,
 * resultado en x0 (negativo = -errno). Este archivo no sabe nada de seL4: el
 * binario que lo usa corre igual sobre un kernel Linux (o `qemu-aarch64`) que
 * dentro de un sotBox, donde cada `svc` termina en LucAs.
 */
#pragma once

#define SYS_ioctl        29
#define SYS_ftruncate    46
#define SYS_close        57
#define SYS_read         63
#define SYS_write        64
#define SYS_pselect6     72
#define SYS_ppoll        73
#define SYS_exit_group   94
#define SYS_nanosleep   101
#define SYS_socket      198
#define SYS_bind        200
#define SYS_listen      201
#define SYS_accept      202
#define SYS_connect     203
#define SYS_sendto      206
#define SYS_recvfrom    207
#define SYS_setsockopt  208
#define SYS_shutdown    210
#define SYS_sendmsg     211
#define SYS_recvmsg     212
#define SYS_brk         214
#define SYS_munmap      215
#define SYS_mmap        222
#define SYS_memfd_create 279

static inline long linux_syscall(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
{
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}

/* SPDX-License-Identifier: MIT
 * Llamadas al sistema de Linux, crudas.
 *
 * Es la ABI de Linux y nada más. Los números son los de la tabla genérica
 * (include/uapi/asm-generic/unistd.h), que comparten aarch64 y riscv64; cómo se
 * hace la llamada (en qué registros va cada cosa y con qué instrucción) está en
 * arch/<arquitectura>/linux_syscall_arch.h. Este archivo no sabe nada de seL4: el
 * binario que lo usa corre igual sobre un kernel Linux (o la emulación de usuario
 * de QEMU) que dentro de un sotBox, donde cada llamada termina en LucAs.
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

#include "linux_syscall_arch.h"    /* linux_syscall(): una por arquitectura */

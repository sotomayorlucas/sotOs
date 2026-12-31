/* SPDX-License-Identifier: MIT
 * linux_abi.h · la parte de la ABI de Linux que LucAs v0.1 entiende.
 *
 * Los números son los de include/uapi/asm-generic/unistd.h, la tabla que usan
 * tanto aarch64 como riscv64: este archivo vale para las dos. La lista es
 * deliberadamente corta: es lo que usa el corte vertical. Toda otra llamada
 * devuelve -ENOSYS y queda contada en `slot 0 status`. Las que el servidor
 * atiende son las de la tabla `lucas_syscalls` de lucas.c (17); un número
 * definido acá y ausente de esa tabla no se atiende.
 */
#pragma once

enum {
    LINUX_SYS_ioctl = 29,
    LINUX_SYS_close = 57,
    LINUX_SYS_read = 63,
    LINUX_SYS_write = 64,
    LINUX_SYS_pselect6 = 72,
    LINUX_SYS_exit = 93,
    LINUX_SYS_exit_group = 94,
    LINUX_SYS_nanosleep = 101,
    LINUX_SYS_socket = 198,
    LINUX_SYS_bind = 200,
    LINUX_SYS_listen = 201,
    LINUX_SYS_accept = 202,
    LINUX_SYS_sendto = 206,
    LINUX_SYS_recvfrom = 207,
    LINUX_SYS_setsockopt = 208,
    LINUX_SYS_shutdown = 210,
    LINUX_SYS_brk = 214,
    LINUX_SYS_accept4 = 242,
};

enum {
    LINUX_EBADF = 9,
    LINUX_EAGAIN = 11,
    LINUX_EFAULT = 14,
    LINUX_EINVAL = 22,
    LINUX_EMFILE = 24,
    LINUX_ENOTTY = 25,
    LINUX_EPIPE = 32,
    LINUX_ENOSYS = 38,
    LINUX_ENOTSOCK = 88,
    LINUX_EAFNOSUPPORT = 97,
};

#define LINUX_AF_INET 2
#define LINUX_SOCK_STREAM 1
#define LINUX_MSG_DONTWAIT 0x40

#define LINUX_AT_NULL 0
#define LINUX_AT_PAGESZ 6
#define LINUX_AT_RANDOM 25

/* SPDX-License-Identifier: MIT
 * linux_abi.h · la parte de la ABI de Linux/aarch64 que LucAs v0.1 entiende.
 *
 * Los números son los de include/uapi/asm-generic/unistd.h. La lista es
 * deliberadamente corta: lo que usa el corte vertical y, desde v0.2, lo que
 * usa un cliente Wayland (socket Unix con descriptores, memfd, mmap, ppoll).
 * Toda otra llamada devuelve -ENOSYS y queda contada en `slot N status`.
 */
#pragma once
#include <stdint.h>

enum {
    LINUX_SYS_fcntl = 25,
    LINUX_SYS_ioctl = 29,
    LINUX_SYS_ftruncate = 46,
    LINUX_SYS_close = 57,
    LINUX_SYS_read = 63,
    LINUX_SYS_write = 64,
    LINUX_SYS_pselect6 = 72,
    LINUX_SYS_ppoll = 73,
    LINUX_SYS_exit = 93,
    LINUX_SYS_exit_group = 94,
    LINUX_SYS_nanosleep = 101,
    LINUX_SYS_socket = 198,
    LINUX_SYS_bind = 200,
    LINUX_SYS_listen = 201,
    LINUX_SYS_accept = 202,
    LINUX_SYS_connect = 203,
    LINUX_SYS_sendto = 206,
    LINUX_SYS_recvfrom = 207,
    LINUX_SYS_setsockopt = 208,
    LINUX_SYS_shutdown = 210,
    LINUX_SYS_sendmsg = 211,
    LINUX_SYS_recvmsg = 212,
    LINUX_SYS_brk = 214,
    LINUX_SYS_munmap = 215,
    LINUX_SYS_mmap = 222,
    LINUX_SYS_accept4 = 242,
    LINUX_SYS_memfd_create = 279,
};

enum {
    LINUX_ENOENT = 2,
    LINUX_EBADF = 9,
    LINUX_EAGAIN = 11,
    LINUX_ENOMEM = 12,
    LINUX_EFAULT = 14,
    LINUX_EINVAL = 22,
    LINUX_EMFILE = 24,
    LINUX_ENOTTY = 25,
    LINUX_EPIPE = 32,
    LINUX_ENOSYS = 38,
    LINUX_ENOTSOCK = 88,
    LINUX_EAFNOSUPPORT = 97,
    LINUX_EISCONN = 106,
    LINUX_ECONNREFUSED = 111,
};

#define LINUX_AF_UNIX 1
#define LINUX_AF_INET 2
#define LINUX_SOCK_STREAM 1
#define LINUX_MSG_DONTWAIT 0x40
#define LINUX_MSG_CTRUNC 0x8
#define LINUX_SOL_SOCKET 1
#define LINUX_SCM_RIGHTS 1
#define LINUX_POLLIN 0x1
#define LINUX_POLLOUT 0x4
#define LINUX_POLLHUP 0x10
#define LINUX_POLLNVAL 0x20
#define LINUX_MAP_SHARED 0x01
#define LINUX_MAP_PRIVATE 0x02
#define LINUX_MAP_FIXED 0x10
#define LINUX_MAP_ANONYMOUS 0x20
#define LINUX_F_GETFD 1
#define LINUX_F_SETFL 4

/* Estructuras de la ABI de aarch64 que el servidor lee y escribe en la memoria
 * del invitado. Los tamaños y offsets son los del núcleo, no los de una libc. */
typedef struct linux_iovec {
    uint64_t base;
    uint64_t len;
} linux_iovec_t;

typedef struct linux_msghdr {
    uint64_t name;
    uint32_t namelen;
    uint32_t _pad0;
    uint64_t iov;
    uint64_t iovlen;
    uint64_t control;
    uint64_t controllen;
    int32_t flags;
    uint32_t _pad1;
} linux_msghdr_t;

typedef struct linux_cmsghdr {
    uint64_t len;               /* incluye este encabezado */
    int32_t level;
    int32_t type;
} linux_cmsghdr_t;

typedef struct linux_pollfd {
    int32_t fd;
    int16_t events;
    int16_t revents;
} linux_pollfd_t;

typedef struct linux_sockaddr_un {
    uint16_t family;
    char path[108];
} linux_sockaddr_un_t;

#define LINUX_AT_NULL 0
#define LINUX_AT_PAGESZ 6
#define LINUX_AT_RANDOM 25

#define AARCH64_SVC_0 0xd4000001u   /* la instrucción `svc #0` */

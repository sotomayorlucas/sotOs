/* SPDX-License-Identifier: MIT
 * linux_extra.h · lo que la libc mínima agrega para un cliente Wayland.
 *
 * mlibc.h viene de MercuriOS sin cambios y declara solo lo que nombra
 * libmodbus. Un cliente Wayland necesita además un socket Unix con paso de
 * descriptores, memoria compartida y poll: son llamadas al sistema de Linux
 * reales (linux_libc.c), con las estructuras y constantes de la ABI de Linux
 * para aarch64. No es una libc general.
 */
#ifndef LINUX_EXTRA_H
#define LINUX_EXTRA_H
#include <stdbool.h>
#include <mlibc.h>

struct iovec {
    void *iov_base;
    size_t iov_len;
};

struct msghdr {
    void *msg_name;
    socklen_t msg_namelen;
    struct iovec *msg_iov;
    size_t msg_iovlen;
    void *msg_control;
    size_t msg_controllen;
    int msg_flags;
};

struct cmsghdr {
    size_t cmsg_len;
    int cmsg_level;
    int cmsg_type;
};

struct sockaddr_un {
    sa_family_t sun_family;
    char sun_path[108];
};

struct pollfd {
    int fd;
    short events;
    short revents;
};

#define AF_UNIX 1
#define SOCK_CLOEXEC 02000000
#define SCM_RIGHTS 1
#define MSG_CTRUNC 8
#define MSG_CMSG_CLOEXEC 0x40000000
#define POLLIN 1
#define POLLOUT 4
#define POLLERR 8
#define POLLHUP 16
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_FAILED ((void *)-1)
#define MFD_CLOEXEC 1

#define CMSG_ALIGN(n) (((n) + sizeof(size_t) - 1) & ~(sizeof(size_t) - 1))
#define CMSG_LEN(n) (CMSG_ALIGN(sizeof(struct cmsghdr)) + (n))
#define CMSG_SPACE(n) (CMSG_ALIGN(sizeof(struct cmsghdr)) + CMSG_ALIGN(n))
#define CMSG_DATA(c) ((unsigned char *)(c) + CMSG_ALIGN(sizeof(struct cmsghdr)))

ssize_t sendmsg(int s, const struct msghdr *msg, int flags);
ssize_t recvmsg(int s, struct msghdr *msg, int flags);
int poll(struct pollfd *fds, unsigned long n, int timeout_ms);
int memfd_create(const char *name, unsigned flags);
int ftruncate(int fd, long length);
void *mmap(void *addr, size_t len, int prot, int flags, int fd, long offset);
int munmap(void *addr, size_t len);
char *getenv(const char *name);
int strcmp(const char *a, const char *b);
char *strstr(const char *haystack, const char *needle);
void exit(int code) __attribute__((noreturn));
#endif

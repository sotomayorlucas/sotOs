/* Cabecera unica del shim de C de las tareas de U-Mode que enlazan libmodbus (MercuriOS v0.5).
 * Declara solo lo que modbus.c, modbus-tcp.c y modbus-data.c de libmodbus 3.1.10 nombran. No es
 * una libc: las funciones estan en libc.c, y casi todas las de red son stubs que fallan con ENOSYS.
 * Las cabeceras estandar (<stdio.h>, <sys/socket.h>, ...) de este directorio solo incluyen esta. */
#ifndef MLIBC_H
#define MLIBC_H
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

/* Clementina v0.4: un programa en C++ (dnp3/dnp3_outstation.cpp) usa estas mismas cabeceras. */
#ifdef __cplusplus
extern "C" {
#endif

typedef long ssize_t;
typedef long time_t;
typedef long suseconds_t;
typedef unsigned int socklen_t;
typedef unsigned short sa_family_t;
typedef unsigned short in_port_t;
typedef unsigned int in_addr_t;

/* errno: los valores son los de Linux/RISC-V, para que una huella de errno se pueda comparar con la del host */
extern int errno;
#define EINTR 4
#define EIO 5
#define EBADF 9
#define EAGAIN 11
#define ENOMEM 12
#define EINVAL 22
#define EPIPE 32
#define ENOSYS 38
#define EMSGSIZE 90
#define ENOPROTOOPT 92
#define ENOTSUP 95
#define ECONNRESET 104
#define ETIMEDOUT 110
#define ECONNREFUSED 111
#define EINPROGRESS 115

/* stdio: libmodbus solo escribe diagnosticos; aca no van a ningun lado */
typedef struct mlibc_file FILE;
extern FILE *stderr;
extern FILE *stdout;
int printf(const char *fmt, ...);
int fprintf(FILE *f, const char *fmt, ...);
int vfprintf(FILE *f, const char *fmt, va_list ap);
int snprintf(char *dst, size_t cap, const char *fmt, ...);
int puts(const char *s);
int putchar(int c);
void perror(const char *s);

/* stdlib y string */
void *malloc(size_t n);
void free(void *p);
char *strdup(const char *s);
void *memcpy(void *d, const void *s, size_t n);
void *memmove(void *d, const void *s, size_t n);
void *memset(void *d, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
char *strcpy(char *d, const char *s);
char *strncpy(char *d, const char *s, size_t n);
char *strerror(int e);
void mlibc_abort(void) __attribute__((noreturn));
void abort(void) __attribute__((noreturn));
#define assert(x) ((x) ? (void) 0 : mlibc_abort())

/* tiempo y select */
struct timeval { time_t tv_sec; suseconds_t tv_usec; };
struct timespec { time_t tv_sec; long tv_nsec; };
int nanosleep(const struct timespec *req, struct timespec *rem);
typedef struct { unsigned long bits[2]; } fd_set;
#define FD_ZERO(s) ((s)->bits[0] = (s)->bits[1] = 0)
#define FD_SET(fd, s) ((s)->bits[((fd) >> 6) & 1] |= 1UL << ((fd) & 63))
#define FD_ISSET(fd, s) (((s)->bits[((fd) >> 6) & 1] >> ((fd) & 63)) & 1)
int select(int n, fd_set *r, fd_set *w, fd_set *e, struct timeval *tv);

/* sockets */
struct sockaddr { sa_family_t sa_family; char sa_data[14]; };
struct in_addr { in_addr_t s_addr; };
struct sockaddr_in { sa_family_t sin_family; in_port_t sin_port; struct in_addr sin_addr; unsigned char sin_zero[8]; };
struct in6_addr { unsigned char s6_addr[16]; };
struct sockaddr_in6 { sa_family_t sin6_family; in_port_t sin6_port; uint32_t sin6_flowinfo; struct in6_addr sin6_addr; uint32_t sin6_scope_id; };
struct sockaddr_storage { sa_family_t ss_family; char pad[126]; };
struct addrinfo { int ai_flags, ai_family, ai_socktype, ai_protocol; socklen_t ai_addrlen; struct sockaddr *ai_addr; char *ai_canonname; struct addrinfo *ai_next; };
#define AF_UNSPEC 0
#define AF_INET 2
#define AF_INET6 10
#define PF_INET AF_INET
#define SOCK_STREAM 1
#define SOL_SOCKET 1
#define SO_REUSEADDR 2
#define SO_ERROR 4
#define IPPROTO_IP 0
#define IPPROTO_TCP 6
#define IP_TOS 1
#define IPTOS_LOWDELAY 0x10
#define TCP_NODELAY 1
#define INADDR_ANY ((in_addr_t) 0)
#define INET_ADDRSTRLEN 16
#define INET6_ADDRSTRLEN 46
#define AI_PASSIVE 1
#define MSG_DONTWAIT 0x40
#define MSG_NOSIGNAL 0x4000
#define SHUT_RDWR 2
#define htons(x) __builtin_bswap16((uint16_t) (x))
#define ntohs(x) __builtin_bswap16((uint16_t) (x))
#define htonl(x) __builtin_bswap32((uint32_t) (x))
#define ntohl(x) __builtin_bswap32((uint32_t) (x))
int socket(int d, int t, int p);
int connect(int s, const struct sockaddr *a, socklen_t n);
int bind(int s, const struct sockaddr *a, socklen_t n);
int listen(int s, int b);
int accept(int s, struct sockaddr *a, socklen_t *n);
int setsockopt(int s, int l, int o, const void *v, socklen_t n);
int getsockopt(int s, int l, int o, void *v, socklen_t *n);
int shutdown(int s, int how);
int close(int fd);
ssize_t send(int s, const void *b, size_t n, int flags);
ssize_t recv(int s, void *b, size_t n, int flags);
int inet_pton(int af, const char *src, void *dst);
const char *inet_ntop(int af, const void *src, char *dst, socklen_t n);
int getaddrinfo(const char *node, const char *svc, const struct addrinfo *hints, struct addrinfo **res);
void freeaddrinfo(struct addrinfo *r);
const char *gai_strerror(int e);
#ifdef __cplusplus
}
#endif
#endif

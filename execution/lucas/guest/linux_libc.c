/* SPDX-License-Identifier: MIT
 * libc mínima sobre la ABI de Linux, para enlazar libmodbus sin modificar.
 *
 * Reemplaza al shim de MercuriOS v0.5 (kernel/user/c/libc.c). Aquel simulaba el
 * socket con un buffer que llenaba la IPC del kernel; este hace llamadas al
 * sistema de Linux de verdad, así que el mismo binario corre en Linux y en un
 * sotBox. Las cabeceras de include/ son las de MercuriOS: declaran solo lo que
 * libmodbus 3.1.10 nombra. En v0.4 mlibc.h ganó guardas `extern "C"` y cuatro
 * declaraciones (snprintf, strcpy, strncpy, abort) para el invitado DNP3, que es
 * C++ (dnp3/README.md); lo demás no cambió.
 *
 * No es una libc general. Lo que no está acá, no está.
 */
#include <mlibc.h>
#include <linux_extra.h>
#include "linux_syscall.h"

int errno;

static struct mlibc_file { int fd; } file_err = { 2 }, file_out = { 1 };
FILE *stderr = &file_err;
FILE *stdout = &file_out;

/* Convierte el resultado crudo de Linux (-errno) a la convención de C. */
static long check(long r)
{
    if (r < 0 && r > -4096) {
        errno = (int)-r;
        return -1;
    }
    return r;
}

/* ------------------------------------------------------------------ */
/* Memoria y cadenas                                                   */
/* ------------------------------------------------------------------ */

void *memcpy(void *dst, const void *src, size_t n)
{
    unsigned char *d = dst;
    const unsigned char *s = src;
    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

void *memmove(void *dst, const void *src, size_t n)
{
    unsigned char *d = dst;
    const unsigned char *s = src;
    if (d < s) {
        while (n--) {
            *d++ = *s++;
        }
    } else {
        while (n--) {
            d[n] = s[n];
        }
    }
    return dst;
}

void *memset(void *dst, int c, size_t n)
{
    unsigned char *d = dst;
    while (n--) {
        *d++ = (unsigned char)c;
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n)
{
    const unsigned char *x = a, *y = b;
    for (; n--; x++, y++) {
        if (*x != *y) return *x - *y;
    }
    return 0;
}

size_t strlen(const char *s)
{
    size_t n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

char *strerror(int e)
{
    (void)e;
    return "error";
}

/* Asignador que solo avanza, sobre brk. free() no devuelve nada: un servidor
 * Modbus reserva su mapa una vez y vive para siempre. */
static char *heap_end;

void *malloc(size_t n)
{
    if (!heap_end) {
        heap_end = (char *)linux_syscall(SYS_brk, 0, 0, 0, 0, 0, 0);
    }
    n = (n + 15) & ~(size_t)15;
    char *block = heap_end;
    char *want = heap_end + n;
    char *got = (char *)linux_syscall(SYS_brk, (long)want, 0, 0, 0, 0, 0);
    if (got != want) {
        errno = ENOMEM;
        return NULL;
    }
    heap_end = want;
    return block;
}

void free(void *p)
{
    (void)p;
}

char *strcpy(char *dst, const char *src)
{
    memcpy(dst, src, strlen(src) + 1);
    return dst;
}

char *strncpy(char *dst, const char *src, size_t n)
{
    size_t i = 0;
    for (; i < n && src[i]; i++) {
        dst[i] = src[i];
    }
    for (; i < n; i++) {
        dst[i] = 0;
    }
    return dst;
}

char *strdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *d = malloc(n);
    if (d) memcpy(d, s, n);
    return d;
}

void mlibc_abort(void)
{
    linux_syscall(SYS_exit_group, 134, 0, 0, 0, 0, 0);
    for (;;) {
    }
}

void abort(void)
{
    mlibc_abort();
}

/* ------------------------------------------------------------------ */
/* Salida con formato: %s %c %d %u %x %X %p, ancho y relleno con ceros  */
/* ------------------------------------------------------------------ */

struct outbuf {
    char text[256];
    size_t len;
};

static void out_char(struct outbuf *o, char c)
{
    if (o->len < sizeof o->text) {
        o->text[o->len++] = c;
    }
}

static void out_number(struct outbuf *o, unsigned long v, unsigned base, int upper, int width, char pad)
{
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[24];
    int n = 0;
    do {
        tmp[n++] = digits[v % base];
        v /= base;
    } while (v);
    for (int i = n; i < width; i++) {
        out_char(o, pad);
    }
    while (n) {
        out_char(o, tmp[--n]);
    }
}

static void format(struct outbuf *o, const char *fmt, va_list ap)
{
    for (; *fmt; fmt++) {
        if (*fmt != '%') {
            out_char(o, *fmt);
            continue;
        }
        fmt++;
        char pad = ' ';
        int width = 0, is_long = 0;
        if (*fmt == '0') {
            pad = '0';
            fmt++;
        }
        while (*fmt >= '0' && *fmt <= '9') {
            width = width * 10 + (*fmt++ - '0');
        }
        while (*fmt == 'l' || *fmt == 'z') {
            is_long = 1;
            fmt++;
        }
        switch (*fmt) {
        case 's': {
            const char *s = va_arg(ap, const char *);
            for (s = s ? s : "(null)"; *s; s++) {
                out_char(o, *s);
            }
            break;
        }
        case 'c':
            out_char(o, (char)va_arg(ap, int));
            break;
        case 'd': {
            long v = is_long ? va_arg(ap, long) : va_arg(ap, int);
            if (v < 0) {
                out_char(o, '-');
                v = -v;
            }
            out_number(o, (unsigned long)v, 10, 0, width, pad);
            break;
        }
        case 'u':
            out_number(o, is_long ? va_arg(ap, unsigned long) : va_arg(ap, unsigned), 10, 0, width, pad);
            break;
        case 'x':
        case 'X':
            out_number(o, is_long ? va_arg(ap, unsigned long) : va_arg(ap, unsigned), 16, *fmt == 'X', width, pad);
            break;
        case 'p':
            out_number(o, (unsigned long)va_arg(ap, void *), 16, 0, 0, ' ');
            break;
        case '%':
            out_char(o, '%');
            break;
        default:
            out_char(o, '?');
        }
    }
}

int vfprintf(FILE *f, const char *fmt, va_list ap)
{
    struct outbuf o = { .len = 0 };
    format(&o, fmt, ap);
    linux_syscall(SYS_write, f->fd, (long)o.text, (long)o.len, 0, 0, 0);
    return (int)o.len;
}

int fprintf(FILE *f, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vfprintf(f, fmt, ap);
    va_end(ap);
    return n;
}

int printf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vfprintf(stdout, fmt, ap);
    va_end(ap);
    return n;
}

/* Formatea en `dst` y siempre termina la cadena; lo que no entra se corta. Devuelve
 * lo que quedó escrito (no lo que habría hecho falta, como la de C99). */
int snprintf(char *dst, size_t cap, const char *fmt, ...)
{
    struct outbuf o = { .len = 0 };
    va_list ap;
    va_start(ap, fmt);
    format(&o, fmt, ap);
    va_end(ap);
    if (cap == 0) return 0;
    size_t n = o.len < cap - 1 ? o.len : cap - 1;
    memcpy(dst, o.text, n);
    dst[n] = 0;
    return (int)n;
}

int puts(const char *s)
{
    return printf("%s\n", s);
}

int putchar(int c)
{
    char ch = (char)c;
    linux_syscall(SYS_write, 1, (long)&ch, 1, 0, 0, 0);
    return c;
}

void perror(const char *s)
{
    fprintf(stderr, "%s: errno %d\n", s, errno);
}

/* ------------------------------------------------------------------ */
/* Tiempo, select y sockets: una llamada al sistema cada una            */
/* ------------------------------------------------------------------ */

int nanosleep(const struct timespec *req, struct timespec *rem)
{
    return (int)check(linux_syscall(SYS_nanosleep, (long)req, (long)rem, 0, 0, 0, 0));
}

int select(int n, fd_set *r, fd_set *w, fd_set *e, struct timeval *tv)
{
    struct timespec ts, *tsp = NULL;
    if (tv) {
        ts.tv_sec = tv->tv_sec;
        ts.tv_nsec = tv->tv_usec * 1000;
        tsp = &ts;
    }
    return (int)check(linux_syscall(SYS_pselect6, n, (long)r, (long)w, (long)e, (long)tsp, 0));
}

int socket(int domain, int type, int protocol)
{
    return (int)check(linux_syscall(SYS_socket, domain, type, protocol, 0, 0, 0));
}

int bind(int s, const struct sockaddr *addr, socklen_t len)
{
    return (int)check(linux_syscall(SYS_bind, s, (long)addr, len, 0, 0, 0));
}

int listen(int s, int backlog)
{
    return (int)check(linux_syscall(SYS_listen, s, backlog, 0, 0, 0, 0));
}

int accept(int s, struct sockaddr *addr, socklen_t *len)
{
    return (int)check(linux_syscall(SYS_accept, s, (long)addr, (long)len, 0, 0, 0));
}

ssize_t recv(int s, void *buf, size_t n, int flags)
{
    return check(linux_syscall(SYS_recvfrom, s, (long)buf, (long)n, flags, 0, 0));
}

ssize_t send(int s, const void *buf, size_t n, int flags)
{
    return check(linux_syscall(SYS_sendto, s, (long)buf, (long)n, flags, 0, 0));
}

int setsockopt(int s, int level, int opt, const void *val, socklen_t len)
{
    return (int)check(linux_syscall(SYS_setsockopt, s, level, opt, (long)val, len, 0));
}

int shutdown(int s, int how)
{
    return (int)check(linux_syscall(SYS_shutdown, s, how, 0, 0, 0, 0));
}

int close(int fd)
{
    return (int)check(linux_syscall(SYS_close, fd, 0, 0, 0, 0, 0));
}

/* Lo que libmodbus nombra pero un servidor TCP IPv4 no usa. */
static int unsupported(void)
{
    errno = ENOSYS;
    return -1;
}

int connect(int s, const struct sockaddr *a, socklen_t n)
{
    return (int)check(linux_syscall(SYS_connect, s, (long)a, n, 0, 0, 0));
}

int getsockopt(int s, int l, int o, void *v, socklen_t *n)
{
    (void)s; (void)l; (void)o; (void)v; (void)n;
    return unsupported();
}

/* Solo direcciones IPv4 con puntos: es lo que usa modbus_tcp_listen. */
int inet_pton(int af, const char *src, void *dst)
{
    if (af != AF_INET) return 0;
    unsigned char *out = dst;
    for (int part = 0; part < 4; part++) {
        unsigned v = 0;
        int digits = 0;
        while (*src >= '0' && *src <= '9') {
            v = v * 10 + (unsigned)(*src++ - '0');
            digits++;
        }
        if (!digits || v > 255) return 0;
        if (part < 3 && *src++ != '.') return 0;
        out[part] = (unsigned char)v;
    }
    return *src == 0;
}

const char *inet_ntop(int af, const void *src, char *dst, socklen_t n)
{
    (void)af; (void)src; (void)dst; (void)n;
    return NULL;
}

int getaddrinfo(const char *node, const char *svc, const struct addrinfo *hints, struct addrinfo **res)
{
    (void)node; (void)svc; (void)hints; (void)res;
    return -1;
}

void freeaddrinfo(struct addrinfo *r)
{
    (void)r;
}

const char *gai_strerror(int e)
{
    (void)e;
    return "error";
}

/* ------------------------------------------------------------------ */
/* Lo que usa un cliente Wayland: socket Unix con descriptores, memoria */
/* compartida y poll (linux_extra.h). Una llamada al sistema cada una.  */
/* ------------------------------------------------------------------ */

ssize_t sendmsg(int s, const struct msghdr *msg, int flags)
{
    return check(linux_syscall(SYS_sendmsg, s, (long)msg, flags, 0, 0, 0));
}

ssize_t recvmsg(int s, struct msghdr *msg, int flags)
{
    return check(linux_syscall(SYS_recvmsg, s, (long)msg, flags, 0, 0, 0));
}

/* aarch64 no tiene poll: es ppoll con el tiempo en una timespec. */
int poll(struct pollfd *fds, unsigned long n, int timeout_ms)
{
    struct timespec ts, *tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000;
        tsp = &ts;
    }
    return (int)check(linux_syscall(SYS_ppoll, (long)fds, (long)n, (long)tsp, 0, 0, 0));
}

int memfd_create(const char *name, unsigned flags)
{
    return (int)check(linux_syscall(SYS_memfd_create, (long)name, flags, 0, 0, 0, 0));
}

int ftruncate(int fd, long length)
{
    return (int)check(linux_syscall(SYS_ftruncate, fd, length, 0, 0, 0, 0));
}

void *mmap(void *addr, size_t len, int prot, int flags, int fd, long offset)
{
    return (void *)check(linux_syscall(SYS_mmap, (long)addr, (long)len, prot, flags, fd, offset));
}

int munmap(void *addr, size_t len)
{
    return (int)check(linux_syscall(SYS_munmap, (long)addr, (long)len, 0, 0, 0, 0));
}

void exit(int code)
{
    linux_syscall(SYS_exit_group, code, 0, 0, 0, 0, 0);
    for (;;) {
    }
}

int strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}

char *strstr(const char *haystack, const char *needle)
{
    size_t n = strlen(needle);
    for (; *haystack; haystack++) {
        if (memcmp(haystack, needle, n) == 0) return (char *)haystack;
    }
    return NULL;
}

/* El entorno es el que el núcleo (o LucAs) dejó en la pila inicial. */
static char **environment;

char *getenv(const char *name)
{
    size_t n = strlen(name);
    for (char **e = environment; e && *e; e++) {
        if (memcmp(*e, name, n) == 0 && (*e)[n] == '=') return *e + n + 1;
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Arranque                                                            */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv);

void linux_start(long *sp)
{
    int argc = (int)sp[0];
    char **argv = (char **)&sp[1];
    environment = argv + argc + 1;
    int rc = main(argc, argv);
    linux_syscall(SYS_exit_group, rc, 0, 0, 0, 0, 0);
    for (;;) {
    }
}

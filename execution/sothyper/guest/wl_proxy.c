/* SPDX-License-Identifier: MIT
 * wl_proxy · el extremo del túnel Wayland que corre DENTRO del invitado de
 * una nanoVM de sotHyper.
 *
 * Es un proceso Linux común. Escucha en el socket Wayland estándar
 * ($XDG_RUNTIME_DIR/$WAYLAND_DISPLAY) y, para el cliente que se conecta, hace
 * de compositor: recibe sus bytes y sus descriptores (SCM_RIGHTS) y le entrega
 * los eventos. No interpreta el protocolo Wayland: todo lo que recibe lo
 * reenvía en tramas (../wl_tunnel_proto.h) por un dispositivo de caracteres,
 * la segunda virtio-console del invitado, cuyo otro extremo es el VMM
 * (../wl_tunnel.c), donde vive wayland_bridge.
 *
 * Lo único que hace con los descriptores:
 *  - los que manda el cliente son la memoria de un pool de wl_shm: los mapea
 *    y, antes de reenviar cada tanda de bytes del cliente, compara cada pool
 *    con la copia que guarda y manda los bloques que cambiaron. Así el VMM
 *    tiene los píxeles del cuadro antes de ver el `commit` que los confirma;
 *  - los que manda el VMM (el mapa de teclado) llegan como contenido: arma un
 *    memfd con él y se lo pasa al cliente.
 *
 * Qué NO es: una frontera. Corre en el invitado, que es hostil por hipótesis;
 * todo lo que manda lo valida el VMM, y lo que el VMM reenvía lo valida el
 * compositor. Si este proceso se comporta mal, el daño queda en las ventanas
 * del propio slot.
 *
 * uso: wl_proxy <dispositivo | fd:N> <ruta del socket>
 *   En el invitado, el dispositivo es /dev/hvc1. `fd:N` usa un descriptor
 *   heredado: así lo corre tests/wl_tunnel_on_host.py sobre un Linux real.
 *
 * Límites: un cliente por vez (los demás esperan en la cola del socket);
 * hasta WLT_POOLS pools que sumen WLT_ARENA_BYTES; un pool solo puede crecer
 * si es el último que se abrió; cada tanda de bytes del cliente recorre todos
 * los pools buscando cambios.
 */
#include <mlibc.h>
#include <linux_extra.h>
#include "linux_syscall.h"
#include "wl_tunnel_proto.h"

/* Llamadas de Linux que la libc mínima no envuelve (asm-generic/unistd.h). */
#define SYS_unlinkat 35
#define SYS_openat 56
#define SYS_fstat 80
#define AT_FDCWD (-100)
#define O_RDWR 2
#define O_NOCTTY 0400
#define TCGETS 0x5401
#define TCSETS 0x5402
#define ERRNO_EINTR 4

/* struct termios y struct stat como las define el núcleo para aarch64. */
typedef struct kernel_termios {
    uint32_t iflag, oflag, cflag, lflag;
    uint8_t line;
    uint8_t cc[19];
} kernel_termios_t;
#define TERMIOS_CSIZE 0x30u
#define TERMIOS_CS8 0x30u
#define TERMIOS_CREAD 0x80u
#define TERMIOS_PARENB 0x100u
#define TERMIOS_CLOCAL 0x800u
#define TERMIOS_VTIME 5
#define TERMIOS_VMIN 6

typedef struct kernel_stat {
    uint64_t dev, ino;
    uint32_t mode, nlink, uid, gid;
    uint64_t rdev, pad0;
    int64_t size;
    uint8_t rest[72];
} kernel_stat_t;

/* ------------------------------------------------------------------ */
/* Estado                                                              */
/* ------------------------------------------------------------------ */

typedef struct pool {
    bool used;
    int fd;                     /* el descriptor del cliente: se conserva para ver si el archivo creció */
    const uint8_t *memory;      /* el pool del cliente, mapeado solo lectura */
    uint32_t size;
    uint32_t shadow_base;       /* la copia de lo último que se mandó, en `shadow` */
} pool_t;

typedef struct file {
    int fd;                     /* memfd en armado, o -1 */
    uint8_t *memory;
    uint32_t size;
} file_t;

static int tunnel = -1, listener = -1, client = -1;
static pool_t pools[WLT_POOLS];
static uint8_t shadow[WLT_ARENA_BYTES];
static uint32_t shadow_used;
static file_t files[WLT_FILES] = { { -1, NULL, 0 }, { -1, NULL, 0 }, { -1, NULL, 0 }, { -1, NULL, 0 } };

static uint8_t rx[WLT_FRAME_MAX];   /* trama del VMM en armado */
static uint32_t rx_len;

static void die(const char *why)
{
    printf("wl_proxy: %s (errno %d)\n", why, errno);
    exit(1);
}

/* ------------------------------------------------------------------ */
/* Túnel: tramas hacia el VMM                                          */
/* ------------------------------------------------------------------ */

static void tunnel_write(const uint8_t *bytes, uint32_t len)
{
    uint32_t sent = 0;
    while (sent < len) {
        long n = linux_syscall(SYS_write, tunnel, (long)(bytes + sent), (long)(len - sent), 0, 0, 0);
        if (n == -ERRNO_EINTR) continue;
        if (n <= 0) {
            errno = (int)-n;
            die("no pude escribir en el tunel");
        }
        sent += (uint32_t)n;
    }
}

static void send_frame(uint8_t type, uint32_t arg0, uint32_t arg1, const uint8_t *payload, uint32_t len)
{
    uint8_t header[WLT_HDR_BYTES];
    wlt_encode(header, type, len, arg0, arg1);
    tunnel_write(header, sizeof header);
    if (len) {
        tunnel_write(payload, len);
    }
}

/* ------------------------------------------------------------------ */
/* Pools del cliente                                                   */
/* ------------------------------------------------------------------ */

static uint32_t block_up(uint32_t v)
{
    return (v + WLT_BLOCK - 1) & ~(WLT_BLOCK - 1);
}

static uint32_t file_size(int fd)
{
    kernel_stat_t st;
    memset(&st, 0, sizeof st);
    if (linux_syscall(SYS_fstat, fd, (long)&st, 0, 0, 0, 0) < 0 || st.size <= 0) return 0;
    return st.size > (int64_t)WLT_ARENA_BYTES ? WLT_ARENA_BYTES + 1 : (uint32_t)st.size;
}

static void pool_release(pool_t *p)
{
    if (!p->used) return;
    munmap((void *)p->memory, p->size);
    close(p->fd);
    p->used = false;
    bool any = false;
    for (uint32_t i = 0; i < WLT_POOLS; i++) {
        any = any || pools[i].used;
    }
    if (!any) {
        shadow_used = 0;        /* la copia se reusa recién cuando no queda ningún pool */
    }
}

static void pools_release_all(void)
{
    for (uint32_t i = 0; i < WLT_POOLS; i++) {
        pool_release(&pools[i]);
    }
}

/* Un descriptor que mandó el cliente: si es memoria compartible y entra, pasa
 * a ser un pool. Devuelve su id, o WLT_FD_INVALID (y entonces lo cierra). */
static uint8_t pool_adopt(int fd)
{
    uint32_t size = file_size(fd);
    uint32_t id = 0;
    while (id < WLT_POOLS && pools[id].used) {
        id++;
    }
    void *memory = MAP_FAILED;
    if (id < WLT_POOLS && size > 0 && block_up(size) <= WLT_ARENA_BYTES - shadow_used) {
        memory = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
    }
    if (memory == MAP_FAILED) {
        close(fd);
        return WLT_FD_INVALID;
    }
    pools[id] = (pool_t){ .used = true, .fd = fd, .memory = memory, .size = size, .shadow_base = shadow_used };
    shadow_used += block_up(size);
    memset(shadow + pools[id].shadow_base, 0, block_up(size));  /* el espejo del VMM también arranca en cero */
    send_frame(WLT_G_POOL_OPEN, id, size, NULL, 0);
    return (uint8_t)id;
}

/* El cliente agrandó el archivo (wl_shm_pool.resize): se vuelve a mapear, si
 * la copia puede crecer en el lugar. Si no, el pool sigue con su tamaño. */
static void pool_grow(uint32_t id)
{
    pool_t *p = &pools[id];
    uint32_t size = file_size(p->fd);
    bool is_last = p->shadow_base + block_up(p->size) == shadow_used;
    if (size <= p->size || !is_last || block_up(size) > WLT_ARENA_BYTES - p->shadow_base) return;
    void *memory = mmap(NULL, size, PROT_READ, MAP_SHARED, p->fd, 0);
    if (memory == MAP_FAILED) return;
    munmap((void *)p->memory, p->size);
    memset(shadow + p->shadow_base + p->size, 0, block_up(size) - p->size);
    p->memory = memory;
    p->size = size;
    shadow_used = p->shadow_base + block_up(size);
    send_frame(WLT_G_POOL_OPEN, id, size, NULL, 0);
}

/* Manda los bloques de cada pool que cambiaron desde la última vez. */
static void pools_sync(void)
{
    for (uint32_t id = 0; id < WLT_POOLS; id++) {
        if (!pools[id].used) continue;
        pool_grow(id);
        pool_t *p = &pools[id];
        for (uint32_t off = 0; off < p->size; off += WLT_BLOCK) {
            uint32_t n = p->size - off < WLT_BLOCK ? p->size - off : WLT_BLOCK;
            uint8_t *copy = shadow + p->shadow_base + off;
            if (memcmp(copy, p->memory + off, n) == 0) continue;
            memcpy(copy, p->memory + off, n);
            send_frame(WLT_G_POOL_DATA, id, off, copy, n);
        }
    }
}

/* ------------------------------------------------------------------ */
/* El cliente                                                          */
/* ------------------------------------------------------------------ */

static void files_release_all(void)
{
    for (uint32_t i = 0; i < WLT_FILES; i++) {
        if (files[i].fd < 0) continue;
        munmap(files[i].memory, files[i].size);
        close(files[i].fd);
        files[i].fd = -1;
    }
}

/* Cierra la conexión del cliente de este lado. `tell_vmm`: si fue el cliente
 * el que se fue, el VMM tiene que enterarse; si cortó el VMM, ya lo sabe. */
static void client_drop(bool tell_vmm)
{
    if (client < 0) return;
    close(client);
    client = -1;
    pools_release_all();
    files_release_all();
    if (tell_vmm) {
        send_frame(WLT_G_DISCONNECT, 0, 0, NULL, 0);
    }
    printf("wl_proxy: cliente desconectado\n");
}

static void client_accept(void)
{
    int fd = accept(listener, NULL, NULL);
    if (fd < 0) return;
    client = fd;
    send_frame(WLT_G_CONNECT, 0, 0, NULL, 0);
    printf("wl_proxy: cliente conectado\n");
}

/* Lo que el cliente escribió en su socket: primero los píxeles que cambiaron,
 * después sus bytes, con un id por cada descriptor que los acompañaba. */
static void client_read(void)
{
    static uint8_t bytes[WLT_PAYLOAD_MAX];
    char control[CMSG_SPACE(sizeof(int) * WLT_MAX_FDS)];
    struct iovec iov = { bytes, sizeof bytes };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control };
    ssize_t n = recvmsg(client, &msg, MSG_CMSG_CLOEXEC);
    if (n <= 0) {
        client_drop(true);
        return;
    }
    uint32_t nfds = 0;
    uint32_t ids = 0;
    struct cmsghdr *c = (struct cmsghdr *)control;
    if (msg.msg_controllen >= sizeof *c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
        uint32_t count = (uint32_t)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
        for (uint32_t i = 0; i < count; i++) {
            int fd;
            memcpy(&fd, CMSG_DATA(c) + i * sizeof(int), sizeof(int));
            if (nfds == WLT_MAX_FDS) {
                close(fd);
                continue;
            }
            ids |= (uint32_t)pool_adopt(fd) << (8u * nfds);
            nfds++;
        }
    }
    pools_sync();
    send_frame(WLT_G_DATA, nfds, ids, bytes, (uint32_t)n);
}

/* ------------------------------------------------------------------ */
/* Túnel: tramas del VMM                                               */
/* ------------------------------------------------------------------ */

/* Bytes para el cliente, con los archivos que nombra la trama como descriptores. */
static void on_events(const wlt_frame_t *f, const uint8_t *payload)
{
    char control[CMSG_SPACE(sizeof(int) * WLT_MAX_FDS)];
    int fds[WLT_MAX_FDS];
    uint32_t nfds = 0;
    if (client < 0 || f->len == 0 || f->arg0 > WLT_MAX_FDS) return;
    for (uint32_t i = 0; i < f->arg0; i++) {
        uint32_t index = (uint32_t)wlt_fd_id(f->arg1, i) - WLT_FILE_BASE;
        if (index < WLT_FILES && files[index].fd >= 0) {
            fds[nfds++] = files[index].fd;
        }
    }
    struct iovec iov = { (void *)payload, f->len };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
    if (nfds) {
        struct cmsghdr *c = (struct cmsghdr *)control;
        memset(control, 0, sizeof control);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
        memcpy(CMSG_DATA(c), fds, sizeof(int) * nfds);
        msg.msg_control = control;
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * nfds);
    }
    uint32_t sent = 0;
    while (sent < f->len) {
        iov.iov_base = (void *)(payload + sent);
        iov.iov_len = f->len - sent;
        ssize_t n = sendmsg(client, &msg, MSG_NOSIGNAL);
        if (n <= 0) {
            client_drop(true);
            return;
        }
        sent += (uint32_t)n;
        msg.msg_control = NULL;             /* los descriptores van una sola vez, con los primeros bytes */
        msg.msg_controllen = 0;
    }
    if (nfds) {
        files_release_all();                /* el cliente ya tiene su copia de cada descriptor */
    }
}

/* Empieza un archivo para el cliente: un memfd del tamaño anunciado. */
static void on_file(const wlt_frame_t *f)
{
    uint32_t index = f->arg0 - WLT_FILE_BASE;
    if (index >= WLT_FILES || f->arg1 == 0 || f->arg1 > WLT_ARENA_BYTES) return;
    file_t *file = &files[index];
    if (file->fd >= 0) {
        munmap(file->memory, file->size);
        close(file->fd);
        file->fd = -1;
    }
    int fd = memfd_create("wl_proxy-archivo", MFD_CLOEXEC);
    if (fd < 0 || ftruncate(fd, (long)f->arg1) < 0) {
        if (fd >= 0) {
            close(fd);
        }
        return;
    }
    void *memory = mmap(NULL, f->arg1, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (memory == MAP_FAILED) {
        close(fd);
        return;
    }
    *file = (file_t){ fd, memory, f->arg1 };
}

static void on_file_data(const wlt_frame_t *f, const uint8_t *payload)
{
    uint32_t index = f->arg0 - WLT_FILE_BASE;
    if (index >= WLT_FILES || files[index].fd < 0) return;
    file_t *file = &files[index];
    if (f->arg1 > file->size || f->len > file->size - f->arg1) return;
    memcpy(file->memory + f->arg1, payload, f->len);
}

static void on_frame(const wlt_frame_t *f, const uint8_t *payload)
{
    switch (f->type) {
    case WLT_H_EVENTS:
        on_events(f, payload);
        break;
    case WLT_H_FILE:
        on_file(f);
        break;
    case WLT_H_FILE_DATA:
        on_file_data(f, payload);
        break;
    case WLT_H_POOL_CLOSE:
        if (f->arg0 < WLT_POOLS) {
            pool_release(&pools[f->arg0]);
        }
        break;
    case WLT_H_HANGUP:
        printf("wl_proxy: el VMM corto la conexion\n");
        client_drop(false);
        break;
    default:
        break;                              /* un tipo que este proxy no conoce: se ignora */
    }
}

/* Lee lo que haya en el túnel y atiende las tramas completas. */
static void tunnel_read(void)
{
    uint8_t chunk[1024];
    long n = linux_syscall(SYS_read, tunnel, (long)chunk, sizeof chunk, 0, 0, 0);
    if (n == -ERRNO_EINTR) return;
    if (n <= 0) {
        errno = (int)-n;
        die("el tunel se cerro");
    }
    for (long i = 0; i < n; i++) {
        wlt_frame_t f = { 0 };
        rx[rx_len++] = chunk[i];
        if (rx_len < WLT_HDR_BYTES) continue;
        if (!wlt_decode(rx, &f)) {
            die("trama invalida del VMM");
        }
        if (rx_len < WLT_HDR_BYTES + f.len) continue;
        rx_len = 0;
        on_frame(&f, rx + WLT_HDR_BYTES);
    }
}

/* ------------------------------------------------------------------ */
/* Arranque                                                            */
/* ------------------------------------------------------------------ */

/* Deja la terminal del dispositivo en crudo: sin eco, sin traducir saltos de
 * línea, sin señales. Sobre algo que no es una terminal no hace nada. */
static void make_raw(int fd)
{
    kernel_termios_t tio;
    if (linux_syscall(SYS_ioctl, fd, TCGETS, (long)&tio, 0, 0, 0) < 0) return;
    tio.iflag = 0;
    tio.oflag = 0;
    tio.lflag = 0;
    tio.cflag = (tio.cflag & ~(TERMIOS_CSIZE | TERMIOS_PARENB)) | TERMIOS_CS8 | TERMIOS_CREAD | TERMIOS_CLOCAL;
    tio.cc[TERMIOS_VMIN] = 1;
    tio.cc[TERMIOS_VTIME] = 0;
    if (linux_syscall(SYS_ioctl, fd, TCSETS, (long)&tio, 0, 0, 0) < 0) {
        die("no pude poner el dispositivo en crudo");
    }
}

static int parse_fd(const char *text)
{
    int value = 0;
    for (; *text >= '0' && *text <= '9'; text++) {
        value = value * 10 + (*text - '0');
    }
    return value;
}

static void open_tunnel(const char *where)
{
    if (where[0] == 'f' && where[1] == 'd' && where[2] == ':') {
        tunnel = parse_fd(where + 3);
        return;
    }
    long fd = linux_syscall(SYS_openat, AT_FDCWD, (long)where, O_RDWR | O_NOCTTY, 0, 0, 0);
    if (fd < 0) {
        errno = (int)-fd;
        die("no pude abrir el dispositivo del tunel");
    }
    tunnel = (int)fd;
    make_raw(tunnel);
}

static void open_listener(const char *path)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    if (strlen(path) + 1 > sizeof addr.sun_path) {
        die("la ruta del socket es demasiado larga");
    }
    memcpy(addr.sun_path, path, strlen(path) + 1);
    linux_syscall(SYS_unlinkat, AT_FDCWD, (long)path, 0, 0, 0, 0);      /* un socket viejo de una corrida anterior */
    listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof addr) < 0 || listen(listener, 1) < 0) {
        die("no pude escuchar en el socket Wayland");
    }
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        printf("uso: wl_proxy <dispositivo | fd:N> <ruta del socket>\n");
        return 2;
    }
    open_tunnel(argv[1]);
    open_listener(argv[2]);
    printf("wl_proxy: escuchando en %s, tunel por %s\n", argv[2], argv[1]);
    for (;;) {
        /* Con un cliente conectado no se aceptan más: esperan en la cola del socket. */
        struct pollfd p[3] = { { tunnel, POLLIN, 0 }, { client < 0 ? listener : -1, POLLIN, 0 }, { client, POLLIN, 0 } };
        if (poll(p, 3, -1) < 0) {
            if (errno == ERRNO_EINTR) continue;
            die("poll");
        }
        if (p[0].revents) {
            tunnel_read();
        }
        if (client < 0 && p[1].revents) {
            client_accept();
        } else if (client >= 0 && p[2].revents) {
            client_read();
        }
    }
}

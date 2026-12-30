/* SPDX-License-Identifier: MIT
 * bridge_host · wayland_bridge alojado en un proceso de Linux, para probarlo
 * con clientes Wayland reales sin arrancar QEMU.
 *
 * Hace en el host lo que LucAs hace en el sotBox: escucha en un socket Unix,
 * le da al puente los bytes y los descriptores que el cliente escribe
 * (recvmsg con SCM_RIGHTS) y le entrega los que el puente tiene para él. Del
 * otro lado de los anillos está el servidor de protocolo del compositor
 * (wl_server.c). El traductor y el servidor son los mismos .c del sistema.
 *
 * Acá un "fd" del puente es un descriptor de Linux de verdad: el pool se
 * mapea con mmap y el mapa de teclado se entrega en un memfd.
 *
 * No es un compositor: no dibuja. Cada vez que el servidor de protocolo
 * avisaría al escritorio, imprime una línea, que es lo que miran las pruebas
 * (tests/wl_bridge_on_host.py):
 *   ventana <slot>
 *   contenido <slot> <w>x<h> titulo=<t> muestra=<rrggbb del píxel (40,80)>
 *   cerrada <slot>
 *
 * uso: bridge_host <ruta-del-socket> [--clic]
 *   --clic: después del primer contenido de la ventana 0 le manda al cliente
 *           un clic y una tecla, como haría el compositor con el foco en ella.
 */
#define _GNU_SOURCE
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <sot/wl.h>
#include "bridge.h"
#include "wl_server.h"

#define RING 0x3000u
#define SHM 0x400000u
#define MAX_MAPS 8
#define SAMPLE_X 40
#define SAMPLE_Y 80

typedef struct mapping {
    uint8_t *mem;
    size_t size;
} mapping_t;

static wb_t bridge;
static wls_client_t server;
static uint8_t *shm;
static mapping_t maps[MAX_MAPS];
static bool inject_click, click_sent;
static int configure_slot[WLS_MAX_SURFACES];
static int configures;

/* ------------------------------------------------------------------ */
/* El anfitrión del puente, con descriptores de Linux                  */
/* ------------------------------------------------------------------ */

static int host_pool_open(void *ctx, int fd)
{
    (void)ctx;
    struct stat st;
    int handle = -1;
    for (int i = 0; i < MAX_MAPS && handle < 0; i++) {
        if (!maps[i].mem) {
            handle = i;
        }
    }
    if (handle >= 0 && fstat(fd, &st) == 0 && st.st_size > 0) {
        void *mem = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_SHARED, fd, 0);
        if (mem != MAP_FAILED) {
            maps[handle] = (mapping_t){ mem, (size_t)st.st_size };
            close(fd);
            return handle;
        }
    }
    close(fd);
    return -1;
}

static const uint8_t *host_pool_memory(void *ctx, int handle, uint32_t *size)
{
    (void)ctx;
    *size = (uint32_t)maps[handle].size;
    return maps[handle].mem;
}

static void host_pool_close(void *ctx, int handle)
{
    (void)ctx;
    munmap(maps[handle].mem, maps[handle].size);
    maps[handle].mem = NULL;
}

static int host_keymap_fd(void *ctx, const char *text, uint32_t size)
{
    (void)ctx;
    int fd = memfd_create("sot-keymap", MFD_CLOEXEC);
    if (fd >= 0 && write(fd, text, size) != (ssize_t)size) {
        close(fd);
        return -1;
    }
    return fd;
}

static void host_discard_fd(void *ctx, int fd)
{
    (void)ctx;
    close(fd);
}

static const wb_ops_t host_ops = {
    .pool_open = host_pool_open,
    .pool_memory = host_pool_memory,
    .pool_close = host_pool_close,
    .keymap_fd = host_keymap_fd,
    .discard_fd = host_discard_fd,
};

/* ------------------------------------------------------------------ */
/* Lo que el servidor de protocolo le avisa al "escritorio"            */
/* ------------------------------------------------------------------ */

static void on_created(void *ctx, int slot)
{
    (void)ctx;
    printf("ventana %d\n", slot);
    configure_slot[configures++ % WLS_MAX_SURFACES] = slot;     /* se configura al volver del pump */
}

static void on_destroyed(void *ctx, int slot)
{
    (void)ctx;
    printf("cerrada %d\n", slot);
}

/* Un píxel de la región shm del host: lo que el compositor copiaría al scanout. */
static void on_content(void *ctx, int slot)
{
    (void)ctx;
    const wls_surface_t *s = &server.surf[slot];
    uint32_t sample = 0;
    if (!s->has_buf) return;
    if (SAMPLE_X < (int)s->b_w && SAMPLE_Y < (int)s->b_h) {
        memcpy(&sample, shm + s->b_off + SAMPLE_Y * s->b_stride + SAMPLE_X * 4, 4);
    }
    printf("contenido %d %ux%u titulo=%s muestra=%06x\n", slot, s->b_w, s->b_h, s->title, sample & 0xffffff);
    if (inject_click && !click_sent && slot == 0) {
        click_sent = true;
        wls_keyboard_enter(&server, 0, 0);
        wls_pointer_enter(&server, 0, 200, 150);          /* lejos de la muestra: wl_demo marca el puntero */
        wls_pointer_button(&server, 0x110, true);
        wls_pointer_button(&server, 0x110, false);
        wls_keyboard_key(&server, 30, true);
    }
}

static const wls_ops_t desk_ops = {
    .toplevel_created = on_created,
    .toplevel_destroyed = on_destroyed,
    .content_changed = on_content,
};

/* ------------------------------------------------------------------ */
/* El socket                                                           */
/* ------------------------------------------------------------------ */

/* Mueve todo lo que se pueda entre el puente, el servidor y el socket. */
static void settle(int sock)
{
    for (int round = 0; round < 64; round++) {
        uint8_t out[WB_OUT_BYTES];
        int fds[WB_MAX_FDS];
        uint32_t nfds = 0;
        wls_pump(&server);
        while (configures > 0) {
            wls_configure(&server, configure_slot[--configures], 300, 200, true);
        }
        wb_pump(&bridge);
        uint32_t n = wb_read(&bridge, out, sizeof out, fds, WB_MAX_FDS, &nfds);
        if (n == 0 && sot_ring_used(&bridge.io.tx) == 0) break;
        if (n == 0) continue;
        char control[CMSG_SPACE(sizeof(int) * WB_MAX_FDS)];
        struct iovec iov = { out, n };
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
        if (sendmsg(sock, &msg, MSG_NOSIGNAL) < 0) break;
        for (uint32_t i = 0; i < nfds; i++) {
            close(fds[i]);                      /* el cliente ya tiene su copia */
        }
    }
    fflush(stdout);
}

/* Lee del socket lo que el cliente escribió y se lo da al puente. false = se fue. */
static bool serve_once(int sock)
{
    uint8_t in[4096];
    char control[CMSG_SPACE(sizeof(int) * WB_MAX_FDS)];
    int fds[WB_MAX_FDS];
    uint32_t nfds = 0;
    struct iovec iov = { in, sizeof in };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control };
    ssize_t n = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC);
    if (n <= 0) return false;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
            nfds = (uint32_t)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
            nfds = nfds > WB_MAX_FDS ? WB_MAX_FDS : nfds;
            memcpy(fds, CMSG_DATA(c), sizeof(int) * nfds);
        }
    }
    for (ssize_t done = 0; done < n;) {
        int taken = wb_write(&bridge, in + done, (uint32_t)(n - done), fds, nfds);
        if (taken < 0) {
            printf("puente cortado: %s\n", bridge.error);
            return false;
        }
        if (taken > 0) {
            nfds = 0;
        }
        done += taken;
        settle(sock);
    }
    return true;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "uso: bridge_host <socket> [--clic]\n");
        return 2;
    }
    inject_click = argc > 2 && !strcmp(argv[2], "--clic");
    void *rings = calloc(1, SOT_DUPLEX_SPAN(RING));
    shm = calloc(1, SHM);
    wls_init(&server, rings, RING, SHM, &desk_ops, NULL);
    wb_init(&bridge, rings, RING, shm, SHM, &host_ops, NULL);

    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    strncpy(addr.sun_path, argv[1], sizeof addr.sun_path - 1);
    int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof addr) < 0 || listen(listener, 1) < 0) {
        perror("socket");
        return 2;
    }
    printf("escuchando\n");
    fflush(stdout);
    int sock = accept(listener, NULL, NULL);
    if (sock < 0 || !wb_connect(&bridge)) {
        perror("accept");
        return 2;
    }
    while (serve_once(sock)) {
        settle(sock);
    }
    wb_disconnect(&bridge);
    wls_pump(&server);
    printf("fin: detenido=%d motivo=%s resets=%u pixeles=%llu\n", server.dead, server.dead_reason ? server.dead_reason : "-",
           server.resets, (unsigned long long)bridge.pixels_copied);
    return 0;
}

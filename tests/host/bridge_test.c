/* SPDX-License-Identifier: MIT
 * Prueba de host de wayland_bridge.
 *
 * El traductor (userland/wayland_bridge/bridge.c) y el servidor de protocolo
 * del compositor (userland/compositor/wl_server.c) son los reales, unidos por
 * un par de anillos de sot/ring.h como en el sistema. La prueba hace de
 * cliente Wayland de socket: escribe los bytes que escribiría en su socket y
 * lee los que leería.
 *
 * Lo único simulado es el anfitrión del puente (`wb_ops_t`): acá un "fd" es un
 * índice a un bloque de memoria de la prueba, en lugar de un memfd de Linux o
 * de LucAs. El camino con sockets y memfd reales lo cubren
 * tests/wl_client_on_linux.py y la imagen en QEMU.
 */
#define _GNU_SOURCE
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sot/wl.h>
#include "bridge.h"
#include "wl_server.h"

static int fails, checks;
#define CHECK(c, msg)                                                                                         \
    do {                                                                                                      \
        checks++;                                                                                             \
        if (!(c)) {                                                                                           \
            printf("FALLA (%s:%d): %s\n", __FILE__, __LINE__, msg);                                           \
            fails++;                                                                                          \
        }                                                                                                     \
    } while (0)

#define RING 0x3000u
#define SHM 0x400000u
#define NFILES 8

/* ------------------------------------------------------------------ */
/* El anfitrión de la prueba                                           */
/* ------------------------------------------------------------------ */

typedef struct file {
    uint8_t *mem;
    uint32_t size;
    int opened, closed, discarded;
} file_t;

typedef struct rig {
    wb_t bridge;
    wls_client_t server;
    void *rings;
    uint8_t *shm;                   /* la región shm del slot: el puente escribe, el compositor lee */
    file_t file[NFILES];
    int keymaps;
    uint32_t keymap_size;
    char keymap_head[16];
    int toplevels, toplevels_gone, commits;
} rig_t;

static int host_pool_open(void *ctx, int fd)
{
    rig_t *r = ctx;
    if (fd < 0 || fd >= NFILES || !r->file[fd].mem) return -1;
    r->file[fd].opened++;
    return fd;
}

static const uint8_t *host_pool_memory(void *ctx, int handle, uint32_t *size)
{
    rig_t *r = ctx;
    *size = r->file[handle].size;
    return r->file[handle].mem;
}

static void host_pool_close(void *ctx, int handle)
{
    ((rig_t *)ctx)->file[handle].closed++;
}

static int host_keymap_fd(void *ctx, const char *text, uint32_t size)
{
    rig_t *r = ctx;
    r->keymaps++;
    r->keymap_size = size;
    memcpy(r->keymap_head, text, sizeof r->keymap_head - 1);
    return 77;
}

static void host_discard_fd(void *ctx, int fd)
{
    rig_t *r = ctx;
    if (fd >= 0 && fd < NFILES) {
        r->file[fd].discarded++;
    }
}

static const wb_ops_t host_ops = {
    .pool_open = host_pool_open,
    .pool_memory = host_pool_memory,
    .pool_close = host_pool_close,
    .keymap_fd = host_keymap_fd,
    .discard_fd = host_discard_fd,
};

static void desk_created(void *ctx, int slot)
{
    (void)slot;
    ((rig_t *)ctx)->toplevels++;
}

static void desk_destroyed(void *ctx, int slot)
{
    (void)slot;
    ((rig_t *)ctx)->toplevels_gone++;
}

static void desk_changed(void *ctx, int slot)
{
    (void)slot;
    ((rig_t *)ctx)->commits++;
}

static const wls_ops_t desk_ops = {
    .toplevel_created = desk_created,
    .toplevel_destroyed = desk_destroyed,
    .content_changed = desk_changed,
};

static void rig_open(rig_t *r)
{
    memset(r, 0, sizeof *r);
    r->rings = calloc(1, SOT_DUPLEX_SPAN(RING));
    r->shm = calloc(1, SHM);
    wls_init(&r->server, r->rings, RING, SHM, &desk_ops, r);
    wb_init(&r->bridge, r->rings, RING, r->shm, SHM, &host_ops, r);
    wb_connect(&r->bridge);
}

static void rig_close(rig_t *r)
{
    for (int i = 0; i < NFILES; i++) {
        free(r->file[i].mem);
    }
    free(r->rings);
    free(r->shm);
}

/* Un "memfd" de la prueba: devuelve su fd. */
static int make_file(rig_t *r, uint32_t size)
{
    for (int i = 0; i < NFILES; i++) {
        if (!r->file[i].mem) {
            r->file[i].mem = calloc(1, size);
            r->file[i].size = size;
            return i;
        }
    }
    abort();
}

/* ------------------------------------------------------------------ */
/* El cliente de socket de la prueba                                   */
/* ------------------------------------------------------------------ */

/* Escribe un pedido en el "socket" (opcionalmente con un fd) y deja correr al
 * compositor. Devuelve lo que devolvió wb_write. */
static int send_fd(rig_t *r, int fd, uint32_t object, uint32_t opcode, int nargs, ...)
{
    sot_wl_msg_t m;
    va_list ap;
    sot_wl_begin(&m, object, opcode);
    va_start(ap, nargs);
    for (int i = 0; i < nargs; i++) {
        sot_wl_u32(&m, va_arg(ap, uint32_t));
    }
    va_end(ap);
    m.w[1] = (m.w[1] & 0xffffu) | ((m.n * 4) << 16);
    int rc = wb_write(&r->bridge, (const uint8_t *)m.w, m.n * 4, &fd, fd >= 0 ? 1 : 0);
    wls_pump(&r->server);
    wb_pump(&r->bridge);
    return rc;
}

#define send(r, ...) send_fd(r, -1, __VA_ARGS__)

static void send_bind(rig_t *r, uint32_t name, const char *interface, uint32_t id)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, 2, WL_REGISTRY_BIND);
    sot_wl_u32(&m, name);
    sot_wl_str(&m, interface);
    sot_wl_u32(&m, 1);
    sot_wl_u32(&m, id);
    m.w[1] = (m.w[1] & 0xffffu) | ((m.n * 4) << 16);
    wb_write(&r->bridge, (const uint8_t *)m.w, m.n * 4, NULL, 0);
    wls_pump(&r->server);
    wb_pump(&r->bridge);
}

/* Lee todo lo que el cliente tiene para leer. Cuenta los eventos (object, opcode)
 * y deja en `last` el último de ellos y en `nfds` cuántos fds llegaron. */
static int read_events(rig_t *r, uint32_t object, uint32_t opcode, uint32_t *last, uint32_t *nfds)
{
    uint8_t bytes[WB_OUT_BYTES];
    int fds[WB_MAX_FDS];
    uint32_t got_fds = 0;
    int count = 0;
    uint32_t n = wb_read(&r->bridge, bytes, sizeof bytes, fds, WB_MAX_FDS, &got_fds);
    for (uint32_t at = 0; at + 8 <= n;) {
        uint32_t header[2];
        memcpy(header, bytes + at, 8);
        uint32_t size = header[1] >> 16;
        if (header[0] == object && (header[1] & 0xffff) == opcode) {
            count++;
            if (last) {
                memcpy(last, bytes + at, size);
            }
        }
        at += size;
    }
    if (nfds) {
        *nfds = got_fds;
    }
    return count;
}

enum { REG = 2, COMP = 3, SHMG = 4, WM = 5, SEAT = 6 };

static void handshake(rig_t *r)
{
    rig_open(r);
    send(r, 1, WL_DISPLAY_GET_REGISTRY, 1, REG);
    send_bind(r, SOT_WL_G_COMPOSITOR, "wl_compositor", COMP);
    send_bind(r, SOT_WL_G_SHM, "wl_shm", SHMG);
    send_bind(r, SOT_WL_G_XDG_WM_BASE, "xdg_wm_base", WM);
    send_bind(r, SOT_WL_G_SEAT, "wl_seat", SEAT);
}

static void make_window(rig_t *r, uint32_t surface, uint32_t xdg, uint32_t toplevel)
{
    send(r, COMP, WL_COMPOSITOR_CREATE_SURFACE, 1, surface);
    send(r, WM, XDG_WM_BASE_GET_XDG_SURFACE, 2, xdg, surface);
    send(r, xdg, XDG_SURFACE_GET_TOPLEVEL, 1, toplevel);
}

static void fill(uint8_t *mem, uint32_t off, uint32_t bytes, uint8_t value)
{
    memset(mem + off, value, bytes);
}

static bool all_bytes(const uint8_t *mem, uint32_t off, uint32_t bytes, uint8_t value)
{
    for (uint32_t i = 0; i < bytes; i++) {
        if (mem[off + i] != value) return false;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Casos                                                               */
/* ------------------------------------------------------------------ */

static void test_passthrough(void)
{
    rig_t r;
    rig_open(&r);
    send(&r, 1, WL_DISPLAY_GET_REGISTRY, 1, REG);
    CHECK(read_events(&r, REG, WL_REGISTRY_EV_GLOBAL, NULL, NULL) == 4, "los eventos del compositor llegan al cliente tal cual");

    /* Un mensaje entregado de a un byte, como puede pasar en un socket. */
    sot_wl_msg_t m;
    sot_wl_begin(&m, 1, WL_DISPLAY_SYNC);
    sot_wl_u32(&m, 9);
    m.w[1] = (m.w[1] & 0xffffu) | (12u << 16);
    for (int i = 0; i < 12; i++) {
        CHECK(wb_write(&r.bridge, (const uint8_t *)m.w + i, 1, NULL, 0) == 1, "acepta el mensaje de a un byte");
    }
    wls_pump(&r.server);
    CHECK(read_events(&r, 9, WL_CALLBACK_EV_DONE, NULL, NULL) == 1, "un mensaje partido se reenvia entero");
    CHECK(!r.server.dead, "el compositor lo acepto");
    rig_close(&r);
}

static void test_pools_and_pixels(void)
{
    rig_t r;
    handshake(&r);
    int fd_a = make_file(&r, 0x3000);
    int fd_b = make_file(&r, 0x2000);
    CHECK(send(&r, SHMG, WL_SHM_CREATE_POOL, 2, 30, 0x3000) < 0, "create_pool sin descriptor corta la conexion");
    rig_close(&r);

    handshake(&r);
    fd_a = make_file(&r, 0x3000);
    fd_b = make_file(&r, 0x2000);
    send_fd(&r, fd_a, SHMG, WL_SHM_CREATE_POOL, 2, 30, 0x3000);
    send_fd(&r, fd_b, SHMG, WL_SHM_CREATE_POOL, 2, 31, 0x2000);
    CHECK(!r.bridge.broken && !r.server.dead, "dos pools con sus descriptores");
    CHECK(r.file[fd_a].opened == 1 && r.file[fd_b].opened == 1, "el puente tomo la memoria de cada fd");
    uint32_t base_a = r.bridge.pool[0].host_base, base_b = r.bridge.pool[1].host_base;
    CHECK(base_a + 0x3000 <= base_b || base_b + 0x2000 <= base_a, "cada pool tiene su tramo de la region shm");

    /* Un buffer de 16x8 en el segundo pool, con offset 0x100 dentro del pool del cliente. */
    make_window(&r, 10, 11, 12);
    send(&r, 31, WL_SHM_POOL_CREATE_BUFFER, 6, 40, 0x100, 16, 8, 64, WL_SHM_FORMAT_XRGB8888);
    CHECK(!r.bridge.broken && !r.server.dead, "create_buffer dentro del pool");
    fill(r.file[fd_b].mem, 0x100, 64 * 8, 0xAB);
    send(&r, 10, WL_SURFACE_ATTACH, 3, 40, 0, 0);
    CHECK(all_bytes(r.shm, base_b + 0x100, 64 * 8, 0), "antes del commit no salio ni un pixel del invitado");
    send(&r, 10, WL_SURFACE_COMMIT, 0);
    CHECK(all_bytes(r.shm, base_b + 0x100, 64 * 8, 0xAB), "el commit copia el buffer a la region shm");
    CHECK(r.server.surf[0].has_buf && r.server.surf[0].b_off == base_b + 0x100 && r.server.surf[0].b_w == 16,
          "el compositor ve el buffer en el tramo del pool, ya validado");
    CHECK(r.commits == 1, "y repinta una vez");
    CHECK(all_bytes(r.shm, base_b, 0x100, 0) && all_bytes(r.shm, base_b + 0x100 + 64 * 8, 0x100, 0),
          "no se copia nada fuera del buffer");

    /* Mismo buffer, dos zonas cambiadas, una sola declarada como daño. */
    r.file[fd_b].mem[0x100 + 0 * 64 + 0] = 0x11;            /* píxel (0,0): dañado */
    r.file[fd_b].mem[0x100 + 5 * 64 + 40] = 0x22;           /* píxel (10,5): no declarado */
    send(&r, 10, WL_SURFACE_ATTACH, 3, 40, 0, 0);
    send(&r, 10, WL_SURFACE_DAMAGE_BUFFER, 4, 0, 0, 2, 2);
    send(&r, 10, WL_SURFACE_COMMIT, 0);
    CHECK(r.shm[base_b + 0x100] == 0x11, "lo danado se copia");
    CHECK(r.shm[base_b + 0x100 + 5 * 64 + 40] == 0xAB, "lo no danado del mismo buffer no se vuelve a copiar");

    /* Otro buffer: se copia entero aunque el daño declarado sea chico. */
    send(&r, 31, WL_SHM_POOL_CREATE_BUFFER, 6, 41, 0x1000, 16, 8, 64, WL_SHM_FORMAT_XRGB8888);
    fill(r.file[fd_b].mem, 0x1000, 64 * 8, 0xCD);
    send(&r, 10, WL_SURFACE_ATTACH, 3, 41, 0, 0);
    send(&r, 10, WL_SURFACE_DAMAGE_BUFFER, 4, 0, 0, 1, 1);
    send(&r, 10, WL_SURFACE_COMMIT, 0);
    CHECK(all_bytes(r.shm, base_b + 0x1000, 64 * 8, 0xCD), "un buffer distinto del anterior se copia entero");

    /* El archivo se achicó después de crear el pool: no se lee más allá. */
    r.file[fd_b].size = 0x1000;
    fill(r.file[fd_b].mem, 0x1000, 64 * 8, 0xEE);
    send(&r, 10, WL_SURFACE_ATTACH, 3, 41, 0, 0);
    send(&r, 10, WL_SURFACE_COMMIT, 0);
    CHECK(all_bytes(r.shm, base_b + 0x1000, 64 * 8, 0xCD), "si la memoria del pool se achico, no se copia");

    /* Destruir el pool no libera la memoria mientras quede un buffer. */
    send(&r, 31, WL_SHM_POOL_DESTROY, 0);
    CHECK(r.file[fd_b].closed == 0, "un pool destruido vive mientras tenga buffers");
    send(&r, 40, WL_BUFFER_DESTROY, 0);
    send(&r, 41, WL_BUFFER_DESTROY, 0);
    CHECK(r.file[fd_b].closed == 1 && !r.bridge.broken && !r.server.dead, "y se suelta con el ultimo buffer");
    rig_close(&r);
}

static void test_refusals(void)
{
    rig_t r;
    handshake(&r);
    int fd = make_file(&r, 0x2000);
    send_fd(&r, fd, SHMG, WL_SHM_CREATE_POOL, 2, 30, 0x2000);
    CHECK(send(&r, 30, WL_SHM_POOL_CREATE_BUFFER, 6, 40, 0x1000, 32, 33, 128, WL_SHM_FORMAT_XRGB8888) < 0,
          "un buffer que se sale del pool del cliente corta la conexion en el puente");
    CHECK(r.bridge.broken && !r.server.dead, "y el pedido no llega al compositor");
    CHECK(send(&r, 1, WL_DISPLAY_SYNC, 1, 50) < 0, "una conexion cortada no acepta nada mas");
    rig_close(&r);

    handshake(&r);
    fd = make_file(&r, 0x1000);
    CHECK(send_fd(&r, fd, SHMG, WL_SHM_CREATE_POOL, 2, 30, 0x2000) < 0, "un pool mas grande que su archivo se rechaza");
    rig_close(&r);

    handshake(&r);
    CHECK(send(&r, SOT_WL_OBJ_TRANSPORT, SOT_WL_TRANSPORT_RESET, 0) < 0, "el invitado no puede usar el objeto 0");
    wls_pump(&r.server);
    CHECK(r.server.resets == 0 && !r.server.dead, "su reset falso no llego al compositor");
    rig_close(&r);

    handshake(&r);
    uint32_t oversized[2] = { 1, (2048u << 16) | WL_DISPLAY_SYNC };
    CHECK(wb_write(&r.bridge, (const uint8_t *)oversized, 8, NULL, 0) < 0, "un encabezado con tamano imposible corta la conexion");
    rig_close(&r);

    handshake(&r);
    for (int i = 0; i < WB_MAX_POOLS; i++) {
        send_fd(&r, make_file(&r, 0x1000), SHMG, WL_SHM_CREATE_POOL, 2, 30 + i, 0x1000);
    }
    CHECK(!r.bridge.broken, "hasta WB_MAX_POOLS pools");
    int extra = make_file(&r, 0x1000);
    CHECK(send_fd(&r, extra, SHMG, WL_SHM_CREATE_POOL, 2, 60, 0x1000) < 0, "un pool de mas corta la conexion");
    CHECK(r.file[extra].discarded == 1, "y su descriptor se devuelve");
    rig_close(&r);
}

static void test_keymap(void)
{
    rig_t r;
    uint32_t event[8], nfds = 0;
    handshake(&r);
    read_events(&r, 0, 0, NULL, NULL);
    send(&r, SEAT, WL_SEAT_GET_KEYBOARD, 1, 20);
    CHECK(read_events(&r, 20, WL_KEYBOARD_EV_KEYMAP, event, &nfds) == 1, "el cliente recibe wl_keyboard.keymap");
    CHECK(nfds == 1 && r.keymaps == 1, "con un descriptor, como exige el protocolo estandar");
    CHECK(event[2] == WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1 && event[3] == r.keymap_size && r.keymap_size > 1000,
          "formato xkb v1 y el tamano del mapa");
    CHECK(strstr(r.keymap_head, "//") == r.keymap_head || strstr(r.keymap_head, "xkb") != NULL, "el texto es el mapa xkb");
    rig_close(&r);
}

static void test_disconnect_and_backpressure(void)
{
    rig_t r;
    handshake(&r);
    int fd = make_file(&r, 0x1000);
    send_fd(&r, fd, SHMG, WL_SHM_CREATE_POOL, 2, 30, 0x1000);
    make_window(&r, 10, 11, 12);
    CHECK(r.toplevels == 1, "una ventana abierta por el puente");
    wb_disconnect(&r.bridge);
    wls_pump(&r.server);
    CHECK(r.server.resets == 1 && r.toplevels_gone == 1 && !r.server.dead, "cerrar el socket cierra la ventana en el compositor");
    CHECK(r.file[fd].closed == 1, "y suelta la memoria del pool");
    CHECK(wb_write(&r.bridge, (const uint8_t *)"12345678", 8, NULL, 0) < 0, "sin conexion no se acepta nada");

    CHECK(wb_connect(&r.bridge), "se puede volver a conectar");
    send(&r, 1, WL_DISPLAY_GET_REGISTRY, 1, REG);
    send_bind(&r, SOT_WL_G_COMPOSITOR, "wl_compositor", COMP);
    send(&r, COMP, WL_COMPOSITOR_CREATE_SURFACE, 1, 10);
    CHECK(!r.bridge.broken && !r.server.dead, "la conexion nueva reusa los mismos ids");

    /* El compositor no atiende: el puente deja de aceptar en vez de perder mensajes. */
    sot_wl_msg_t m;
    sot_wl_begin(&m, 1, WL_DISPLAY_SYNC);
    sot_wl_u32(&m, 500);
    m.w[1] = (m.w[1] & 0xffffu) | (12u << 16);
    int accepted = 0;
    while (accepted < 100000 && wb_write(&r.bridge, (const uint8_t *)m.w, 12, NULL, 0) == 12) {
        accepted++;
    }
    CHECK(accepted > 100 && accepted < 100000, "con el anillo lleno el puente frena al cliente");
    int done = 0;
    for (int round = 0; round < 10000 && done < accepted; round++) {
        int got;
        wls_pump(&r.server);
        do {                                                /* el cliente lee todo antes de la próxima tanda */
            wb_pump(&r.bridge);
            got = read_events(&r, 500, WL_CALLBACK_EV_DONE, NULL, NULL);
            done += got;
        } while (got > 0);
    }
    CHECK(done == accepted && !r.server.dead, "y cuando el compositor atiende, no se perdio ningun mensaje");
    rig_close(&r);
}

int main(void)
{
    test_passthrough();
    test_pools_and_pixels();
    test_refusals();
    test_keymap();
    test_disconnect_and_backpressure();
    printf("bridge_test: %d de %d comprobaciones ok\n", checks - fails, checks);
    return fails ? 1 : 0;
}

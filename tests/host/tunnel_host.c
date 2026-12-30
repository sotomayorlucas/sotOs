/* SPDX-License-Identifier: MIT
 * tunnel_host · el extremo del VMM del túnel Wayland, alojado en un proceso
 * de Linux, para probar la cadena completa sin arrancar QEMU.
 *
 * Hace en el host lo que sothyper_vmm_0 hace en el sistema: recibe por un
 * descriptor las tramas que manda el proxy del invitado (wl_proxy, el mismo
 * binario aarch64, corriendo bajo qemu-aarch64 con sockets de Linux reales),
 * se las da a execution/sothyper/wl_tunnel.c y le devuelve las que haya para
 * él. Detrás del túnel están wayland_bridge (bridge.c) y el servidor de
 * protocolo del compositor (wl_server.c): los mismos .c del sistema.
 *
 * No es un compositor: no dibuja. Imprime lo mismo que tests/host/bridge_host.c
 * cada vez que el servidor de protocolo avisaría al escritorio:
 *   ventana <slot>
 *   contenido <slot> <w>x<h> titulo=<t> muestra=<rrggbb del píxel (40,80)>
 *   cerrada <slot>
 * y al final una línea con los contadores del túnel.
 *
 * uso: tunnel_host <fd del túnel> [--clic]
 *   --clic: después del primer contenido de la ventana 0 le manda al cliente
 *           un clic y una tecla, como haría el compositor con el foco en ella.
 */
#define _GNU_SOURCE
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sot/wl.h>
#include "wl_server.h"
#include "wl_tunnel.h"

#define RING 0x3000u
#define SHM 0x400000u
#define SAMPLE_X 40
#define SAMPLE_Y 80

static wlt_t tunnel;
static wls_client_t server;
static uint8_t *shm;
static bool inject_click, click_sent;
static int configure_slot[WLS_MAX_SURFACES];
static int configures;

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
/* El túnel                                                            */
/* ------------------------------------------------------------------ */

static bool write_all(int fd, const uint8_t *bytes, uint32_t len)
{
    uint32_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, bytes + sent, len - sent);
        if (n <= 0) return false;
        sent += (uint32_t)n;
    }
    return true;
}

/* Mueve todo lo que se pueda entre el servidor, el puente, el túnel y el proxy. */
static bool settle(int fd)
{
    for (int round = 0; round < 64; round++) {
        uint32_t len = 0;
        wls_pump(&server);
        while (configures > 0) {
            wls_configure(&server, configure_slot[--configures], 300, 200, true);
        }
        wlt_pump(&tunnel);
        const uint8_t *out = wlt_out_peek(&tunnel, &len);
        if (len == 0 && sot_ring_used(&tunnel.bridge.io.tx) == 0) break;
        if (len > 0 && !write_all(fd, out, len)) return false;
        wlt_out_consume(&tunnel, len);
    }
    fflush(stdout);
    return true;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "uso: tunnel_host <fd> [--clic]\n");
        return 2;
    }
    int fd = atoi(argv[1]);
    inject_click = argc > 2 && !strcmp(argv[2], "--clic");
    void *rings = calloc(1, SOT_DUPLEX_SPAN(RING));
    uint8_t *arena = calloc(1, WLT_ARENA_BYTES);
    shm = calloc(1, SHM);
    if (!rings || !arena || !shm) return 2;
    wls_init(&server, rings, RING, SHM, &desk_ops, NULL);
    wlt_init(&tunnel, rings, RING, shm, SHM, arena, WLT_ARENA_BYTES);
    printf("listo\n");
    fflush(stdout);
    for (;;) {
        uint8_t bytes[4096];
        ssize_t n = read(fd, bytes, sizeof bytes);
        if (n <= 0) break;
        wlt_from_guest(&tunnel, bytes, (uint32_t)n);
        if (!settle(fd)) break;
    }
    wlt_reset(&tunnel);
    wls_pump(&server);
    const wlt_stats_t *st = &tunnel.stats;
    printf("fin: detenido=%d motivo=%s resets=%u pixeles=%llu conexiones=%llu cortes=%llu malas=%llu desbordes=%llu "
           "bytes_de_pool=%llu error=%s\n",
           server.dead, server.dead_reason ? server.dead_reason : "-", server.resets,
           (unsigned long long)tunnel.bridge.pixels_copied, (unsigned long long)st->connects,
           (unsigned long long)st->hangups, (unsigned long long)st->bad_frames, (unsigned long long)st->overflows,
           (unsigned long long)st->pool_bytes, st->last_error ? st->last_error : "-");
    return 0;
}

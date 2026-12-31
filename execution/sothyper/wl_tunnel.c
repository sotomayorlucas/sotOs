/* SPDX-License-Identifier: MIT
 * wl_tunnel · ver wl_tunnel.h.
 */
#include <string.h>
#include "wl_tunnel.h"

/* ------------------------------------------------------------------ */
/* Tramas hacia el invitado                                            */
/* ------------------------------------------------------------------ */

static uint32_t out_room(const wlt_t *t)
{
    return WLT_OUT_BYTES - t->out_len;
}

/* Agrega una trama entera o nada. Quien llama ya comprobó el lugar cuando no
 * puede permitirse perderla. */
static bool out_frame(wlt_t *t, uint8_t type, uint32_t arg0, uint32_t arg1, const uint8_t *payload, uint32_t len)
{
    if (len > WLT_PAYLOAD_MAX || out_room(t) < WLT_HDR_BYTES + len) return false;
    wlt_encode(t->out + t->out_len, type, len, arg0, arg1);
    if (len) {
        memcpy(t->out + t->out_len + WLT_HDR_BYTES, payload, len);
    }
    t->out_len += WLT_HDR_BYTES + len;
    t->stats.frames_out++;
    return true;
}

/* ------------------------------------------------------------------ */
/* Espejos de los pools                                                */
/* ------------------------------------------------------------------ */

static uint32_t block_up(uint32_t v)
{
    return (v + WLT_BLOCK - 1) & ~(WLT_BLOCK - 1);
}

static bool any_mirror_open(const wlt_t *t)
{
    for (uint32_t i = 0; i < WLT_POOLS; i++) {
        if (t->mirror[i].open) return true;
    }
    return false;
}

/* Cierra un espejo y deja anotado que hay que avisarle al proxy. La arena se
 * vuelve a usar desde el principio recién cuando no queda ninguno. */
static void mirror_close(wlt_t *t, uint32_t id)
{
    if (id >= WLT_POOLS || !t->mirror[id].open) return;
    t->mirror[id].open = false;
    t->close_pending |= 1u << id;
    if (!any_mirror_open(t)) {
        t->arena_used = 0;
    }
}

/* Abre el espejo `id` con `size` bytes, o lo agranda. El tamaño viene del
 * invitado: se acota contra lo que queda de la arena. */
static bool mirror_open(wlt_t *t, uint32_t id, uint32_t size)
{
    wlt_mirror_t *m = &t->mirror[id];
    if (size == 0 || size > t->arena_bytes) return false;
    uint32_t span = block_up(size);
    if (m->open) {
        if (size <= m->size) return true;               /* no se achica: el puente valida contra lo que hay */
        bool is_last = m->base + block_up(m->size) == t->arena_used;
        if (!is_last || span > t->arena_bytes - m->base) return false;
        memset(t->arena + m->base + m->size, 0, span - m->size);
        m->size = size;
        t->arena_used = m->base + span;
        return true;
    }
    if (span > t->arena_bytes - t->arena_used) return false;
    *m = (wlt_mirror_t){ .open = true, .base = t->arena_used, .size = size };
    t->arena_used += span;
    memset(t->arena + m->base, 0, span);
    return true;
}

/* ------------------------------------------------------------------ */
/* wayland_bridge: lo que el puente le pide a su anfitrión              */
/* Para el puente, un "fd" es un id del túnel: de pool o de archivo.   */
/* ------------------------------------------------------------------ */

static bool is_pool_id(int fd)
{
    return fd >= 0 && (uint32_t)fd < WLT_POOLS;
}

static int host_pool_open(void *ctx, int fd)
{
    wlt_t *t = ctx;
    if (!is_pool_id(fd) || !t->mirror[fd].open) return -1;
    return fd;
}

static const uint8_t *host_pool_memory(void *ctx, int handle, uint32_t *size)
{
    wlt_t *t = ctx;
    *size = 0;
    if (!is_pool_id(handle) || !t->mirror[handle].open) return NULL;
    *size = t->mirror[handle].size;
    return t->arena + t->mirror[handle].base;
}

static void host_pool_close(void *ctx, int handle)
{
    if (is_pool_id(handle)) {
        mirror_close(ctx, (uint32_t)handle);
    }
}

/* El mapa de teclado viaja como un archivo que el proxy arma del otro lado.
 * Si no hay lugar para mandarlo entero ahora, no se manda. */
static int host_keymap_fd(void *ctx, const char *text, uint32_t size)
{
    wlt_t *t = ctx;
    uint32_t chunks = (size + WLT_PAYLOAD_MAX - 1) / WLT_PAYLOAD_MAX;
    uint32_t needed = WLT_HDR_BYTES + size + chunks * WLT_HDR_BYTES + WLT_FRAME_MAX;
    if (size == 0 || size > WLT_FILE_MAX || out_room(t) < needed) return -1;
    uint32_t id = WLT_FILE_BASE + (t->next_file++ % WLT_FILES);
    out_frame(t, WLT_H_FILE, id, size, NULL, 0);
    for (uint32_t off = 0; off < size; off += WLT_PAYLOAD_MAX) {
        uint32_t n = size - off < WLT_PAYLOAD_MAX ? size - off : WLT_PAYLOAD_MAX;
        out_frame(t, WLT_H_FILE_DATA, id, off, (const uint8_t *)text + off, n);
    }
    return (int)id;
}

/* Un descriptor que el puente no va a usar. Si era un pool, su espejo se
 * suelta; un archivo ya mandado lo pisa el próximo con el mismo id. */
static void host_discard_fd(void *ctx, int fd)
{
    if (is_pool_id(fd)) {
        mirror_close(ctx, (uint32_t)fd);
    }
}

static const wb_ops_t host_ops = {
    .pool_open = host_pool_open,
    .pool_memory = host_pool_memory,
    .pool_close = host_pool_close,
    .keymap_fd = host_keymap_fd,
    .discard_fd = host_discard_fd,
};

/* ------------------------------------------------------------------ */
/* Conexión                                                            */
/* ------------------------------------------------------------------ */

/* Suelta todo lo de la conexión en curso de este lado. El proxy suelta lo
 * suyo cuando su cliente se va o cuando recibe WLT_H_HANGUP. */
static void disconnect_local(wlt_t *t)
{
    if (t->has_bridge) {
        wb_disconnect(&t->bridge);          /* el compositor cierra las ventanas del invitado */
    }
    memset(t->mirror, 0, sizeof t->mirror);
    t->arena_used = 0;
    t->close_pending = 0;
    t->pend_head = 0;
    t->pend_tail = 0;
    t->pend_done = 0;
}

/* El VMM corta la conexión: el proxy tiene que cerrar el socket de su cliente. */
static void hangup(wlt_t *t, const char *why)
{
    disconnect_local(t);
    t->hangup_pending = true;
    t->stats.hangups++;
    t->stats.last_error = why;
    if (t->state == WLT_CONNECTED) {
        t->state = WLT_IDLE;
    }
}

/* El flujo dejó de ser creíble: no se sabe dónde empieza la próxima trama. */
static void die(wlt_t *t, const char *why)
{
    hangup(t, why);
    t->state = WLT_DEAD;
    t->in_len = 0;
}

static void bad_frame(wlt_t *t, const char *why)
{
    t->stats.bad_frames++;
    t->stats.last_error = why;
}

/* ------------------------------------------------------------------ */
/* Tramas del invitado                                                 */
/* ------------------------------------------------------------------ */

static void on_connect(wlt_t *t)
{
    if (!t->has_bridge) {
        hangup(t, "este sistema no tiene compositor para el slot");
        return;
    }
    if (t->state == WLT_CONNECTED) {
        disconnect_local(t);                /* el proxy perdió a su cliente sin avisar: empieza otro */
    }
    if (!wb_connect(&t->bridge)) {
        hangup(t, "el puente no acepto la conexion");
        return;
    }
    t->state = WLT_CONNECTED;
    t->stats.connects++;
}

static void on_pool_open(wlt_t *t, const wlt_frame_t *f)
{
    if (f->arg0 >= WLT_POOLS) {
        bad_frame(t, "pool: id invalido");
        return;
    }
    /* El puente ya soltó ese pool y el aviso todavía no salió: el proxy no pudo
     * haber reusado el id. Lo que diga de él llegó tarde. */
    if (t->close_pending & (1u << f->arg0)) return;
    if (!mirror_open(t, f->arg0, f->arg1)) {
        bad_frame(t, "pool: no entra en la arena");
    }
}

/* Un bloque de píxeles para el espejo `arg0`. Ni el offset ni el largo se dan
 * por buenos: se acotan acá contra el tamaño de ese espejo. */
static void on_pool_data(wlt_t *t, const wlt_frame_t *f, const uint8_t *payload)
{
    if (f->arg0 >= WLT_POOLS) {
        bad_frame(t, "bloque: id de pool invalido");
        return;
    }
    const wlt_mirror_t *m = &t->mirror[f->arg0];
    if (!m->open) return;                   /* el puente ya lo cerró: el aviso se cruzó con este bloque */
    if (f->len == 0 || f->arg1 > m->size || f->len > m->size - f->arg1) {
        bad_frame(t, "bloque: fuera del pool");
        return;
    }
    memcpy(t->arena + m->base + f->arg1, payload, f->len);
    t->stats.pool_bytes += f->len;
}

static bool fd_ids_valid(const wlt_frame_t *f)
{
    if (f->arg0 > WLT_MAX_FDS) return false;
    for (uint32_t i = 0; i < f->arg0; i++) {
        uint8_t id = wlt_fd_id(f->arg1, i);
        if (id >= WLT_POOLS && id != WLT_FD_INVALID) return false;
    }
    return true;
}

/* Bytes del cliente: se encolan enteros, en orden, para el puente. */
static void on_data(wlt_t *t, const wlt_frame_t *f, const uint8_t *payload)
{
    uint32_t bytes = WLT_HDR_BYTES + f->len;
    if (f->len == 0 || !fd_ids_valid(f)) {
        bad_frame(t, "datos: trama vacia o descriptores invalidos");
        return;
    }
    if (t->pend_head == t->pend_tail) {
        t->pend_head = 0;
        t->pend_tail = 0;
    } else if (bytes > WLT_PEND_BYTES - t->pend_tail && t->pend_head > 0) {
        memmove(t->pend, t->pend + t->pend_head, t->pend_tail - t->pend_head);
        t->pend_tail -= t->pend_head;
        t->pend_head = 0;
    }
    if (bytes > WLT_PEND_BYTES - t->pend_tail) {
        t->stats.overflows++;
        hangup(t, "el compositor no consume: lo pendiente no entra");
        return;
    }
    wlt_encode(t->pend + t->pend_tail, WLT_G_DATA, f->len, f->arg0, f->arg1);
    memcpy(t->pend + t->pend_tail + WLT_HDR_BYTES, payload, f->len);
    t->pend_tail += bytes;
}

static void on_frame(wlt_t *t, const wlt_frame_t *f, const uint8_t *payload)
{
    t->stats.frames_in++;
    if (f->type == WLT_G_CONNECT) {
        on_connect(t);
        return;
    }
    if (t->state != WLT_CONNECTED) {
        t->stats.dropped_bytes += f->len;   /* llegó después de un corte: ya no es de nadie */
        return;
    }
    switch (f->type) {
    case WLT_G_DISCONNECT:
        disconnect_local(t);
        t->state = WLT_IDLE;
        break;
    case WLT_G_POOL_OPEN:
        on_pool_open(t, f);
        break;
    case WLT_G_POOL_DATA:
        on_pool_data(t, f, payload);
        break;
    case WLT_G_DATA:
        on_data(t, f, payload);
        break;
    default:
        bad_frame(t, "tipo de trama desconocido");
    }
}

void wlt_from_guest(wlt_t *t, const uint8_t *bytes, uint32_t len)
{
    while (len > 0) {
        if (t->state == WLT_DEAD) {
            t->stats.dropped_bytes += len;
            return;
        }
        /* Primero el encabezado; con él se sabe cuánto falta. */
        wlt_frame_t f = { 0 };
        uint32_t want = WLT_HDR_BYTES;
        if (t->in_len >= WLT_HDR_BYTES) {
            wlt_decode(t->in, &f);          /* ya se validó al completarse */
            want = WLT_HDR_BYTES + f.len;
        }
        uint32_t take = want - t->in_len < len ? want - t->in_len : len;
        memcpy(t->in + t->in_len, bytes, take);
        t->in_len += take;
        bytes += take;
        len -= take;
        if (t->in_len == WLT_HDR_BYTES && !wlt_decode(t->in, &f)) {
            die(t, "encabezado de trama invalido");
            continue;
        }
        if (t->in_len >= WLT_HDR_BYTES && t->in_len == WLT_HDR_BYTES + f.len) {
            t->in_len = 0;
            on_frame(t, &f, t->in + WLT_HDR_BYTES);
        }
    }
}

/* ------------------------------------------------------------------ */
/* Bombeo                                                              */
/* ------------------------------------------------------------------ */

/* Le da al puente los bytes del cliente que esperan, en orden. Los
 * descriptores de una trama acompañan a sus primeros bytes. */
static void feed_bridge(wlt_t *t)
{
    while (t->state == WLT_CONNECTED && t->pend_head < t->pend_tail) {
        wlt_frame_t f = { 0 };
        int fds[WLT_MAX_FDS];
        if (!wlt_decode(t->pend + t->pend_head, &f)) {      /* lo encoló on_data: no debería pasar */
            hangup(t, "cola interna inconsistente");
            return;
        }
        uint32_t nfds = t->pend_done == 0 ? f.arg0 : 0;
        for (uint32_t i = 0; i < nfds; i++) {
            uint8_t id = wlt_fd_id(f.arg1, i);
            fds[i] = id == WLT_FD_INVALID ? -1 : (int)id;
        }
        const uint8_t *data = t->pend + t->pend_head + WLT_HDR_BYTES + t->pend_done;
        int taken = wb_write(&t->bridge, data, f.len - t->pend_done, fds, nfds);
        if (taken < 0) {
            hangup(t, t->bridge.error ? t->bridge.error : "el puente corto la conexion");
            return;
        }
        if (taken == 0) return;             /* el compositor todavía no hizo lugar */
        t->pend_done += (uint32_t)taken;
        if (t->pend_done == f.len) {
            t->pend_head += WLT_HDR_BYTES + f.len;
            t->pend_done = 0;
        }
    }
}

/* Avisos chicos que quedaron esperando lugar. */
static void flush_notices(wlt_t *t)
{
    if (t->hangup_pending && out_frame(t, WLT_H_HANGUP, 0, 0, NULL, 0)) {
        t->hangup_pending = false;
    }
    for (uint32_t id = 0; id < WLT_POOLS; id++) {
        uint32_t bit = 1u << id;
        if ((t->close_pending & bit) && out_frame(t, WLT_H_POOL_CLOSE, id, 0, NULL, 0)) {
            t->close_pending &= ~bit;
        }
    }
}

/* Eventos del compositor para el cliente, mientras haya lugar de sobra. */
static void collect_events(wlt_t *t)
{
    uint8_t events[WLT_PAYLOAD_MAX];
    while (t->state == WLT_CONNECTED && out_room(t) >= WLT_OUT_RESERVE) {
        int fds[WLT_MAX_FDS];
        uint32_t nfds = 0;
        uint32_t packed = 0;
        uint32_t n = wb_read(&t->bridge, events, sizeof events, fds, WLT_MAX_FDS, &nfds);
        if (n == 0) return;
        for (uint32_t i = 0; i < nfds; i++) {
            packed |= ((uint32_t)fds[i] & 0xffu) << (8u * i);
        }
        out_frame(t, WLT_H_EVENTS, nfds, packed, events, n);
    }
}

void wlt_pump(wlt_t *t)
{
    if (!t->has_bridge) {
        flush_notices(t);
        return;
    }
    wb_pump(&t->bridge);
    feed_bridge(t);
    if (t->state == WLT_CONNECTED && t->bridge.broken) {
        hangup(t, t->bridge.error ? t->bridge.error : "el puente corto la conexion");
    }
    flush_notices(t);
    collect_events(t);
}

/* ------------------------------------------------------------------ */
/* Interfaz                                                            */
/* ------------------------------------------------------------------ */

void wlt_init(wlt_t *t, void *wl_ctrl, uint32_t ring_bytes, uint8_t *shm, uint32_t shm_bytes, uint8_t *arena,
              uint32_t arena_bytes)
{
    memset(t, 0, sizeof *t);
    t->arena = arena;
    t->arena_bytes = arena_bytes;
    t->has_bridge = wl_ctrl != NULL && shm != NULL;
    if (t->has_bridge) {
        wb_init(&t->bridge, wl_ctrl, ring_bytes, shm, shm_bytes, &host_ops, t);
    }
}

void wlt_attach_z(wlt_t *t, void *surf_page)
{
    if (t->has_bridge && surf_page) {
        wb_attach_z(&t->bridge, surf_page);
    }
}

void wlt_reset(wlt_t *t)
{
    disconnect_local(t);
    t->state = WLT_IDLE;
    t->in_len = 0;
    t->out_len = 0;
    t->hangup_pending = false;
}

const uint8_t *wlt_out_peek(const wlt_t *t, uint32_t *len)
{
    *len = t->out_len;
    return t->out;
}

void wlt_out_consume(wlt_t *t, uint32_t len)
{
    if (len > t->out_len) {
        len = t->out_len;
    }
    memmove(t->out, t->out + len, t->out_len - len);
    t->out_len -= len;
}

bool wlt_take_notify(wlt_t *t)
{
    return t->has_bridge && wb_take_notify(&t->bridge);
}

const char *wlt_state_name(const wlt_t *t)
{
    if (!t->has_bridge) return "sin compositor";
    switch (t->state) {
    case WLT_CONNECTED:
        return "conectado";
    case WLT_DEAD:
        return "ROTO";
    default:
        return "sin cliente";
    }
}

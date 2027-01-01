/* SPDX-License-Identifier: MIT
 * wayland_bridge · ver bridge.h.
 */
#include <string.h>
#include "bridge.h"
#include "wb_keymap.h"      /* generado de keymap.xkb: wb_keymap_text */

enum { T_FREE = 0, T_REGISTRY, T_COMPOSITOR, T_SHM, T_POOL, T_BUFFER, T_SURFACE, T_SEAT, T_KEYBOARD };

#define BUFFER_MAX_SIDE 4096u
#define NO_POOL 0xffu

/* ------------------------------------------------------------------ */
/* Objetos que el puente sigue                                         */
/* ------------------------------------------------------------------ */

static void fail(wb_t *b, const char *why)
{
    b->broken = true;
    b->error = why;
}

static wb_obj_t *obj_find(wb_t *b, uint32_t id)
{
    if (!id) return NULL;
    for (int i = 0; i < WB_MAX_OBJ; i++) {
        if (b->obj[i].type != T_FREE && b->obj[i].id == id) return &b->obj[i];
    }
    return NULL;
}

/* Empieza a seguir un objeto que el cliente acaba de crear. Si no hay lugar,
 * o el id ya está en uso, la conexión no puede seguir. */
static wb_obj_t *obj_track(wb_t *b, uint32_t id, uint8_t type)
{
    if (!id || obj_find(b, id)) {
        fail(b, "id de objeto invalido o repetido");
        return NULL;
    }
    for (int i = 0; i < WB_MAX_OBJ; i++) {
        if (b->obj[i].type == T_FREE) {
            b->obj[i] = (wb_obj_t){ .id = id, .type = type, .pool = NO_POOL };
            return &b->obj[i];
        }
    }
    fail(b, "demasiados objetos");
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Pools: memoria del cliente <-> tramo de la región shm               */
/* ------------------------------------------------------------------ */

static uint32_t page_up(uint32_t v)
{
    return (v + WB_POOL_ALIGN - 1) & ~(WB_POOL_ALIGN - 1);
}

static bool span_is_free(const wb_t *b, uint32_t base, uint32_t span, const wb_pool_t *except)
{
    if (span > b->shm_size || base > b->shm_size - span) return false;
    for (int i = 0; i < WB_MAX_POOLS; i++) {
        const wb_pool_t *p = &b->pool[i];
        if (p->used && p != except && base < p->host_base + p->host_span && p->host_base < base + span) return false;
    }
    return true;
}

/* Primer tramo libre de `span` bytes: al principio o justo después de otro pool. */
static bool span_alloc(const wb_t *b, uint32_t span, uint32_t *base)
{
    if (span_is_free(b, 0, span, NULL)) {
        *base = 0;
        return true;
    }
    for (int i = 0; i < WB_MAX_POOLS; i++) {
        const wb_pool_t *p = &b->pool[i];
        if (p->used && span_is_free(b, p->host_base + p->host_span, span, NULL)) {
            *base = p->host_base + p->host_span;
            return true;
        }
    }
    return false;
}

static void pool_release(wb_t *b, wb_pool_t *p)
{
    b->ops->pool_close(b->ctx, p->handle);
    p->used = false;
}

/* Un pool destruido por el cliente vive mientras le queden buffers. */
static void pool_maybe_release(wb_t *b, wb_pool_t *p)
{
    if (p->used && p->destroyed && p->buffers == 0) {
        pool_release(b, p);
    }
}

static bool memory_covers(wb_t *b, const wb_pool_t *p, uint32_t size)
{
    uint32_t have = 0;
    return b->ops->pool_memory(b->ctx, p->handle, &have) != NULL && size <= have;
}

static int take_fd(wb_t *b)
{
    if (b->in_nfds == 0) return -1;
    int fd = b->in_fds[0];
    b->in_nfds--;
    for (uint32_t i = 0; i < b->in_nfds; i++) {
        b->in_fds[i] = b->in_fds[i + 1];
    }
    return fd;
}

/* wl_shm.create_pool(new_id, [fd], size) -> create_pool(new_id, tramo) */
static void shm_create_pool(wb_t *b, sot_wl_msg_t *m)
{
    if (m->n < 4) return;                           /* mal formado: lo juzga el compositor */
    uint32_t size = m->w[3];
    int fd = take_fd(b);
    int slot = -1;
    for (int i = 0; i < WB_MAX_POOLS && slot < 0; i++) {
        if (!b->pool[i].used) {
            slot = i;
        }
    }
    if (fd < 0 || slot < 0 || size == 0 || size > b->shm_size) {
        if (fd >= 0) {
            b->ops->discard_fd(b->ctx, fd);
        }
        fail(b, fd < 0 ? "create_pool sin descriptor" : slot < 0 ? "demasiados pools" : "create_pool: tamano");
        return;
    }
    wb_pool_t *p = &b->pool[slot];
    *p = (wb_pool_t){ .id = m->w[2], .size = size, .host_span = page_up(size) };
    p->handle = b->ops->pool_open(b->ctx, fd);
    if (p->handle < 0) {
        fail(b, "create_pool: el descriptor no es memoria compartible");
        return;
    }
    if (!memory_covers(b, p, size) || !span_alloc(b, p->host_span, &p->host_base)) {
        b->ops->pool_close(b->ctx, p->handle);
        fail(b, "create_pool: el pool no cabe");
        return;
    }
    wb_obj_t *o = obj_track(b, p->id, T_POOL);
    if (!o) {
        b->ops->pool_close(b->ctx, p->handle);
        return;
    }
    p->used = true;
    o->pool = (uint8_t)slot;
    m->w[3] = p->host_base + size;                  /* el pool del host es un alias desde 0 */
}

/* wl_shm_pool.create_buffer: se valida contra el pool del cliente y el offset se corre al tramo. */
static void pool_create_buffer(wb_t *b, wb_obj_t *pool_obj, sot_wl_msg_t *m)
{
    if (m->n < 8) return;
    wb_pool_t *p = &b->pool[pool_obj->pool];
    uint32_t off = m->w[3];
    uint32_t w = m->w[4];
    uint32_t h = m->w[5];
    uint32_t stride = m->w[6];
    bool sane = w > 0 && h > 0 && w <= BUFFER_MAX_SIDE && h <= BUFFER_MAX_SIDE && stride >= w * 4;
    if (!sane || (uint64_t)off + (uint64_t)stride * h > (uint64_t)p->size) {
        fail(b, "create_buffer: fuera del pool del cliente");
        return;
    }
    wb_obj_t *o = obj_track(b, m->w[2], T_BUFFER);
    if (!o) return;
    o->pool = pool_obj->pool;
    o->off = off;
    o->w = w;
    o->h = h;
    o->stride = stride;
    o->format = m->w[7];
    p->buffers++;
    m->w[3] = p->host_base + off;
}

static void pool_resize(wb_t *b, wb_obj_t *pool_obj, sot_wl_msg_t *m)
{
    if (m->n < 3) return;
    wb_pool_t *p = &b->pool[pool_obj->pool];
    uint32_t size = m->w[2];
    if (size < p->size || size > b->shm_size || !span_is_free(b, p->host_base, page_up(size), p)
        || !memory_covers(b, p, size)) {
        fail(b, "resize: el pool no puede crecer");
        return;
    }
    p->size = size;
    p->host_span = page_up(size);
    m->w[2] = p->host_base + size;
}

static void on_pool(wb_t *b, wb_obj_t *o, uint32_t op, sot_wl_msg_t *m)
{
    if (op == WL_SHM_POOL_CREATE_BUFFER) {
        pool_create_buffer(b, o, m);
    } else if (op == WL_SHM_POOL_RESIZE) {
        pool_resize(b, o, m);
    } else if (op == WL_SHM_POOL_DESTROY) {
        wb_pool_t *p = &b->pool[o->pool];
        p->destroyed = true;
        o->type = T_FREE;
        pool_maybe_release(b, p);
    }
}

static void on_buffer(wb_t *b, wb_obj_t *o, uint32_t op)
{
    if (op != WL_BUFFER_DESTROY) return;
    for (int i = 0; i < WB_MAX_OBJ; i++) {          /* ninguna superficie debe seguir apuntándolo */
        wb_obj_t *s = &b->obj[i];
        if (s->type == T_SURFACE && s->attached == o->id) {
            s->attached = 0;
        }
        if (s->type == T_SURFACE && s->committed == o->id) {
            s->committed = 0;
        }
    }
    wb_pool_t *p = &b->pool[o->pool];
    p->buffers--;
    o->type = T_FREE;
    pool_maybe_release(b, p);
}

/* ------------------------------------------------------------------ */
/* Superficies: la copia de píxeles                                    */
/* ------------------------------------------------------------------ */

static void surface_damage(wb_obj_t *s, const sot_wl_msg_t *m)
{
    if (m->n < 6) return;
    int32_t x = (int32_t)m->w[2];
    int32_t y = (int32_t)m->w[3];
    int32_t w = (int32_t)m->w[4];
    int32_t h = (int32_t)m->w[5];
    if (w <= 0 || h <= 0) return;
    /* Se recorta a un cuadro que seguro contiene cualquier buffer: sin desbordes después. */
    int x0 = x < 0 ? 0 : x > (int)BUFFER_MAX_SIDE ? (int)BUFFER_MAX_SIDE : x;
    int y0 = y < 0 ? 0 : y > (int)BUFFER_MAX_SIDE ? (int)BUFFER_MAX_SIDE : y;
    int64_t x1 = (int64_t)x + w > (int64_t)BUFFER_MAX_SIDE ? (int64_t)BUFFER_MAX_SIDE : (int64_t)x + w;
    int64_t y1 = (int64_t)y + h > (int64_t)BUFFER_MAX_SIDE ? (int64_t)BUFFER_MAX_SIDE : (int64_t)y + h;
    if (x1 <= x0 || y1 <= y0) return;
    if (!s->damaged) {
        s->dx0 = x0;
        s->dy0 = y0;
        s->dx1 = (int)x1;
        s->dy1 = (int)y1;
        s->damaged = true;
        return;
    }
    s->dx0 = x0 < s->dx0 ? x0 : s->dx0;
    s->dy0 = y0 < s->dy0 ? y0 : s->dy0;
    s->dx1 = (int)x1 > s->dx1 ? (int)x1 : s->dx1;
    s->dy1 = (int)y1 > s->dy1 ? (int)y1 : s->dy1;
}

/* Copia [x0,x1) x [y0,y1) del buffer, de la memoria del cliente a la región shm.
 * Las dos puntas se validan acá: lo que el anfitrión dice que mide el pool
 * ahora (pudo achicarse) y el tramo reservado en la región. */
static void copy_rect(wb_t *b, const wb_obj_t *buf, int x0, int y0, int x1, int y1)
{
    const wb_pool_t *p = &b->pool[buf->pool];
    uint32_t have = 0;
    const uint8_t *src = b->ops->pool_memory(b->ctx, p->handle, &have);
    uint64_t end = (uint64_t)buf->off + (uint64_t)buf->stride * buf->h;
    if (!src || end > have || end > p->size || p->host_base + p->size > b->shm_size) return;
    uint8_t *dst = b->shm + p->host_base;
    uint32_t bytes = (uint32_t)(x1 - x0) * 4;
    for (int y = y0; y < y1; y++) {
        uint32_t at = buf->off + (uint32_t)y * buf->stride + (uint32_t)x0 * 4;
        memcpy(dst + at, src + at, bytes);
    }
    b->pixels_copied += (uint64_t)bytes * (uint32_t)(y1 - y0);
}

/* wl_surface.commit: si hay un buffer adjunto, sus píxeles cruzan ahora.
 * Un buffer distinto del último confirmado se copia entero (el tramo del host
 * puede tener un cuadro viejo de ese buffer); el mismo, solo lo dañado. */
/* El lugar de la página de z-core que describe la superficie `id`, o uno libre. */
static z_surface_ctrl_t *z_place(wb_t *b, uint32_t id)
{
    z_surface_ctrl_t *free_place = NULL;
    if (!b->z) return NULL;
    for (unsigned i = 0; i < Z_SURFACE_MAX; i++) {
        z_surface_ctrl_t *e = &b->z->surface[i];
        if (e->surface_id == id) return e;
        if (e->surface_id == 0 && !free_place) {
            free_place = e;
        }
    }
    return free_place;
}

/* Traduce el buffer confirmado de una superficie a z_surface_ctrl_t: dónde quedó en la
 * región shm (el tramo de su pool más su offset) y cuánto mide. Un cliente que alterna dos
 * buffers deja dos lugares y cambia cuál es el activo. `commit_seq` va al final. */
static void z_publish(wb_t *b, const wb_obj_t *s, const wb_obj_t *buf, int x0, int y0, int x1, int y1)
{
    z_surface_ctrl_t *e = z_place(b, s->id);
    if (!e) return;
    uint32_t offset = b->pool[buf->pool].host_base + buf->off;
    bool same = e->surface_id == s->id && e->width == buf->w && e->height == buf->h && e->stride == buf->stride && e->num_bufs >= 1
                && e->num_bufs <= Z_SURFACE_BUFS_MAX;
    uint32_t index = 0;
    uint32_t count = 1;
    if (same) {
        count = e->num_bufs;
        while (index < count && e->buf_offset[index] != offset) {
            index++;
        }
        if (index == count) {                           /* un buffer que todavía no estaba */
            index = count < Z_SURFACE_BUFS_MAX ? count++ : (e->active_buf_idx + 1u) % Z_SURFACE_BUFS_MAX;
        }
    }
    e->surface_id = s->id;
    e->buf_offset[index] = offset;
    e->width = buf->w;
    e->height = buf->h;
    e->stride = buf->stride;
    e->format = buf->format;
    e->num_bufs = count;
    e->active_buf_idx = index;
    e->damage_x = (uint32_t)x0;
    e->damage_y = (uint32_t)y0;
    e->damage_w = (uint32_t)(x1 > x0 ? x1 - x0 : 0);
    e->damage_h = (uint32_t)(y1 > y0 ? y1 - y0 : 0);
    __atomic_store_n(&e->commit_seq, e->commit_seq + 1u, __ATOMIC_RELEASE);
}

static void z_forget(wb_t *b, uint32_t id)
{
    for (unsigned i = 0; b->z && i < Z_SURFACE_MAX; i++) {
        if (b->z->surface[i].surface_id == id) {
            memset(&b->z->surface[i], 0, sizeof b->z->surface[i]);
        }
    }
}

static void surface_commit(wb_t *b, wb_obj_t *s)
{
    wb_obj_t *buf = obj_find(b, s->attached);
    b->commits++;
    if (s->attach_new && buf && buf->type == T_BUFFER) {
        int x0 = 0;
        int y0 = 0;
        int x1 = (int)buf->w;
        int y1 = (int)buf->h;
        if (s->damaged && s->committed == buf->id) {
            x0 = s->dx0;
            y0 = s->dy0;
            x1 = s->dx1 < x1 ? s->dx1 : x1;
            y1 = s->dy1 < y1 ? s->dy1 : y1;
        }
        if (x0 < x1 && y0 < y1) {
            copy_rect(b, buf, x0, y0, x1, y1);
        }
        z_publish(b, s, buf, x0, y0, x1, y1);           /* después de copiar: lo que se anuncia ya está */
        s->committed = buf->id;
    }
    s->attach_new = false;
    s->damaged = false;
}

static void on_surface(wb_t *b, wb_obj_t *o, uint32_t op, const sot_wl_msg_t *m)
{
    if (op == WL_SURFACE_ATTACH && m->n >= 3) {
        o->attached = m->w[2];
        o->attach_new = true;
    } else if (op == WL_SURFACE_DAMAGE || op == WL_SURFACE_DAMAGE_BUFFER) {
        surface_damage(o, m);
    } else if (op == WL_SURFACE_COMMIT) {
        surface_commit(b, o);
    } else if (op == WL_SURFACE_DESTROY) {
        z_forget(b, o->id);
        o->type = T_FREE;
    }
}

/* ------------------------------------------------------------------ */
/* Cliente -> compositor                                               */
/* ------------------------------------------------------------------ */

static void on_registry_bind(wb_t *b, const sot_wl_msg_t *m)
{
    char interface[24];
    sot_wl_args_t a = sot_wl_args(m);
    (void)sot_wl_get_u32(&a);                       /* name */
    sot_wl_get_str(&a, interface, sizeof interface);
    (void)sot_wl_get_u32(&a);                       /* version */
    uint32_t new_id = sot_wl_get_u32(&a);
    if (a.bad) return;
    if (!strcmp(interface, "wl_compositor")) {
        obj_track(b, new_id, T_COMPOSITOR);
    } else if (!strcmp(interface, "wl_shm")) {
        obj_track(b, new_id, T_SHM);
    } else if (!strcmp(interface, "wl_seat")) {
        obj_track(b, new_id, T_SEAT);
    }
}

/* Mira un pedido del cliente, actualiza lo que el puente sigue y, en las tres
 * excepciones, lo reescribe. Lo que no reconoce pasa tal cual. */
static void translate(wb_t *b, sot_wl_msg_t *m)
{
    uint32_t object = m->w[0];
    uint32_t op = m->w[1] & 0xffffu;
    if (object == SOT_WL_OBJ_TRANSPORT) {
        fail(b, "el cliente uso el objeto 0");      /* es del puente, no del invitado */
        return;
    }
    if (object == 1) {
        if (op == WL_DISPLAY_GET_REGISTRY && m->n >= 3) {
            obj_track(b, m->w[2], T_REGISTRY);
        }
        return;
    }
    wb_obj_t *o = obj_find(b, object);
    if (!o) return;
    switch (o->type) {
    case T_REGISTRY:
        if (op == WL_REGISTRY_BIND) {
            on_registry_bind(b, m);
        }
        break;
    case T_COMPOSITOR:
        if (op == WL_COMPOSITOR_CREATE_SURFACE && m->n >= 3) {
            obj_track(b, m->w[2], T_SURFACE);
        }
        break;
    case T_SHM:
        if (op == WL_SHM_CREATE_POOL) {
            shm_create_pool(b, m);
        }
        break;
    case T_POOL:
        on_pool(b, o, op, m);
        break;
    case T_BUFFER:
        on_buffer(b, o, op);
        break;
    case T_SURFACE:
        on_surface(b, o, op, m);
        break;
    case T_SEAT:
        if (op == WL_SEAT_GET_KEYBOARD && m->n >= 3) {
            obj_track(b, m->w[2], T_KEYBOARD);
        }
        break;
    case T_KEYBOARD:
        if (op == WL_KEYBOARD_RELEASE) {
            o->type = T_FREE;
        }
        break;
    default:
        break;
    }
}

static void flush_reset(wb_t *b)
{
    if (!b->reset_pending) return;
    uint32_t msg[2] = { SOT_WL_OBJ_TRANSPORT, (8u << 16) | SOT_WL_TRANSPORT_RESET };
    if (sot_ring_write(&b->io.tx, msg, sizeof msg)) {
        b->reset_pending = false;
        b->notify = true;
    }
}

/* Reenvía los mensajes completos que haya en `in`, mientras entren en el anillo. */
static void drain_in(wb_t *b)
{
    static sot_wl_msg_t m;      /* 4 KiB: fuera de la pila; un anfitrión es de un solo hilo */
    while (!b->broken && !b->reset_pending && b->in_len >= 8) {
        uint32_t header[2];
        memcpy(header, b->in, sizeof header);
        uint32_t size = header[1] >> 16;
        if (size < 8 || size > SOT_WL_MSG_MAX || (size & 3)) {
            fail(b, "tamano de mensaje invalido");
            break;
        }
        if (b->in_len < size || sot_ring_space(&b->io.tx) < size) break;
        memcpy(m.w, b->in, size);
        m.n = size / 4;
        translate(b, &m);
        if (b->broken) break;
        sot_ring_write(&b->io.tx, m.w, size);
        b->notify = true;
        memmove(b->in, b->in + size, b->in_len - size);
        b->in_len -= size;
    }
}

/* ------------------------------------------------------------------ */
/* Compositor -> cliente                                               */
/* ------------------------------------------------------------------ */

/* wl_keyboard.keymap(NO_KEYMAP, 0) -> keymap(XKB_V1, fd, tamaño). Devuelve
 * false si no se pudo conseguir un fd: entonces el evento no se entrega (un
 * keymap sin fd rompería a un cliente estándar). */
static bool keymap_with_fd(wb_t *b, sot_wl_msg_t *m)
{
    uint32_t size = (uint32_t)sizeof wb_keymap_text;        /* incluye el NUL, como pide xkb */
    if (m->n != 4 || b->out_nfds >= WB_MAX_FDS) return false;
    int fd = b->ops->keymap_fd(b->ctx, wb_keymap_text, size);
    if (fd < 0) return false;
    b->out_fds[b->out_nfds++] = fd;
    m->w[2] = WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1;
    m->w[3] = size;
    return true;
}

static void pump_events(wb_t *b)
{
    static sot_wl_msg_t m;
    while (!b->broken) {
        uint32_t header[2];
        if (sot_ring_peek(&b->io.rx, 0, header, sizeof header) != sizeof header) break;
        uint32_t size = header[1] >> 16;
        if (size <= SOT_WL_MSG_MAX && size > WB_OUT_BYTES - b->out_len) break;     /* el cliente no lee */
        int r = sot_wl_recv(&b->io.rx, &m);
        if (r == 0) break;
        if (r < 0) {
            fail(b, "evento invalido del compositor");
            break;
        }
        wb_obj_t *o = obj_find(b, m.w[0]);
        bool keymap = o && o->type == T_KEYBOARD && (m.w[1] & 0xffffu) == WL_KEYBOARD_EV_KEYMAP;
        if (keymap && !keymap_with_fd(b, &m)) continue;
        memcpy(b->out + b->out_len, m.w, m.n * 4);
        b->out_len += m.n * 4;
    }
}

/* ------------------------------------------------------------------ */
/* Interfaz                                                            */
/* ------------------------------------------------------------------ */

void wb_init(wb_t *b, void *ctrl, uint32_t ring_bytes, uint8_t *shm, uint32_t shm_size, const wb_ops_t *ops,
             void *ctx)
{
    memset(b, 0, sizeof *b);
    sot_duplex_open(&b->io, ctrl, ring_bytes, 0);
    b->shm = shm;
    b->shm_size = shm_size;
    b->ops = ops;
    b->ctx = ctx;
}

void wb_attach_z(wb_t *b, void *surf_page)
{
    b->z = surf_page;
    if (!b->z) return;
    memset(b->z, 0, sizeof *b->z);
    b->z->version = Z_SURFACE_VERSION;
    b->z->magic = Z_SURFACE_MAGIC;
}

/* Suelta todo lo de la conexión en curso. */
static void forget_connection(wb_t *b)
{
    for (int i = 0; i < WB_MAX_POOLS; i++) {
        if (b->pool[i].used) {
            pool_release(b, &b->pool[i]);
        }
    }
    for (uint32_t i = 0; i < b->in_nfds; i++) {
        b->ops->discard_fd(b->ctx, b->in_fds[i]);
    }
    for (uint32_t i = 0; i < b->out_nfds; i++) {
        b->ops->discard_fd(b->ctx, b->out_fds[i]);
    }
    memset(b->obj, 0, sizeof b->obj);
    memset(b->pool, 0, sizeof b->pool);
    if (b->z) {
        memset(b->z->surface, 0, sizeof b->z->surface);
    }
    b->in_len = 0;
    b->in_nfds = 0;
    b->out_len = 0;
    b->out_nfds = 0;
}

bool wb_connect(wb_t *b)
{
    if (b->connected) return false;
    forget_connection(b);
    /* Lo que el compositor haya dejado para una conexión anterior no es de esta. */
    uint32_t stale = sot_ring_used(&b->io.rx);
    if (stale <= b->io.rx.cap) {
        sot_ring_skip(&b->io.rx, stale);
    }
    b->connected = true;
    b->broken = false;
    b->error = NULL;
    return true;
}

void wb_disconnect(wb_t *b)
{
    if (!b->connected) return;
    forget_connection(b);
    b->connected = false;
    b->reset_pending = true;
    flush_reset(b);
}

int wb_write(wb_t *b, const uint8_t *data, uint32_t len, const int *fds, uint32_t nfds)
{
    if (!b->connected || b->broken) {
        for (uint32_t i = 0; i < nfds; i++) {
            b->ops->discard_fd(b->ctx, fds[i]);
        }
        return -1;
    }
    drain_in(b);
    uint32_t room = WB_IN_BYTES - b->in_len;
    uint32_t take = len < room ? len : room;
    if (take == 0) return 0;
    if (b->in_nfds + nfds > WB_MAX_FDS) {
        for (uint32_t i = 0; i < nfds; i++) {
            b->ops->discard_fd(b->ctx, fds[i]);
        }
        fail(b, "demasiados descriptores en vuelo");
        return -1;
    }
    for (uint32_t i = 0; i < nfds; i++) {
        b->in_fds[b->in_nfds++] = fds[i];
    }
    memcpy(b->in + b->in_len, data, take);
    b->in_len += take;
    drain_in(b);
    return b->broken ? -1 : (int)take;
}

uint32_t wb_read(wb_t *b, uint8_t *data, uint32_t max, int *fds, uint32_t max_fds, uint32_t *nfds)
{
    *nfds = 0;
    if (!b->connected) return 0;
    pump_events(b);
    uint32_t take = b->out_len < max ? b->out_len : max;
    if (take == 0) return 0;
    memcpy(data, b->out, take);
    memmove(b->out, b->out + take, b->out_len - take);
    b->out_len -= take;
    uint32_t give = b->out_nfds < max_fds ? b->out_nfds : max_fds;
    for (uint32_t i = 0; i < give; i++) {
        fds[i] = b->out_fds[i];
    }
    for (uint32_t i = give; i < b->out_nfds; i++) {
        b->out_fds[i - give] = b->out_fds[i];
    }
    b->out_nfds -= give;
    *nfds = give;
    return take;
}

void wb_pump(wb_t *b)
{
    flush_reset(b);
    if (!b->connected) return;
    drain_in(b);
    pump_events(b);
}

bool wb_readable(wb_t *b)
{
    if (!b->connected) return false;
    pump_events(b);
    return b->out_len > 0;
}

bool wb_writable(const wb_t *b)
{
    return b->connected && !b->broken && b->in_len < WB_IN_BYTES;
}

bool wb_take_notify(wb_t *b)
{
    bool pending = b->notify;
    b->notify = false;
    return pending;
}

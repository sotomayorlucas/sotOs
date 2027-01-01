/* SPDX-License-Identifier: MIT
 * wl_server · ver wl_server.h.
 *
 * Viene del despachador que en v0.1 vivía en userland/compositor/main.c. Lo
 * que cambió: está separado del dibujo y de Microkit, admite varias ventanas
 * por cliente, puntero (wl_pointer) y la desconexión de sot/wl.h (diferencia 4).
 */
#include <string.h>
#include "wl_server.h"

enum { T_FREE = 0, T_REGISTRY, T_COMPOSITOR, T_SHM, T_POOL, T_BUFFER, T_SURFACE, T_WM_BASE,
       T_XDG_SURFACE, T_TOPLEVEL, T_SEAT, T_KEYBOARD, T_POINTER, T_REGION };

#define NO_SLOT 0xffu
#define BUFFER_MAX_SIDE 4096u
#define BUFFER_MAX_STRIDE 16384u
#define SERVER_ID_BASE 0xff000000u   /* ids que en Wayland reserva el servidor */

/* ------------------------------------------------------------------ */
/* Eventos y objetos                                                   */
/* ------------------------------------------------------------------ */

static void emit(wls_client_t *c, sot_wl_msg_t *m)
{
    if (!sot_wl_send(&c->io.tx, m)) {
        sot_ring_count_drop(&c->io.tx);     /* el cliente no lee: se pierde y se cuenta */
        return;
    }
    c->notify = true;
}

static void emit_u32(wls_client_t *c, uint32_t obj, uint32_t opcode, uint32_t value)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, obj, opcode);
    sot_wl_u32(&m, value);
    emit(c, &m);
}

static wls_obj_t *obj_find(wls_client_t *c, uint32_t id)
{
    if (!id) return NULL;
    for (int i = 0; i < WLS_MAX_OBJ; i++) {
        if (c->obj[i].type != T_FREE && c->obj[i].id == id) return &c->obj[i];
    }
    return NULL;
}

static wls_obj_t *obj_new(wls_client_t *c, uint32_t id, uint8_t type, uint8_t slot)
{
    if (!id || id >= SERVER_ID_BASE || obj_find(c, id)) return NULL;
    for (int i = 0; i < WLS_MAX_OBJ; i++) {
        if (c->obj[i].type == T_FREE) {
            c->obj[i] = (wls_obj_t){ .id = id, .type = type, .slot = slot };
            return &c->obj[i];
        }
    }
    return NULL;
}

static void obj_del(wls_client_t *c, wls_obj_t *o)
{
    emit_u32(c, 1, WL_DISPLAY_EV_DELETE_ID, o->id);
    o->type = T_FREE;
}

static void callback_done(wls_client_t *c, uint32_t callback, uint32_t data)
{
    emit_u32(c, callback, WL_CALLBACK_EV_DONE, data);
    emit_u32(c, 1, WL_DISPLAY_EV_DELETE_ID, callback);
}

static void stop_client(wls_client_t *c, const char *why)
{
    c->dead = true;
    c->dead_reason = why;
    for (int i = 0; i < WLS_MAX_SURFACES; i++) {
        c->surf[i].has_buf = false;
    }
    if (c->ops->killed) {
        c->ops->killed(c->ctx);
    }
}

/* Corta el manejador en curso deteniendo al cliente. Se usa solo al validar,
 * al principio de cada manejador: después de pasar los REQUIRE, el pedido se
 * da por bueno. */
#define REQUIRE(cond, why)                                                                                    \
    do {                                                                                                      \
        if (!(cond)) {                                                                                        \
            stop_client(c, why);                                                                                     \
            return;                                                                                           \
        }                                                                                                     \
    } while (0)

/* ------------------------------------------------------------------ */
/* Superficies                                                         */
/* ------------------------------------------------------------------ */

static int slot_free(const wls_client_t *c)
{
    for (int i = 0; i < WLS_MAX_SURFACES; i++) {
        if (!c->surf[i].surface_id) return i;
    }
    return -1;
}

static int slot_of_surface(const wls_client_t *c, uint32_t surface_id)
{
    for (int i = 0; i < WLS_MAX_SURFACES; i++) {
        if (surface_id && c->surf[i].surface_id == surface_id) return i;
    }
    return -1;
}

/* La superficie deja de ser una ventana. */
static void drop_toplevel(wls_client_t *c, int slot)
{
    wls_surface_t *s = &c->surf[slot];
    if (!s->toplevel_id) return;
    s->toplevel_id = 0;
    s->title[0] = 0;
    s->app_id[0] = 0;
    s->conf_w = 0;
    s->conf_h = 0;
    if (c->ops->toplevel_destroyed) {
        c->ops->toplevel_destroyed(c->ctx, slot);
    }
}

static void drop_everything(wls_client_t *c)
{
    for (int i = 0; i < WLS_MAX_SURFACES; i++) {
        drop_toplevel(c, i);
    }
    memset(c->obj, 0, sizeof c->obj);
    memset(c->surf, 0, sizeof c->surf);
    c->keyboard_id = 0;
    c->pointer_id = 0;
}

/* ------------------------------------------------------------------ */
/* Validación de buffers                                               */
/* ------------------------------------------------------------------ */

const char *wls_buffer_error(uint32_t pool_size, uint32_t off, uint32_t w, uint32_t h, uint32_t stride,
                             uint32_t format)
{
    if (format != WL_SHM_FORMAT_ARGB8888 && format != WL_SHM_FORMAT_XRGB8888) return "create_buffer: formato";
    if (w == 0 || h == 0 || w > BUFFER_MAX_SIDE || h > BUFFER_MAX_SIDE) return "create_buffer: dimensiones";
    if (stride < w * 4 || stride > BUFFER_MAX_STRIDE || (stride & 3) || (off & 3)) return "create_buffer: stride/offset";
    /* Todo en 64 bits: nada de esto puede desbordar. */
    if ((uint64_t)off + (uint64_t)stride * h > (uint64_t)pool_size) return "create_buffer: fuera del pool";
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Manejadores, uno por interfaz                                       */
/* ------------------------------------------------------------------ */

/* Lo que se anuncia, y hasta qué versión. */
static const struct {
    uint32_t name;
    const char *interface;
    uint32_t version;
} GLOBALS[] = {
    { SOT_WL_G_COMPOSITOR, "wl_compositor", 4 },
    { SOT_WL_G_SHM, "wl_shm", 1 },
    { SOT_WL_G_XDG_WM_BASE, "xdg_wm_base", 1 },
    { SOT_WL_G_SEAT, "wl_seat", 5 },
};
#define NGLOBALS (sizeof GLOBALS / sizeof GLOBALS[0])

/* Desde qué versión de wl_seat existe cada evento. libwayland aborta si a un objeto le llega uno
 * más nuevo que la versión que el cliente pidió. */
#define WL_SEAT_NAME_SINCE 2u
#define WL_KEYBOARD_REPEAT_SINCE 4u
#define WL_POINTER_FRAME_SINCE 5u

static uint32_t global_version(uint32_t name)
{
    for (unsigned i = 0; i < NGLOBALS; i++) {
        if (GLOBALS[i].name == name) return GLOBALS[i].version;
    }
    return 0;
}

static void announce_globals(wls_client_t *c, uint32_t registry)
{
    for (unsigned i = 0; i < NGLOBALS; i++) {
        sot_wl_msg_t m;
        sot_wl_begin(&m, registry, WL_REGISTRY_EV_GLOBAL);
        sot_wl_u32(&m, GLOBALS[i].name);
        sot_wl_str(&m, GLOBALS[i].interface);
        sot_wl_u32(&m, GLOBALS[i].version);
        emit(c, &m);
    }
}

static void on_display(wls_client_t *c, uint32_t op, sot_wl_args_t a)
{
    uint32_t new_id = sot_wl_get_u32(&a);
    REQUIRE(!a.bad, "wl_display: mensaje corto");
    REQUIRE(op == WL_DISPLAY_SYNC || op == WL_DISPLAY_GET_REGISTRY, "wl_display: opcode desconocido");
    if (op == WL_DISPLAY_SYNC) {
        callback_done(c, new_id, c->serial++);
        return;
    }
    REQUIRE(obj_new(c, new_id, T_REGISTRY, NO_SLOT), "get_registry: id invalido");
    announce_globals(c, new_id);
}

/* Se exige que nombre e interfaz coincidan (sotOs solo miraba el nombre). */
static uint8_t global_type(uint32_t name, const char *interface)
{
    if (name == SOT_WL_G_COMPOSITOR && !strcmp(interface, "wl_compositor")) return T_COMPOSITOR;
    if (name == SOT_WL_G_SHM && !strcmp(interface, "wl_shm")) return T_SHM;
    if (name == SOT_WL_G_XDG_WM_BASE && !strcmp(interface, "xdg_wm_base")) return T_WM_BASE;
    if (name == SOT_WL_G_SEAT && !strcmp(interface, "wl_seat")) return T_SEAT;
    return T_FREE;
}

static void on_registry(wls_client_t *c, wls_obj_t *o, uint32_t op, sot_wl_args_t a)
{
    (void)o;
    char interface[32];
    uint32_t name = sot_wl_get_u32(&a);
    sot_wl_get_str(&a, interface, sizeof interface);
    uint32_t version = sot_wl_get_u32(&a);
    uint32_t new_id = sot_wl_get_u32(&a);
    REQUIRE(op == WL_REGISTRY_BIND, "wl_registry: opcode");
    REQUIRE(!a.bad, "bind: mensaje corto");
    uint8_t type = global_type(name, interface);
    REQUIRE(type != T_FREE, "bind: global o interfaz desconocidos");
    REQUIRE(version >= 1 && version <= global_version(name), "bind: version que no se anuncio");
    wls_obj_t *bound = obj_new(c, new_id, type, NO_SLOT);
    REQUIRE(bound, "bind: id invalido");
    bound->version = (uint8_t)version;
    if (type == T_SHM) {
        emit_u32(c, new_id, WL_SHM_EV_FORMAT, WL_SHM_FORMAT_ARGB8888);
        emit_u32(c, new_id, WL_SHM_EV_FORMAT, WL_SHM_FORMAT_XRGB8888);
    } else if (type == T_SEAT) {
        sot_wl_msg_t m;
        emit_u32(c, new_id, WL_SEAT_EV_CAPABILITIES, WL_SEAT_CAP_KEYBOARD | WL_SEAT_CAP_POINTER);
        if (version < WL_SEAT_NAME_SINCE) return;
        sot_wl_begin(&m, new_id, WL_SEAT_EV_NAME);
        sot_wl_str(&m, "seat0");
        emit(c, &m);
    }
}

static void on_compositor(wls_client_t *c, wls_obj_t *o, uint32_t op, sot_wl_args_t a)
{
    (void)o;
    uint32_t new_id = sot_wl_get_u32(&a);
    REQUIRE(!a.bad, "wl_compositor: mensaje corto");
    REQUIRE(op == WL_COMPOSITOR_CREATE_SURFACE || op == WL_COMPOSITOR_CREATE_REGION, "wl_compositor: opcode");
    if (op == WL_COMPOSITOR_CREATE_REGION) {
        REQUIRE(obj_new(c, new_id, T_REGION, NO_SLOT), "create_region: id invalido");
        return;
    }
    int slot = slot_free(c);
    REQUIRE(slot >= 0, "create_surface: demasiadas superficies");
    REQUIRE(obj_new(c, new_id, T_SURFACE, (uint8_t)slot), "create_surface: id invalido");
    c->surf[slot] = (wls_surface_t){ .surface_id = new_id };
}

/* wl_region: se acepta y se ignora (add y subtract no cambian nada). */
static void on_region(wls_client_t *c, wls_obj_t *o, uint32_t op, sot_wl_args_t a)
{
    (void)a;
    if (op == 0) {
        obj_del(c, o);
    }
}

static void on_shm(wls_client_t *c, wls_obj_t *o, uint32_t op, sot_wl_args_t a)
{
    (void)o;
    uint32_t new_id = sot_wl_get_u32(&a);
    uint32_t size = sot_wl_get_u32(&a);             /* sin fd: ver sot/wl.h */
    REQUIRE(op == WL_SHM_CREATE_POOL, "wl_shm: opcode");
    REQUIRE(!a.bad, "create_pool: mensaje corto");
    REQUIRE(size > 0 && size <= c->shm_size, "create_pool: tamano fuera de la region");
    wls_obj_t *pool = obj_new(c, new_id, T_POOL, NO_SLOT);
    REQUIRE(pool, "create_pool: id invalido");
    pool->w = size;
}

static void pool_create_buffer(wls_client_t *c, wls_obj_t *pool, sot_wl_args_t a)
{
    uint32_t new_id = sot_wl_get_u32(&a);
    uint32_t off = sot_wl_get_u32(&a);
    uint32_t w = sot_wl_get_u32(&a);
    uint32_t h = sot_wl_get_u32(&a);
    uint32_t stride = sot_wl_get_u32(&a);
    uint32_t format = sot_wl_get_u32(&a);
    REQUIRE(!a.bad, "create_buffer: mensaje corto");
    const char *error = wls_buffer_error(pool->w, off, w, h, stride, format);
    REQUIRE(!error, error);
    wls_obj_t *buffer = obj_new(c, new_id, T_BUFFER, NO_SLOT);
    REQUIRE(buffer, "create_buffer: id invalido");
    buffer->off = off;
    buffer->w = w;
    buffer->h = h;
    buffer->stride = stride;
}

static void on_shm_pool(wls_client_t *c, wls_obj_t *o, uint32_t op, sot_wl_args_t a)
{
    REQUIRE(op <= WL_SHM_POOL_RESIZE, "wl_shm_pool: opcode");
    if (op == WL_SHM_POOL_DESTROY) {
        obj_del(c, o);                              /* los buffers ya creados siguen valiendo */
    } else if (op == WL_SHM_POOL_RESIZE) {
        uint32_t size = sot_wl_get_u32(&a);
        REQUIRE(!a.bad && size >= o->w && size <= c->shm_size, "resize: tamano fuera de la region");
        o->w = size;
    } else {
        pool_create_buffer(c, o, a);
    }
}

static void on_buffer(wls_client_t *c, wls_obj_t *o, uint32_t op, sot_wl_args_t a)
{
    (void)a;
    REQUIRE(op == WL_BUFFER_DESTROY, "wl_buffer: opcode");
    for (int i = 0; i < WLS_MAX_SURFACES; i++) {
        if (c->surf[i].pending_buf == o->id) {
            c->surf[i].pending_buf = 0;
            c->surf[i].pending_attach = false;
        }
    }
    obj_del(c, o);
}

static void surface_commit(wls_client_t *c, int slot)
{
    wls_surface_t *s = &c->surf[slot];
    if (s->pending_attach) {
        wls_obj_t *b = obj_find(c, s->pending_buf);
        s->pending_attach = false;
        s->has_buf = b != NULL && b->type == T_BUFFER;
        if (s->has_buf) {
            s->b_off = b->off;
            s->b_w = b->w;
            s->b_h = b->h;
            s->b_stride = b->stride;
        }
        if (c->ops->content_changed) {
            c->ops->content_changed(c->ctx, slot);  /* acá el escritorio copia los píxeles */
        }
        if (s->has_buf) {
            sot_wl_msg_t m;
            sot_wl_begin(&m, s->pending_buf, WL_BUFFER_EV_RELEASE);
            emit(c, &m);
        }
    }
    if (s->frame_cb) {
        callback_done(c, s->frame_cb, c->time++);
        s->frame_cb = 0;
    }
}

static void surface_destroy(wls_client_t *c, wls_obj_t *o)
{
    int slot = o->slot;
    wls_surface_t *s = &c->surf[slot];
    drop_toplevel(c, slot);
    for (int i = 0; i < WLS_MAX_OBJ; i++) {         /* su xdg_surface y su xdg_toplevel se van con ella */
        wls_obj_t *other = &c->obj[i];
        if (other->slot == slot && (other->type == T_XDG_SURFACE || other->type == T_TOPLEVEL)) {
            obj_del(c, other);
        }
    }
    *s = (wls_surface_t){ 0 };
    obj_del(c, o);
}

static void on_surface(wls_client_t *c, wls_obj_t *o, uint32_t op, sot_wl_args_t a)
{
    wls_surface_t *s = &c->surf[o->slot];
    REQUIRE(op <= WL_SURFACE_DAMAGE_BUFFER, "wl_surface: opcode");
    if (op == WL_SURFACE_ATTACH) {
        uint32_t buffer = sot_wl_get_u32(&a);
        REQUIRE(!a.bad, "attach: mensaje corto");
        wls_obj_t *b = obj_find(c, buffer);
        REQUIRE(!buffer || (b && b->type == T_BUFFER), "attach: no es un buffer");
        s->pending_buf = buffer;
        s->pending_attach = true;
    } else if (op == WL_SURFACE_FRAME) {
        uint32_t callback = sot_wl_get_u32(&a);
        REQUIRE(!a.bad && callback && callback < SERVER_ID_BASE, "frame: id invalido");
        s->frame_cb = callback;
    } else if (op == WL_SURFACE_COMMIT) {
        surface_commit(c, o->slot);
    } else if (op == WL_SURFACE_DESTROY) {
        surface_destroy(c, o);
    }
    /* damage, regiones, escala y transformación: se aceptan; cada commit repinta entero */
}

static void on_wm_base(wls_client_t *c, wls_obj_t *o, uint32_t op, sot_wl_args_t a)
{
    REQUIRE(op == XDG_WM_BASE_DESTROY || op == XDG_WM_BASE_GET_XDG_SURFACE || op == XDG_WM_BASE_PONG,
            "xdg_wm_base: sin popups");
    if (op == XDG_WM_BASE_DESTROY) {
        obj_del(c, o);
    } else if (op == XDG_WM_BASE_GET_XDG_SURFACE) {
        uint32_t new_id = sot_wl_get_u32(&a);
        uint32_t surface = sot_wl_get_u32(&a);
        int slot = slot_of_surface(c, surface);
        REQUIRE(!a.bad && slot >= 0, "get_xdg_surface: superficie");
        REQUIRE(!c->surf[slot].xdg_id, "get_xdg_surface: la superficie ya tiene rol");
        REQUIRE(obj_new(c, new_id, T_XDG_SURFACE, (uint8_t)slot), "get_xdg_surface: id invalido");
        c->surf[slot].xdg_id = new_id;
    }
}

static void on_xdg_surface(wls_client_t *c, wls_obj_t *o, uint32_t op, sot_wl_args_t a)
{
    wls_surface_t *s = &c->surf[o->slot];
    REQUIRE(op == XDG_SURFACE_DESTROY || op == XDG_SURFACE_GET_TOPLEVEL || op == XDG_SURFACE_ACK_CONFIGURE
                || op == XDG_SURFACE_SET_WINDOW_GEOMETRY,
            "xdg_surface: sin popups");
    if (op == XDG_SURFACE_GET_TOPLEVEL) {
        uint32_t new_id = sot_wl_get_u32(&a);
        REQUIRE(!a.bad && !s->toplevel_id, "get_toplevel: la superficie ya es una ventana");
        REQUIRE(obj_new(c, new_id, T_TOPLEVEL, o->slot), "get_toplevel: id invalido");
        s->toplevel_id = new_id;
        if (c->ops->toplevel_created) {
            c->ops->toplevel_created(c->ctx, o->slot);
        }
    } else if (op == XDG_SURFACE_DESTROY) {
        drop_toplevel(c, o->slot);
        s->xdg_id = 0;
        obj_del(c, o);
    }
}

static void on_toplevel(wls_client_t *c, wls_obj_t *o, uint32_t op, sot_wl_args_t a)
{
    wls_surface_t *s = &c->surf[o->slot];
    REQUIRE(op <= XDG_TOPLEVEL_SET_MINIMIZED, "xdg_toplevel: opcode");
    if (op == XDG_TOPLEVEL_SET_TITLE) {
        sot_wl_get_str(&a, s->title, sizeof s->title);
        REQUIRE(!a.bad, "set_title: mensaje corto");
        if (c->ops->content_changed) {
            c->ops->content_changed(c->ctx, o->slot);
        }
    } else if (op == XDG_TOPLEVEL_SET_APP_ID) {
        sot_wl_get_str(&a, s->app_id, sizeof s->app_id);
        REQUIRE(!a.bad, "set_app_id: mensaje corto");
        if (c->ops->app_id_changed) {
            c->ops->app_id_changed(c->ctx, o->slot);
        }
    } else if (op == XDG_TOPLEVEL_DESTROY) {
        drop_toplevel(c, o->slot);
        obj_del(c, o);
    }
    /* TODO(clementina): move, resize, maximizar y tamaños mínimo/máximo pedidos por el
     * cliente se aceptan y se ignoran: la geometría la decide solo el compositor. */
}

static void on_seat(wls_client_t *c, wls_obj_t *o, uint32_t op, sot_wl_args_t a)
{
    REQUIRE(op == WL_SEAT_GET_KEYBOARD || op == WL_SEAT_GET_POINTER || op == WL_SEAT_RELEASE, "wl_seat: sin touch");
    if (op == WL_SEAT_RELEASE) {
        obj_del(c, o);
        return;
    }
    uint32_t new_id = sot_wl_get_u32(&a);
    REQUIRE(!a.bad, "wl_seat: mensaje corto");
    if (op == WL_SEAT_GET_KEYBOARD) {
        sot_wl_msg_t m;
        REQUIRE(!c->keyboard_id && obj_new(c, new_id, T_KEYBOARD, NO_SLOT), "get_keyboard: id invalido");
        c->keyboard_id = new_id;
        sot_wl_begin(&m, new_id, WL_KEYBOARD_EV_KEYMAP);
        sot_wl_u32(&m, WL_KEYBOARD_KEYMAP_FORMAT_NO_KEYMAP);    /* sin fd, tamaño 0: ver sot/wl.h */
        sot_wl_u32(&m, 0);
        emit(c, &m);
        if (o->version >= WL_KEYBOARD_REPEAT_SINCE) {
            sot_wl_begin(&m, new_id, WL_KEYBOARD_EV_REPEAT_INFO);
            sot_wl_u32(&m, 0);                  /* el cliente no repite: las repeticiones del teclado ya le */
            sot_wl_u32(&m, 0);                  /* llegan como pulsaciones */
            emit(c, &m);
        }
    } else {
        REQUIRE(!c->pointer_id && obj_new(c, new_id, T_POINTER, NO_SLOT), "get_pointer: id invalido");
        c->pointer_id = new_id;
        c->pointer_version = o->version;
    }
    if (c->ops->seat_changed) {
        c->ops->seat_changed(c->ctx);
    }
}

static void on_keyboard(wls_client_t *c, wls_obj_t *o, uint32_t op, sot_wl_args_t a)
{
    (void)a;
    REQUIRE(op == WL_KEYBOARD_RELEASE, "wl_keyboard: opcode");
    c->keyboard_id = 0;
    obj_del(c, o);
}

/* set_cursor se acepta y se ignora: el cursor lo dibuja siempre el compositor. */
static void on_pointer(wls_client_t *c, wls_obj_t *o, uint32_t op, sot_wl_args_t a)
{
    (void)a;
    REQUIRE(op == WL_POINTER_SET_CURSOR || op == WL_POINTER_RELEASE, "wl_pointer: opcode");
    if (op == WL_POINTER_RELEASE) {
        c->pointer_id = 0;
        obj_del(c, o);
    }
}

/* ------------------------------------------------------------------ */
/* Despacho                                                            */
/* ------------------------------------------------------------------ */

static void on_transport(wls_client_t *c, const sot_wl_msg_t *m, uint32_t op)
{
    REQUIRE(op == SOT_WL_TRANSPORT_RESET && m->n == 2, "objeto 0: pedido de transporte desconocido");
    drop_everything(c);
    c->resets++;
}

static void handle(wls_client_t *c, const sot_wl_msg_t *m)
{
    uint32_t object = m->w[0];
    uint32_t op = m->w[1] & 0xffffu;
    sot_wl_args_t a = sot_wl_args(m);

    if (object == SOT_WL_OBJ_TRANSPORT) {
        on_transport(c, m, op);
        return;
    }
    if (object == 1) {
        on_display(c, op, a);
        return;
    }
    wls_obj_t *o = obj_find(c, object);
    REQUIRE(o, "objeto inexistente");

    switch (o->type) {
    case T_REGISTRY:
        on_registry(c, o, op, a);
        break;
    case T_COMPOSITOR:
        on_compositor(c, o, op, a);
        break;
    case T_REGION:
        on_region(c, o, op, a);
        break;
    case T_SHM:
        on_shm(c, o, op, a);
        break;
    case T_POOL:
        on_shm_pool(c, o, op, a);
        break;
    case T_BUFFER:
        on_buffer(c, o, op, a);
        break;
    case T_SURFACE:
        on_surface(c, o, op, a);
        break;
    case T_WM_BASE:
        on_wm_base(c, o, op, a);
        break;
    case T_XDG_SURFACE:
        on_xdg_surface(c, o, op, a);
        break;
    case T_TOPLEVEL:
        on_toplevel(c, o, op, a);
        break;
    case T_SEAT:
        on_seat(c, o, op, a);
        break;
    case T_KEYBOARD:
        on_keyboard(c, o, op, a);
        break;
    case T_POINTER:
        on_pointer(c, o, op, a);
        break;
    default:
        REQUIRE(0, "objeto de tipo inesperado");
    }
}

void wls_init(wls_client_t *c, void *ctrl, uint32_t ring_bytes, uint32_t shm_size, const wls_ops_t *ops, void *ctx)
{
    memset(c, 0, sizeof *c);
    sot_duplex_open(&c->io, ctrl, ring_bytes, 1);
    c->shm_size = shm_size;
    c->ops = ops;
    c->ctx = ctx;
    c->serial = 1;
}

void wls_pump(wls_client_t *c)
{
    static sot_wl_msg_t m;      /* 4 KiB: fuera de la pila; el compositor es de un solo hilo */
    for (int budget = WLS_PUMP_BUDGET; budget > 0 && !c->dead; budget--) {
        int r = sot_wl_recv(&c->io.rx, &m);
        if (r == 0) break;
        if (r < 0) {
            stop_client(c, "encabezado de mensaje invalido");
            break;
        }
        handle(c, &m);
    }
}

bool wls_backlog(const wls_client_t *c)
{
    return !c->dead && sot_ring_used(&c->io.rx) >= 8;
}

bool wls_take_notify(wls_client_t *c)
{
    bool pending = c->notify;
    c->notify = false;
    return pending;
}

/* ------------------------------------------------------------------ */
/* Eventos de ventana y de entrada                                     */
/* ------------------------------------------------------------------ */

static wls_surface_t *window(wls_client_t *c, int slot)
{
    if (c->dead || slot < 0 || slot >= WLS_MAX_SURFACES || !c->surf[slot].toplevel_id) return NULL;
    return &c->surf[slot];
}

void wls_configure(wls_client_t *c, int slot, int w, int h, bool activated)
{
    wls_surface_t *s = window(c, slot);
    if (!s || w <= 0 || h <= 0) return;
    sot_wl_msg_t m;
    uint32_t states[1] = { XDG_TOPLEVEL_STATE_ACTIVATED };
    s->conf_w = w;
    s->conf_h = h;
    sot_wl_begin(&m, s->toplevel_id, XDG_TOPLEVEL_EV_CONFIGURE);
    sot_wl_u32(&m, (uint32_t)w);
    sot_wl_u32(&m, (uint32_t)h);
    sot_wl_array(&m, states, activated ? 4 : 0);
    emit(c, &m);
    emit_u32(c, s->xdg_id, XDG_SURFACE_EV_CONFIGURE, c->serial++);
}

static void send_modifiers(wls_client_t *c, uint32_t mods)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, c->keyboard_id, WL_KEYBOARD_EV_MODIFIERS);
    sot_wl_u32(&m, c->serial++);
    sot_wl_u32(&m, mods);       /* depressed */
    sot_wl_u32(&m, 0);          /* latched */
    sot_wl_u32(&m, 0);          /* locked */
    sot_wl_u32(&m, 0);          /* group */
    emit(c, &m);
}

void wls_keyboard_enter(wls_client_t *c, int slot, uint32_t mods)
{
    wls_surface_t *s = window(c, slot);
    if (!s || !c->keyboard_id) return;
    sot_wl_msg_t m;
    sot_wl_begin(&m, c->keyboard_id, WL_KEYBOARD_EV_ENTER);
    sot_wl_u32(&m, c->serial++);
    sot_wl_u32(&m, s->surface_id);
    sot_wl_array(&m, 0, 0);     /* ninguna tecla apretada al entrar */
    emit(c, &m);
    send_modifiers(c, mods);
}

void wls_keyboard_leave(wls_client_t *c, int slot)
{
    wls_surface_t *s = window(c, slot);
    if (!s || !c->keyboard_id) return;
    sot_wl_msg_t m;
    sot_wl_begin(&m, c->keyboard_id, WL_KEYBOARD_EV_LEAVE);
    sot_wl_u32(&m, c->serial++);
    sot_wl_u32(&m, s->surface_id);
    emit(c, &m);
}

void wls_keyboard_modifiers(wls_client_t *c, uint32_t mods)
{
    if (c->dead || !c->keyboard_id) return;
    send_modifiers(c, mods);
}

void wls_keyboard_key(wls_client_t *c, uint32_t code, bool pressed)
{
    if (c->dead || !c->keyboard_id) return;
    sot_wl_msg_t m;
    sot_wl_begin(&m, c->keyboard_id, WL_KEYBOARD_EV_KEY);
    sot_wl_u32(&m, c->serial++);
    sot_wl_u32(&m, c->time++);
    sot_wl_u32(&m, code);
    sot_wl_u32(&m, pressed ? 1 : 0);
    emit(c, &m);
}

static void pointer_frame(wls_client_t *c)
{
    if (c->pointer_version < WL_POINTER_FRAME_SINCE) return;
    sot_wl_msg_t m;
    sot_wl_begin(&m, c->pointer_id, WL_POINTER_EV_FRAME);
    emit(c, &m);
}

void wls_pointer_enter(wls_client_t *c, int slot, int x, int y)
{
    wls_surface_t *s = window(c, slot);
    if (!s || !c->pointer_id) return;
    sot_wl_msg_t m;
    sot_wl_begin(&m, c->pointer_id, WL_POINTER_EV_ENTER);
    sot_wl_u32(&m, c->serial++);
    sot_wl_u32(&m, s->surface_id);
    sot_wl_u32(&m, sot_wl_fixed_from_int(x));
    sot_wl_u32(&m, sot_wl_fixed_from_int(y));
    emit(c, &m);
    pointer_frame(c);
}

void wls_pointer_leave(wls_client_t *c, int slot)
{
    wls_surface_t *s = window(c, slot);
    if (!s || !c->pointer_id) return;
    sot_wl_msg_t m;
    sot_wl_begin(&m, c->pointer_id, WL_POINTER_EV_LEAVE);
    sot_wl_u32(&m, c->serial++);
    sot_wl_u32(&m, s->surface_id);
    emit(c, &m);
    pointer_frame(c);
}

void wls_pointer_motion(wls_client_t *c, int x, int y)
{
    if (c->dead || !c->pointer_id) return;
    sot_wl_msg_t m;
    sot_wl_begin(&m, c->pointer_id, WL_POINTER_EV_MOTION);
    sot_wl_u32(&m, c->time++);
    sot_wl_u32(&m, sot_wl_fixed_from_int(x));
    sot_wl_u32(&m, sot_wl_fixed_from_int(y));
    emit(c, &m);
    pointer_frame(c);
}

void wls_pointer_button(wls_client_t *c, uint32_t button, bool pressed)
{
    if (c->dead || !c->pointer_id) return;
    sot_wl_msg_t m;
    sot_wl_begin(&m, c->pointer_id, WL_POINTER_EV_BUTTON);
    sot_wl_u32(&m, c->serial++);
    sot_wl_u32(&m, c->time++);
    sot_wl_u32(&m, button);
    sot_wl_u32(&m, pressed ? WL_POINTER_BUTTON_STATE_PRESSED : WL_POINTER_BUTTON_STATE_RELEASED);
    emit(c, &m);
    pointer_frame(c);
}

void wls_pointer_axis(wls_client_t *c, int steps)
{
    if (c->dead || !c->pointer_id) return;
    sot_wl_msg_t m;
    sot_wl_begin(&m, c->pointer_id, WL_POINTER_EV_AXIS);
    sot_wl_u32(&m, c->time++);
    sot_wl_u32(&m, WL_POINTER_AXIS_VERTICAL_SCROLL);
    sot_wl_u32(&m, sot_wl_fixed_from_int(steps * 10));
    emit(c, &m);
    pointer_frame(c);
}

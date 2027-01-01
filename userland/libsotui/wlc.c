/* SPDX-License-Identifier: MIT
 * wlc · ver wlc.h.
 */
#include <microkit.h>
#include <string.h>
#include "wlc.h"

/* IDs de objeto elegidos por el cliente (fijos: una sola ventana). */
enum { ID_DISPLAY = 1, ID_REGISTRY = 2, ID_COMP = 3, ID_SHM = 4, ID_WM = 5, ID_SEAT = 6, ID_POOL = 7,
       ID_SURFACE = 8, ID_XDG = 9, ID_TOP = 10, ID_KBD = 11, ID_BUFFER = 12, ID_PTR = 13 };

/* ------------------------------------------------------------------ */
/* Pedidos                                                             */
/* ------------------------------------------------------------------ */

static void tx(wlc_t *c, sot_wl_msg_t *m)
{
    sot_wl_send(&c->io.tx, m);
}

static void request_u32(wlc_t *c, uint32_t object, uint32_t opcode, uint32_t value)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, object, opcode);
    sot_wl_u32(&m, value);
    tx(c, &m);
}

static void request_str(wlc_t *c, uint32_t object, uint32_t opcode, const char *text)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, object, opcode);
    sot_wl_str(&m, text);
    tx(c, &m);
}

static void request_empty(wlc_t *c, uint32_t object, uint32_t opcode)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, object, opcode);
    tx(c, &m);
}

void wlc_init(wlc_t *c, void *ctrl, uint32_t ctrl_size, void *shm, uint32_t shm_size, unsigned ch,
              const char *title, const char *app_id)
{
    memset(c, 0, sizeof *c);
    sot_duplex_open(&c->io, ctrl, ctrl_size, 0);
    c->shm = (uint32_t *)shm;
    c->shm_size = shm_size;
    c->ch = ch;
    c->title = title;
    c->app_id = app_id;
    request_u32(c, ID_DISPLAY, WL_DISPLAY_GET_REGISTRY, ID_REGISTRY);
    microkit_notify(ch);
}

static void bind(wlc_t *c, uint32_t name, const char *iface, uint32_t ver, uint32_t id)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, ID_REGISTRY, WL_REGISTRY_BIND);
    sot_wl_u32(&m, name);
    sot_wl_str(&m, iface);
    sot_wl_u32(&m, ver);
    sot_wl_u32(&m, id);
    tx(c, &m);
}

static void create_window(wlc_t *c)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, ID_SHM, WL_SHM_CREATE_POOL);
    sot_wl_u32(&m, ID_POOL);
    sot_wl_u32(&m, c->shm_size);
    tx(c, &m);
    request_u32(c, ID_COMP, WL_COMPOSITOR_CREATE_SURFACE, ID_SURFACE);
    sot_wl_begin(&m, ID_WM, XDG_WM_BASE_GET_XDG_SURFACE);
    sot_wl_u32(&m, ID_XDG);
    sot_wl_u32(&m, ID_SURFACE);
    tx(c, &m);
    request_u32(c, ID_XDG, XDG_SURFACE_GET_TOPLEVEL, ID_TOP);
    request_str(c, ID_TOP, XDG_TOPLEVEL_SET_APP_ID, c->app_id);
    request_str(c, ID_TOP, XDG_TOPLEVEL_SET_TITLE, c->title);
    request_u32(c, ID_SEAT, WL_SEAT_GET_KEYBOARD, ID_KBD);
    request_u32(c, ID_SEAT, WL_SEAT_GET_POINTER, ID_PTR);
    request_empty(c, ID_SURFACE, WL_SURFACE_COMMIT);
}

void wlc_set_title(wlc_t *c, const char *title)
{
    c->title = title;
    if (c->stage < 1) return;
    request_str(c, ID_TOP, XDG_TOPLEVEL_SET_TITLE, title);
    microkit_notify(c->ch);
}

/* ------------------------------------------------------------------ */
/* Eventos                                                             */
/* ------------------------------------------------------------------ */

static void on_global(wlc_t *c, sot_wl_args_t a)
{
    char iface[32];
    uint32_t name = sot_wl_get_u32(&a);
    sot_wl_get_str(&a, iface, sizeof iface);
    uint32_t ver = sot_wl_get_u32(&a);
    if (a.bad) return;
    if (!strcmp(iface, "wl_compositor")) {
        c->g_comp = name;
        bind(c, name, iface, ver, ID_COMP);
    } else if (!strcmp(iface, "wl_shm")) {
        c->g_shm = name;
        bind(c, name, iface, ver, ID_SHM);
    } else if (!strcmp(iface, "xdg_wm_base")) {
        c->g_wm = name;
        bind(c, name, iface, ver, ID_WM);
    } else if (!strcmp(iface, "wl_seat")) {
        c->g_seat = name;
        bind(c, name, iface, ver, ID_SEAT);
    }
    if (c->stage == 0 && c->g_comp && c->g_shm && c->g_wm && c->g_seat) {
        c->stage = 1;
        create_window(c);
    }
}

/* El compositor fijó un tamaño: se acusa y se arma el buffer de esa medida.
 * Devuelve true si hay una superficie nueva para dibujar. */
static bool on_configure(wlc_t *c, sot_wl_args_t a)
{
    sot_wl_msg_t m;
    uint32_t serial = sot_wl_get_u32(&a);
    int w = c->pend_w;
    int h = c->pend_h;
    request_u32(c, ID_XDG, XDG_SURFACE_ACK_CONFIGURE, serial);
    if (w <= 0 || h <= 0 || (uint64_t)w * (uint64_t)h * 4 > c->shm_size) return false;
    if (c->configured) {
        request_empty(c, ID_BUFFER, WL_BUFFER_DESTROY);
    }
    sot_wl_begin(&m, ID_POOL, WL_SHM_POOL_CREATE_BUFFER);
    sot_wl_u32(&m, ID_BUFFER);
    sot_wl_u32(&m, 0);
    sot_wl_u32(&m, (uint32_t)w);
    sot_wl_u32(&m, (uint32_t)h);
    sot_wl_u32(&m, (uint32_t)w * 4);
    sot_wl_u32(&m, WL_SHM_FORMAT_XRGB8888);
    tx(c, &m);
    c->surf = (gfx_surf_t){ c->shm, w, h, w };
    c->configured = true;
    return true;
}

static unsigned on_keyboard(wlc_t *c, uint32_t op, sot_wl_args_t a)
{
    if (op == WL_KEYBOARD_EV_KEY) {
        (void)sot_wl_get_u32(&a);               /* serial */
        (void)sot_wl_get_u32(&a);               /* time */
        uint32_t code = sot_wl_get_u32(&a);
        uint32_t state = sot_wl_get_u32(&a);
        if (a.bad || c->kt - c->kh >= WLC_QUEUE) return 0;
        c->keys[c->kt++ % WLC_QUEUE] = (wlc_key_t){ code, state, c->mods };
        return WLC_EV_KEY;
    }
    if (op == WL_KEYBOARD_EV_MODIFIERS) {
        (void)sot_wl_get_u32(&a);
        c->mods = sot_wl_get_u32(&a);
        return 0;
    }
    if (op == WL_KEYBOARD_EV_ENTER || op == WL_KEYBOARD_EV_LEAVE) {
        c->focused = op == WL_KEYBOARD_EV_ENTER;
        return WLC_EV_FOCUS;
    }
    return 0;
}

static unsigned on_pointer(wlc_t *c, uint32_t op, sot_wl_args_t a)
{
    if (op == WL_POINTER_EV_ENTER) {
        (void)sot_wl_get_u32(&a);               /* serial */
        (void)sot_wl_get_u32(&a);               /* superficie: hay una sola */
        c->pointer_x = sot_wl_fixed_to_int(sot_wl_get_u32(&a));
        c->pointer_y = sot_wl_fixed_to_int(sot_wl_get_u32(&a));
        c->pointer_inside = !a.bad;
        return WLC_EV_POINTER;
    }
    if (op == WL_POINTER_EV_LEAVE) {
        c->pointer_inside = false;
        return WLC_EV_POINTER;
    }
    if (op == WL_POINTER_EV_MOTION) {
        (void)sot_wl_get_u32(&a);               /* time */
        int x = sot_wl_fixed_to_int(sot_wl_get_u32(&a));
        int y = sot_wl_fixed_to_int(sot_wl_get_u32(&a));
        if (a.bad) return 0;
        c->pointer_x = x;
        c->pointer_y = y;
        return WLC_EV_POINTER;
    }
    if (op == WL_POINTER_EV_BUTTON) {
        (void)sot_wl_get_u32(&a);               /* serial */
        (void)sot_wl_get_u32(&a);               /* time */
        uint32_t button = sot_wl_get_u32(&a);
        uint32_t state = sot_wl_get_u32(&a);
        if (a.bad || c->ch_tail - c->ch_head >= WLC_QUEUE) return 0;
        c->clicks[c->ch_tail++ % WLC_QUEUE] = (wlc_click_t){ c->pointer_x, c->pointer_y, button,
                                                             state == WL_POINTER_BUTTON_STATE_PRESSED };
        return WLC_EV_POINTER;
    }
    return 0;                                   /* axis, frame */
}

unsigned wlc_dispatch(wlc_t *c)
{
    unsigned out = 0;
    sot_wl_msg_t m;
    bool sent = false;
    while (sot_wl_recv(&c->io.rx, &m) == 1) {
        uint32_t oid = m.w[0];
        uint32_t op = m.w[1] & 0xffffu;
        sot_wl_args_t a = sot_wl_args(&m);
        if (oid == ID_REGISTRY && op == WL_REGISTRY_EV_GLOBAL) {
            on_global(c, a);
            sent = true;
        } else if (oid == ID_TOP && op == XDG_TOPLEVEL_EV_CONFIGURE) {
            c->pend_w = (int)sot_wl_get_u32(&a);
            c->pend_h = (int)sot_wl_get_u32(&a);
        } else if (oid == ID_XDG && op == XDG_SURFACE_EV_CONFIGURE) {
            if (on_configure(c, a)) {
                out |= WLC_EV_CONFIGURED;
            }
            sent = true;
        } else if (oid == ID_KBD) {
            out |= on_keyboard(c, op, a);
        } else if (oid == ID_PTR) {
            out |= on_pointer(c, op, a);
        }
        /* release, delete_id, format, capabilities, done: nada que hacer en este cliente */
    }
    if (sent) {
        microkit_notify(c->ch);
    }
    if (c->clip_waiting && c->z_done && __atomic_load_n(&c->z_done->clip_done_seq, __ATOMIC_ACQUIRE) == c->z->clip_req_seq) {
        c->clip_waiting = false;
        out |= WLC_EV_CLIP;
    }
    return out;
}

bool wlc_next_key(wlc_t *c, wlc_key_t *k)
{
    if (c->kh == c->kt) return false;
    *k = c->keys[c->kh++ % WLC_QUEUE];
    return true;
}

bool wlc_next_click(wlc_t *c, wlc_click_t *k)
{
    if (c->ch_head == c->ch_tail) return false;
    *k = c->clicks[c->ch_head++ % WLC_QUEUE];
    return true;
}

void wlc_attach_z(wlc_t *c, void *surf_page, const void *done_page)
{
    c->z = surf_page;
    c->z_done = done_page;
    if (!c->z) return;
    memset(c->z, 0, sizeof *c->z);
    c->z->version = Z_SURFACE_VERSION;
    c->z->magic = Z_SURFACE_MAGIC;
}

/* Describe la superficie en la página de z-core: un buffer, al principio de la región.
 * `commit_seq` va al final: publica lo anterior. */
static void publish_surface(wlc_t *c)
{
    if (!c->z) return;
    z_surface_ctrl_t *s = &c->z->surface[0];
    s->surface_id = ID_SURFACE;
    s->num_bufs = 1;
    s->buf_offset[0] = 0;
    s->width = (uint32_t)c->surf.w;
    s->height = (uint32_t)c->surf.h;
    s->stride = (uint32_t)c->surf.w * 4u;
    s->format = Z_FORMAT_XRGB8888;
    s->active_buf_idx = 0;
    s->damage_x = 0;
    s->damage_y = 0;
    s->damage_w = s->width;
    s->damage_h = s->height;
    __atomic_store_n(&s->commit_seq, s->commit_seq + 1u, __ATOMIC_RELEASE);
}

void wlc_clip_offer(wlc_t *c, const void *data, uint32_t len)
{
    if (!c->z) return;
    len = len < Z_CLIP_MAX ? len : Z_CLIP_MAX;
    memcpy(c->z->clip_offer, data, len);
    c->z->clip_offer_len = len;
    __atomic_store_n(&c->z->clip_offer_seq, c->z->clip_offer_seq + 1u, __ATOMIC_RELEASE);
    microkit_notify(c->ch);
}

void wlc_clip_request(wlc_t *c)
{
    if (!c->z) return;
    c->clip_waiting = true;
    __atomic_store_n(&c->z->clip_req_seq, c->z->clip_req_seq + 1u, __ATOMIC_RELEASE);
    microkit_notify(c->ch);
}

uint32_t wlc_clip_take(wlc_t *c, uint8_t out[Z_CLIP_MAX])
{
    if (!c->z_done) return 0;
    uint32_t len = __atomic_load_n(&c->z_done->clip_len, __ATOMIC_ACQUIRE);
    len = len < Z_CLIP_MAX ? len : Z_CLIP_MAX;
    memcpy(out, c->z_done->clip, len);
    return len;
}

void wlc_commit(wlc_t *c)
{
    if (!c->configured) return;
    sot_wl_msg_t m;
    publish_surface(c);
    sot_wl_begin(&m, ID_SURFACE, WL_SURFACE_ATTACH);
    sot_wl_u32(&m, ID_BUFFER);
    sot_wl_u32(&m, 0);
    sot_wl_u32(&m, 0);
    tx(c, &m);
    sot_wl_begin(&m, ID_SURFACE, WL_SURFACE_DAMAGE_BUFFER);
    sot_wl_u32(&m, 0);
    sot_wl_u32(&m, 0);
    sot_wl_u32(&m, (uint32_t)c->surf.w);
    sot_wl_u32(&m, (uint32_t)c->surf.h);
    tx(c, &m);
    request_empty(c, ID_SURFACE, WL_SURFACE_COMMIT);
    microkit_notify(c->ch);
}

/* SPDX-License-Identifier: MIT */
#include <microkit.h>
#include <string.h>
#include "wlc.h"

/* IDs de objeto elegidos por el cliente (fijos: una sola ventana). */
enum { ID_DISPLAY = 1, ID_REGISTRY = 2, ID_COMP = 3, ID_SHM = 4, ID_WM = 5, ID_SEAT = 6, ID_POOL = 7,
       ID_SURFACE = 8, ID_XDG = 9, ID_TOP = 10, ID_KBD = 11, ID_BUFFER = 12 };

static void tx(wlc_t *c, sot_wl_msg_t *m)
{
    sot_wl_send(&c->io.tx, m);
}

void wlc_init(wlc_t *c, void *ctrl, uint32_t ctrl_size, void *shm, uint32_t shm_size, unsigned ch,
              const char *title, const char *app_id)
{
    memset(c, 0, sizeof *c);
    sot_duplex_open(&c->io, ctrl, ctrl_size, 0);
    c->shm = (uint32_t *)shm; c->shm_size = shm_size; c->ch = ch;
    c->title = title; c->app_id = app_id;
    sot_wl_msg_t m;
    sot_wl_begin(&m, ID_DISPLAY, WL_DISPLAY_GET_REGISTRY); sot_wl_u32(&m, ID_REGISTRY); tx(c, &m);
    microkit_notify(ch);
}

static void bind(wlc_t *c, uint32_t name, const char *iface, uint32_t ver, uint32_t id)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, ID_REGISTRY, WL_REGISTRY_BIND);
    sot_wl_u32(&m, name); sot_wl_str(&m, iface); sot_wl_u32(&m, ver); sot_wl_u32(&m, id);
    tx(c, &m);
}

static void create_window(wlc_t *c)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, ID_SHM, WL_SHM_CREATE_POOL); sot_wl_u32(&m, ID_POOL); sot_wl_u32(&m, c->shm_size); tx(c, &m);
    sot_wl_begin(&m, ID_COMP, WL_COMPOSITOR_CREATE_SURFACE); sot_wl_u32(&m, ID_SURFACE); tx(c, &m);
    sot_wl_begin(&m, ID_WM, XDG_WM_BASE_GET_XDG_SURFACE); sot_wl_u32(&m, ID_XDG); sot_wl_u32(&m, ID_SURFACE); tx(c, &m);
    sot_wl_begin(&m, ID_XDG, XDG_SURFACE_GET_TOPLEVEL); sot_wl_u32(&m, ID_TOP); tx(c, &m);
    sot_wl_begin(&m, ID_TOP, XDG_TOPLEVEL_SET_APP_ID); sot_wl_str(&m, c->app_id); tx(c, &m);
    sot_wl_begin(&m, ID_TOP, XDG_TOPLEVEL_SET_TITLE); sot_wl_str(&m, c->title); tx(c, &m);
    sot_wl_begin(&m, ID_SEAT, WL_SEAT_GET_KEYBOARD); sot_wl_u32(&m, ID_KBD); tx(c, &m);
    sot_wl_begin(&m, ID_SURFACE, WL_SURFACE_COMMIT); tx(c, &m);
}

void wlc_set_title(wlc_t *c, const char *title)
{
    sot_wl_msg_t m;
    c->title = title;
    if (c->stage < 1) return;
    sot_wl_begin(&m, ID_TOP, XDG_TOPLEVEL_SET_TITLE); sot_wl_str(&m, title); tx(c, &m);
    microkit_notify(c->ch);
}

unsigned wlc_dispatch(wlc_t *c)
{
    unsigned out = 0;
    sot_wl_msg_t m;
    bool sent = false;
    static int pend_w, pend_h;
    while (sot_wl_recv(&c->io.rx, &m) == 1) {
        uint32_t oid = m.w[0], op = m.w[1] & 0xffffu;
        sot_wl_args_t a = sot_wl_args(&m);
        if (oid == ID_REGISTRY && op == WL_REGISTRY_EV_GLOBAL) {
            char iface[32];
            uint32_t name = sot_wl_get_u32(&a);
            sot_wl_get_str(&a, iface, sizeof iface);
            uint32_t ver = sot_wl_get_u32(&a);
            if (a.bad) continue;
            if (!strcmp(iface, "wl_compositor")) { c->g_comp = name; bind(c, name, iface, ver, ID_COMP); }
            else if (!strcmp(iface, "wl_shm")) { c->g_shm = name; bind(c, name, iface, ver, ID_SHM); }
            else if (!strcmp(iface, "xdg_wm_base")) { c->g_wm = name; bind(c, name, iface, ver, ID_WM); }
            else if (!strcmp(iface, "wl_seat")) { c->g_seat = name; bind(c, name, iface, ver, ID_SEAT); }
            if (c->stage == 0 && c->g_comp && c->g_shm && c->g_wm && c->g_seat) {
                c->stage = 1;
                create_window(c);
            }
            sent = true;
        } else if (oid == ID_TOP && op == XDG_TOPLEVEL_EV_CONFIGURE) {
            pend_w = (int)sot_wl_get_u32(&a);
            pend_h = (int)sot_wl_get_u32(&a);
        } else if (oid == ID_XDG && op == XDG_SURFACE_EV_CONFIGURE) {
            uint32_t serial = sot_wl_get_u32(&a);
            sot_wl_msg_t r;
            sot_wl_begin(&r, ID_XDG, XDG_SURFACE_ACK_CONFIGURE); sot_wl_u32(&r, serial); tx(c, &r);
            int w = pend_w, h = pend_h;
            if (w > 0 && h > 0 && (uint64_t)w * (uint64_t)h * 4 <= c->shm_size) {
                if (c->configured) { sot_wl_begin(&r, ID_BUFFER, WL_BUFFER_DESTROY); tx(c, &r); }
                sot_wl_begin(&r, ID_POOL, WL_SHM_POOL_CREATE_BUFFER);
                sot_wl_u32(&r, ID_BUFFER); sot_wl_u32(&r, 0); sot_wl_u32(&r, (uint32_t)w); sot_wl_u32(&r, (uint32_t)h);
                sot_wl_u32(&r, (uint32_t)w * 4); sot_wl_u32(&r, WL_SHM_FORMAT_XRGB8888);
                tx(c, &r);
                c->surf = (gfx_surf_t){ c->shm, w, h, w };
                c->configured = true;
                out |= WLC_EV_CONFIGURED;
            }
            sent = true;
        } else if (oid == ID_KBD && op == WL_KEYBOARD_EV_KEY) {
            (void)sot_wl_get_u32(&a); (void)sot_wl_get_u32(&a);
            uint32_t code = sot_wl_get_u32(&a), state = sot_wl_get_u32(&a);
            if (!a.bad && c->kt - c->kh < 32) {
                c->keys[c->kt++ % 32] = (wlc_key_t){ code, state, c->mods };
                out |= WLC_EV_KEY;
            }
        } else if (oid == ID_KBD && op == WL_KEYBOARD_EV_MODIFIERS) {
            (void)sot_wl_get_u32(&a);
            c->mods = sot_wl_get_u32(&a);
        } else if (oid == ID_KBD && (op == WL_KEYBOARD_EV_ENTER || op == WL_KEYBOARD_EV_LEAVE)) {
            c->focused = (op == WL_KEYBOARD_EV_ENTER);
            out |= WLC_EV_FOCUS;
        }
        /* release, delete_id, format, capabilities, done: nada que hacer en este cliente */
    }
    if (sent) microkit_notify(c->ch);
    return out;
}

bool wlc_next_key(wlc_t *c, wlc_key_t *k)
{
    if (c->kh == c->kt) return false;
    *k = c->keys[c->kh++ % 32];
    return true;
}

void wlc_commit(wlc_t *c)
{
    if (!c->configured) return;
    sot_wl_msg_t m;
    sot_wl_begin(&m, ID_SURFACE, WL_SURFACE_ATTACH); sot_wl_u32(&m, ID_BUFFER); sot_wl_u32(&m, 0); sot_wl_u32(&m, 0); tx(c, &m);
    sot_wl_begin(&m, ID_SURFACE, WL_SURFACE_DAMAGE_BUFFER);
    sot_wl_u32(&m, 0); sot_wl_u32(&m, 0); sot_wl_u32(&m, (uint32_t)c->surf.w); sot_wl_u32(&m, (uint32_t)c->surf.h); tx(c, &m);
    sot_wl_begin(&m, ID_SURFACE, WL_SURFACE_COMMIT); tx(c, &m);
    microkit_notify(c->ch);
}

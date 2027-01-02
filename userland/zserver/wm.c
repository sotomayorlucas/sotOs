/* SPDX-License-Identifier: MIT
 * wm · ver wm.h.
 */
#include <string.h>
#include "wm.h"

void wm_init(wm_t *w)
{
    memset(w, 0, sizeof *w);
    w->prev_focus = -1;
}

static scene_t *here(wm_t *w)
{
    return &w->ws[w->current];
}

static int find(const wm_t *w, uint32_t gid)
{
    for (int i = 0; gid != 0 && i < SCENE_MAX_WIN; i++) {
        if (w->gid[i] == gid) return i;
    }
    return -1;
}

/* Primera ventana del operador que puede tener el foco en ese escritorio (no el overlay). */
static int operator_window(const wm_t *w, const scene_t *s)
{
    for (int id = 0; id < SCENE_MAX_WIN; id++) {
        const scene_win_t *win = &s->win[id];
        if (win->used && win->visible && win->focusable && win->kind != SCENE_OVERLAY && w->trust[id] == Z_TRUST_OPERATOR) return id;
    }
    return -1;
}

static int overlay_window(const scene_t *s)
{
    for (int id = 0; id < SCENE_MAX_WIN; id++) {
        if (s->win[id].used && s->win[id].kind == SCENE_OVERLAY) return id;
    }
    return -1;
}

static void set_focus(scene_t *s, int id)
{
    s->focus = id;
    if (id >= 0) {
        scene_raise(s, id);
    }
}

static void toggle_overlay(wm_t *w)
{
    scene_t *s = here(w);
    int overlay = overlay_window(s);
    if (overlay < 0) return;
    bool show = !s->win[overlay].visible;
    scene_set_visible(s, overlay, show);
    if (show) {
        w->prev_focus = s->focus;
        set_focus(s, overlay);
    } else {
        int back = w->prev_focus;
        bool usable = back >= 0 && s->win[back].used && s->win[back].visible && s->win[back].focusable;
        set_focus(s, usable ? back : operator_window(w, s));
    }
}

/* ---- altas y bajas ---- */

static void adopt(wm_t *w, int id, const z_wm_event_t *e)
{
    unsigned ws = (e->wm_flags >> WM_F_WS_SHIFT) & WM_F_WS_MASK;
    scene_t *s = &w->ws[ws];
    scene_kind_t kind = (scene_kind_t)((e->wm_flags >> WM_F_KIND_SHIFT) & WM_F_KIND_MASK);
    if (kind > SCENE_OVERLAY) {
        kind = SCENE_TILED;
    }
    s->win[id] = (scene_win_t){ .used = true, .visible = (e->wm_flags & WM_F_SHOWN) != 0, .focusable = true,
                                .moved = (e->wm_flags & WM_F_MOVED) != 0, .kind = kind, .outer = { e->x, e->y, e->w, e->h },
                                .rank = (int)((e->wm_flags >> WM_F_RANK_SHIFT) & WM_F_RANK_MASK) };
    /* El reparto y la división de ese escritorio viajan repetidos en cada una de sus ventanas: se
     * toman de la que llegue. Un valor que no sirve se ignora y queda el de arranque. */
    scene_layout_t layout = (scene_layout_t)((e->wm_flags >> WM_F_LAYOUT_SHIFT) & WM_F_LAYOUT_MASK);
    int split = (int)((e->wm_flags >> WM_F_SPLIT_SHIFT) & WM_F_SPLIT_MASK);
    if (layout < SCENE_LAYOUTS) {
        s->layout = layout;
    }
    if (split >= SCENE_SPLIT_MIN && split <= s->screen_w - SCENE_SPLIT_MIN) {
        s->split = split;
    }
    s->z[s->nz++] = id;                     /* llegan del fondo hacia arriba */
    if (kind == SCENE_FLOATING) {
        s->floats++;
    }
    if (e->flags & Z_SURF_FOCUS) {
        s->focus = id;
    }
    w->where[id] = (uint8_t)ws;
}

static void place(wm_t *w, int id, const z_wm_event_t *e)
{
    scene_t *s = here(w);
    bool shown = e->a == Z_ROLE_FLOATING && e->w > 0 && e->h > 0 ? scene_show_floating(s, id, e->w, e->h)
                                                                  : scene_show(s, id, e->a == Z_ROLE_FLOATING ? SCENE_FLOATING : SCENE_TILED);
    if (!shown) return;
    w->where[id] = (uint8_t)w->current;
    if (s->focus < 0) {
        set_focus(s, id);
    }
}

static bool on_surface(wm_t *w, const z_wm_event_t *e)
{
    int id = (int)e->order;
    if (e->order >= SCENE_MAX_WIN || e->gid == 0 || w->gid[id] != 0 || find(w, e->gid) >= 0) return false;
    w->gid[id] = e->gid;
    w->trust[id] = (uint8_t)e->trust_domain;
    if (e->flags & Z_SURF_RESTORE) {
        adopt(w, id, e);
    } else {
        place(w, id, e);
    }
    return true;
}

static bool on_gone(wm_t *w, int id)
{
    scene_t *s = &w->ws[w->where[id]];
    bool had_focus = s->focus == id;
    scene_hide(s, id);
    w->gid[id] = 0;
    if (w->prev_focus == id) {
        w->prev_focus = -1;
    }
    if (had_focus) {
        s->focus = operator_window(w, s);
    }
    return true;
}

/* El rol de overlay (el lanzador) lo concede z-core; acá se lo ubica. */
static bool on_role(wm_t *w, int id, uint32_t role)
{
    scene_t *s = &w->ws[w->where[id]];
    bool overlay = role == Z_ROLE_OVERLAY;
    if (overlay == (s->win[id].kind == SCENE_OVERLAY)) return false;
    bool had_focus = s->focus == id;
    scene_hide(s, id);
    scene_show(s, id, overlay ? SCENE_OVERLAY : SCENE_TILED);
    if (had_focus) {
        s->focus = operator_window(w, s);
    }
    return true;
}

static bool on_dead(wm_t *w, int id)
{
    scene_t *s = &w->ws[w->where[id]];
    s->win[id].focusable = false;
    if (s->focus == id) {
        s->focus = operator_window(w, s);
    }
    return true;
}

/* ---- escritorios ---- */

/* Pasa una ventana a otro escritorio, con el lugar que tenía si no era del mosaico. */
static void move_to(wm_t *w, int id, unsigned to)
{
    scene_t *from = &w->ws[w->where[id]];
    scene_t *dest = &w->ws[to];
    scene_win_t was = from->win[id];
    scene_hide(from, id);
    if (!scene_show(dest, id, was.kind)) return;
    if (was.kind != SCENE_TILED || was.moved) {
        dest->win[id].outer = was.outer;
        dest->win[id].moved = was.moved;
    }
    dest->win[id].visible = was.kind != SCENE_OVERLAY;
    dest->win[id].focusable = was.focusable;
    w->where[id] = (uint8_t)to;
}

static bool on_workspace(wm_t *w, uint32_t to)
{
    if (to >= WM_WORKSPACES || to == w->current) return false;
    int overlay = overlay_window(here(w));
    if (overlay >= 0) {                     /* el lanzador va con el operador */
        move_to(w, overlay, to);
    }
    w->current = to;
    w->prev_focus = -1;
    scene_t *s = here(w);
    if (s->focus < 0 || !s->win[s->focus].used || !s->win[s->focus].visible) {
        int op = operator_window(w, s);
        set_focus(s, op >= 0 ? op : scene_next_focusable(s, -1));
    }
    return true;
}

static bool on_send(wm_t *w, uint32_t to)
{
    scene_t *s = here(w);
    int id = s->focus;
    if (to >= WM_WORKSPACES || to == w->current || id < 0 || s->win[id].kind == SCENE_OVERLAY) return false;
    move_to(w, id, to);
    set_focus(&w->ws[to], id);
    int op = operator_window(w, s);
    set_focus(s, op >= 0 ? op : scene_next_focusable(s, -1));
    return true;
}

/* ---- atajos ---- */

static bool on_shortcut(wm_t *w, const z_wm_event_t *e)
{
    scene_t *s = here(w);
    if (e->a == Z_KEY_ATTENTION) {
        /* z-core ya puso al operador al frente por su cuenta; acá la política se pone al día. */
        int overlay = overlay_window(s);
        if (overlay >= 0 && s->win[overlay].visible) {
            toggle_overlay(w);
        }
        int op = operator_window(w, s);
        for (unsigned k = 0; op < 0 && k < WM_WORKSPACES; k++) {   /* si no está en este escritorio, se va al suyo */
            if (operator_window(w, &w->ws[k]) >= 0) {
                on_workspace(w, k);
                s = here(w);
                op = operator_window(w, s);
            }
        }
        if (op >= 0) {
            scene_attention(s, op);
        }
        w->attention_ack = e->seq;
        return true;
    }
    if (e->a == Z_KEY_NEXT) {
        int next = scene_next_focusable(s, s->focus);
        if (next < 0) return false;
        set_focus(s, next);
        return true;
    }
    if (e->a == Z_KEY_OVERLAY) {
        toggle_overlay(w);
        return true;
    }
    if (e->a == Z_KEY_WORKSPACE) return on_workspace(w, e->b);
    if (e->a == Z_KEY_SEND) return on_send(w, e->b);
    /* Z Server v2: el mosaico y el tamaño. Todo sobre la ventana con foco de este escritorio. */
    int id = s->focus;
    if (e->a == Z_KEY_LAYOUT) return scene_set_layout(s, (scene_layout_t)((s->layout + 1) % SCENE_LAYOUTS));
    if (e->a == Z_KEY_SPLIT && e->b <= Z_DIR_RIGHT) return scene_split_by(s, e->b == Z_DIR_LEFT ? -SCENE_SPLIT_STEP : SCENE_SPLIT_STEP);
    if (id < 0) return false;
    if (e->a == Z_KEY_MASTER) return scene_promote(s, id);
    if (e->a == Z_KEY_TILE) {
        bool in_mosaic = s->win[id].kind == SCENE_TILED && !s->win[id].moved;
        return scene_tile(s, id, !in_mosaic);
    }
    if (e->a == Z_KEY_RESIZE) {
        static const int dw[] = { -SCENE_STEP, SCENE_STEP, 0, 0 }, dh[] = { 0, 0, -SCENE_STEP, SCENE_STEP };
        return e->b <= Z_DIR_DOWN && scene_resize_by(s, id, dw[e->b], dh[e->b]);
    }
    return false;
}

static void reset(wm_t *w, const z_wm_event_t *e)
{
    wm_init(w);
    w->synced = true;
    w->epoch = e->epoch;
    w->current = e->z_order < WM_WORKSPACES ? e->z_order : 0;
    for (unsigned k = 0; k < WM_WORKSPACES; k++) {
        scene_init(&w->ws[k], (int)e->a, (int)e->b);
    }
}

wm_action_t wm_event(wm_t *w, const z_wm_event_t *e)
{
    bool changed = false;
    if (e->type == Z_EV_RESET) {
        reset(w, e);
        w->acked = e->seq;
        return WM_CHANGED;
    }
    if (!w->synced || e->epoch != w->epoch) {       /* de un arranque anterior */
        w->ignored++;
        return WM_NOTHING;
    }
    w->acked = e->seq;
    int id = find(w, e->gid);
    scene_t *s = here(w);
    switch (e->type) {
    case Z_EV_SURFACE:
        changed = on_surface(w, e);
        break;
    case Z_EV_GONE:
        changed = id >= 0 && on_gone(w, id);
        break;
    case Z_EV_ROLE:
        changed = id >= 0 && on_role(w, id, e->a);
        break;
    case Z_EV_DEAD:
        changed = id >= 0 && on_dead(w, id);
        break;
    case Z_EV_PRESS:
        (void)scene_press(s, e->x, e->y);           /* foco, orden y comienzo de arrastre */
        changed = true;
        break;
    case Z_EV_MOTION:
        changed = scene_drag_to(s, e->x, e->y, NULL);
        break;
    case Z_EV_RELEASE:
        scene_drag_end(s);
        break;
    case Z_EV_SHORTCUT:
        changed = on_shortcut(w, e);
        break;
    case Z_EV_TEST:
        return e->a == Z_TEST_CRASH ? WM_TEST_CRASH : e->a == Z_TEST_HANG ? WM_TEST_HANG : WM_NOTHING;
    case Z_EV_PING:
        break;
    default:
        w->ignored++;
    }
    return changed ? WM_CHANGED : WM_NOTHING;
}

void wm_scene(const wm_t *w, z_scene_t *out)
{
    uint32_t n = 0;
    memset(out, 0, sizeof *out);
    out->epoch = w->epoch;
    out->acked_event = w->acked;
    out->attention_ack = w->attention_ack;
    out->workspace = w->current;
    /* El escritorio a la vista va último: queda arriba de los que no se ven. */
    for (unsigned turn = 0; turn < WM_WORKSPACES; turn++) {
        unsigned k = (w->current + 1 + turn) % WM_WORKSPACES;
        const scene_t *s = &w->ws[k];
        for (int i = 0; i < s->nz && n < Z_SCENE_MAX; i++) {
            int id = s->z[i];
            const scene_win_t *win = &s->win[id];
            uint32_t rank = win->rank < 0 ? 0 : (uint32_t)win->rank > WM_F_RANK_MASK ? WM_F_RANK_MASK : (uint32_t)win->rank;
            uint32_t flags = (win->visible ? WM_F_SHOWN : 0) | ((uint32_t)win->kind << WM_F_KIND_SHIFT) | (win->moved ? WM_F_MOVED : 0)
                             | (k << WM_F_WS_SHIFT) | (win->visible && k == w->current ? Z_WIN_VISIBLE : 0)
                             | (rank << WM_F_RANK_SHIFT) | ((uint32_t)s->layout << WM_F_LAYOUT_SHIFT)
                             | (((uint32_t)s->split & WM_F_SPLIT_MASK) << WM_F_SPLIT_SHIFT);
            out->entry[n] = (z_scene_entry_t){ .gid = w->gid[id], .x = win->outer.x, .y = win->outer.y, .w = win->outer.w,
                                               .h = win->outer.h, .z_order = n, .flags = flags };
            n++;
        }
    }
    out->count = n;
    int focus = w->ws[w->current].focus;
    out->focus_gid = focus >= 0 ? w->gid[focus] : 0;
}

void wm_publish(z_scene_t *shared, const z_scene_t *scene)
{
    uint32_t odd = (__atomic_load_n(&shared->seq, __ATOMIC_RELAXED) + 1u) | 1u;
    __atomic_store_n(&shared->seq, odd, __ATOMIC_RELEASE);
    memcpy((uint8_t *)shared + sizeof shared->seq, (const uint8_t *)scene + sizeof scene->seq, sizeof *scene - sizeof scene->seq);
    __atomic_store_n(&shared->seq, odd + 1u, __ATOMIC_RELEASE);
}

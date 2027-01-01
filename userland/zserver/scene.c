/* SPDX-License-Identifier: MIT
 * scene · ver scene.h.
 */
#include "scene.h"

#define OVERLAY_W 520
#define OVERLAY_H 380
#define FLOAT_W 368
#define FLOAT_H 264
#define FLOAT_STEP 28
#define FLOAT_SLOTS 6

/* ------------------------------------------------------------------ */
/* Rectángulos                                                         */
/* ------------------------------------------------------------------ */

static bool rect_has(scene_rect_t r, int x, int y)
{
    return x >= r.x && y >= r.y && x < r.x + r.w && y < r.y + r.h;
}

bool scene_rect_intersect(scene_rect_t a, scene_rect_t b, scene_rect_t *out)
{
    int x0 = a.x > b.x ? a.x : b.x;
    int y0 = a.y > b.y ? a.y : b.y;
    int x1 = a.x + a.w < b.x + b.w ? a.x + a.w : b.x + b.w;
    int y1 = a.y + a.h < b.y + b.h ? a.y + a.h : b.y + b.h;
    if (x0 >= x1 || y0 >= y1) return false;
    if (out) {
        *out = (scene_rect_t){ x0, y0, x1 - x0, y1 - y0 };
    }
    return true;
}

scene_rect_t scene_rect_union(scene_rect_t a, scene_rect_t b)
{
    if (a.w <= 0 || a.h <= 0) return b;
    if (b.w <= 0 || b.h <= 0) return a;
    int x0 = a.x < b.x ? a.x : b.x;
    int y0 = a.y < b.y ? a.y : b.y;
    int x1 = a.x + a.w > b.x + b.w ? a.x + a.w : b.x + b.w;
    int y1 = a.y + a.h > b.y + b.h ? a.y + a.h : b.y + b.h;
    return (scene_rect_t){ x0, y0, x1 - x0, y1 - y0 };
}

scene_rect_t scene_content(const scene_win_t *w)
{
    return (scene_rect_t){ w->outer.x + SCENE_BORDER, w->outer.y + SCENE_TITLE_H, w->outer.w - 2 * SCENE_BORDER,
                           w->outer.h - SCENE_TITLE_H - SCENE_BORDER };
}

/* ------------------------------------------------------------------ */
/* Orden de apilado                                                    */
/* ------------------------------------------------------------------ */

static bool valid(const scene_t *s, int id)
{
    return id >= 0 && id < SCENE_MAX_WIN && s->win[id].used;
}

static void z_remove(scene_t *s, int id)
{
    int n = 0;
    for (int i = 0; i < s->nz; i++) {
        if (s->z[i] != id) {
            s->z[n++] = s->z[i];
        }
    }
    s->nz = n;
}

/* Inserta `id` arriba de todo, salvo que no sea overlay: entonces queda
 * debajo de los overlays, que siempre están al tope. */
static void z_insert(scene_t *s, int id)
{
    int at = s->nz;
    if (s->win[id].kind != SCENE_OVERLAY) {
        while (at > 0 && s->win[s->z[at - 1]].kind == SCENE_OVERLAY) {
            at--;
        }
    }
    for (int i = s->nz; i > at; i--) {
        s->z[i] = s->z[i - 1];
    }
    s->z[at] = id;
    s->nz++;
}

bool scene_raise(scene_t *s, int id)
{
    if (!valid(s, id)) return false;
    int before = -1;
    for (int i = 0; i < s->nz; i++) {
        if (s->z[i] == id) {
            before = i;
        }
    }
    if (before < 0) return false;
    z_remove(s, id);
    z_insert(s, id);
    return s->z[before] != id;
}

bool scene_attention(scene_t *s, int operator_id)
{
    if (!valid(s, operator_id) || !s->win[operator_id].visible) return false;
    scene_drag_end(s);
    scene_raise(s, operator_id);
    s->focus = operator_id;
    return true;
}

/* ------------------------------------------------------------------ */
/* Altas, bajas y mosaico                                              */
/* ------------------------------------------------------------------ */

void scene_init(scene_t *s, int screen_w, int screen_h)
{
    *s = (scene_t){ .screen_w = screen_w, .screen_h = screen_h, .focus = -1, .drag = -1 };
}

static scene_rect_t initial_rect(scene_t *s, scene_kind_t kind)
{
    if (kind == SCENE_OVERLAY) {
        return (scene_rect_t){ (s->screen_w - OVERLAY_W) / 2, (s->screen_h - OVERLAY_H) / 2, OVERLAY_W, OVERLAY_H };
    }
    if (kind == SCENE_FLOATING) {
        int step = (s->floats++ % FLOAT_SLOTS) * FLOAT_STEP;
        return (scene_rect_t){ SCENE_LEFT_W - FLOAT_W - 40 + step, SCENE_BAR_H + 300 + step, FLOAT_W, FLOAT_H };
    }
    return (scene_rect_t){ 0, 0, 0, 0 };    /* la ubica scene_retile */
}

bool scene_show(scene_t *s, int id, scene_kind_t kind)
{
    if (id < 0 || id >= SCENE_MAX_WIN || s->win[id].used) return false;
    s->win[id] = (scene_win_t){ .used = true, .visible = kind != SCENE_OVERLAY, .focusable = true, .kind = kind };
    s->win[id].outer = initial_rect(s, kind);
    z_insert(s, id);
    scene_retile(s);
    return true;
}

bool scene_show_floating(scene_t *s, int id, int w, int h)
{
    if (!scene_show(s, id, SCENE_FLOATING)) return false;
    scene_rect_t *outer = &s->win[id].outer;
    int step = ((s->floats - 1) % FLOAT_SLOTS) * FLOAT_STEP;
    outer->w = w + 2 * SCENE_BORDER;
    outer->h = h + SCENE_TITLE_H + SCENE_BORDER;
    if (outer->w > s->screen_w) outer->w = s->screen_w;
    if (outer->h > s->screen_h - SCENE_BAR_H) outer->h = s->screen_h - SCENE_BAR_H;
    int free_w = s->screen_w - outer->w, free_h = s->screen_h - SCENE_BAR_H - outer->h;
    outer->x = free_w ? step * 3 % free_w : 0;
    outer->y = SCENE_BAR_H + (free_h ? step * 2 % free_h : 0);
    return true;
}

void scene_hide(scene_t *s, int id)
{
    if (!valid(s, id)) return;
    z_remove(s, id);
    s->win[id].used = false;
    if (s->focus == id) {
        s->focus = -1;
    }
    if (s->drag == id) {
        s->drag = -1;
    }
    scene_retile(s);
}

void scene_set_visible(scene_t *s, int id, bool visible)
{
    if (!valid(s, id)) return;
    s->win[id].visible = visible;
    if (!visible && s->drag == id) {
        s->drag = -1;
    }
}

/* Mosaico fijo: la primera a la izquierda, el resto apilado a la derecha. Una
 * ventana que el operador movió conserva su lugar y su tamaño, pero sigue
 * contando para el reparto: así las demás no saltan cuando se la arrastra. */
void scene_retile(scene_t *s)
{
    int tiled[SCENE_MAX_WIN];
    int n = 0;
    for (int id = 0; id < SCENE_MAX_WIN; id++) {
        if (s->win[id].used && s->win[id].kind == SCENE_TILED) {
            tiled[n++] = id;
        }
    }
    int top = SCENE_BAR_H;
    int height = s->screen_h - SCENE_BAR_H;
    for (int k = 0; k < n; k++) {
        scene_win_t *w = &s->win[tiled[k]];
        if (w->moved) continue;
        if (n == 1) {
            w->outer = (scene_rect_t){ 0, top, s->screen_w, height };
        } else if (k == 0) {
            w->outer = (scene_rect_t){ 0, top, SCENE_LEFT_W, height };
        } else {
            int each = height / (n - 1);
            int y = top + (k - 1) * each;
            int h = (k == n - 1) ? height - (k - 1) * each : each;
            w->outer = (scene_rect_t){ SCENE_LEFT_W, y, s->screen_w - SCENE_LEFT_W, h };
        }
    }
}

/* ------------------------------------------------------------------ */
/* A qué le pega el puntero                                            */
/* ------------------------------------------------------------------ */

static scene_zone_t zone_of(const scene_win_t *w, int x, int y)
{
    if (rect_has(scene_content(w), x, y)) return SCENE_ZONE_CONTENT;
    if (y < w->outer.y + SCENE_TITLE_H) return SCENE_ZONE_TITLE;
    return SCENE_ZONE_BORDER;
}

int scene_hit(const scene_t *s, int x, int y, scene_zone_t *zone)
{
    scene_zone_t z = SCENE_ZONE_NONE;
    int hit = -1;
    if (y < SCENE_BAR_H) {
        z = SCENE_ZONE_BAR;             /* la barra tapa cualquier ventana */
    } else {
        for (int i = s->nz - 1; i >= 0 && hit < 0; i--) {
            const scene_win_t *w = &s->win[s->z[i]];
            if (w->visible && rect_has(w->outer, x, y)) {
                hit = s->z[i];
                z = zone_of(w, x, y);
            }
        }
    }
    if (zone) {
        *zone = z;
    }
    return hit;
}

static int visible_overlay(const scene_t *s)
{
    for (int id = 0; id < SCENE_MAX_WIN; id++) {
        if (s->win[id].used && s->win[id].visible && s->win[id].kind == SCENE_OVERLAY) return id;
    }
    return -1;
}

static void drag_begin(scene_t *s, int id, int x, int y)
{
    s->drag = id;
    s->grab_dx = x - s->win[id].outer.x;
    s->grab_dy = y - s->win[id].outer.y;
}

scene_press_t scene_press(scene_t *s, int x, int y)
{
    scene_press_t p = { .win = -1 };
    p.win = scene_hit(s, x, y, &p.zone);
    if (p.win < 0) return p;
    /* Con un overlay a la vista, lo demás no responde: es modal. */
    int overlay = visible_overlay(s);
    if (overlay >= 0 && p.win != overlay) {
        p.win = -1;
        p.zone = SCENE_ZONE_NONE;
        return p;
    }
    scene_win_t *w = &s->win[p.win];
    if (w->focusable && s->focus != p.win) {
        s->focus = p.win;
        p.focus = true;                 /* este clic es del compositor: no se entrega */
    } else if (w->focusable && p.zone == SCENE_ZONE_CONTENT) {
        p.deliver = true;
    }
    p.raise = scene_raise(s, p.win);
    if (p.zone == SCENE_ZONE_TITLE) {
        drag_begin(s, p.win, x, y);
        p.drag = true;
    }
    return p;
}

int scene_pointer_target(const scene_t *s, int x, int y)
{
    scene_zone_t zone;
    int hit = scene_hit(s, x, y, &zone);
    if (hit < 0 || hit != s->focus || zone != SCENE_ZONE_CONTENT) return -1;
    return hit;
}

int scene_next_focusable(const scene_t *s, int from)
{
    for (int k = 1; k <= SCENE_MAX_WIN; k++) {
        int id = (from + k + SCENE_MAX_WIN) % SCENE_MAX_WIN;
        const scene_win_t *w = &s->win[id];
        if (w->used && w->visible && w->focusable && w->kind != SCENE_OVERLAY) return id;
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* Arrastre                                                            */
/* ------------------------------------------------------------------ */

static int clamp(int v, int lo, int hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

bool scene_drag_to(scene_t *s, int x, int y, scene_rect_t *old)
{
    if (!valid(s, s->drag)) return false;
    scene_win_t *w = &s->win[s->drag];
    /* Nunca sobre la barra superior, y siempre con un tramo de título a mano. */
    int nx = clamp(x - s->grab_dx, SCENE_GRIP - w->outer.w, s->screen_w - SCENE_GRIP);
    int ny = clamp(y - s->grab_dy, SCENE_BAR_H, s->screen_h - SCENE_TITLE_H);
    if (nx == w->outer.x && ny == w->outer.y) return false;
    if (old) {
        *old = w->outer;
    }
    w->outer.x = nx;
    w->outer.y = ny;
    w->moved = true;
    return true;
}

void scene_drag_end(scene_t *s)
{
    s->drag = -1;
}

int scene_abs_to_px(unsigned value, unsigned max, int extent)
{
    if (extent <= 0 || max == 0) return 0;
    if (value > max) {
        value = max;
    }
    return (int)(((unsigned long long)value * (unsigned)(extent - 1)) / max);
}

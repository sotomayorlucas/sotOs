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
    *s = (scene_t){ .screen_w = screen_w, .screen_h = screen_h, .focus = -1, .drag = -1, .layout = SCENE_LAYOUT_MASTER };
    /* La división de siempre, si la pantalla da para dos lados; si no, al medio. */
    s->split = screen_w >= SCENE_LEFT_W + SCENE_SPLIT_MIN ? SCENE_LEFT_W : screen_w / 2;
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
    s->win[id] = (scene_win_t){ .used = true, .visible = kind != SCENE_OVERLAY, .focusable = true, .kind = kind, .rank = id };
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

/* Las ventanas del mosaico, en su orden: por `rank`, y a igual `rank` por id. Inserción: son pocas. */
static int tiled_in_order(const scene_t *s, int out[SCENE_MAX_WIN])
{
    int n = 0;
    for (int id = 0; id < SCENE_MAX_WIN; id++) {
        if (!s->win[id].used || s->win[id].kind != SCENE_TILED) continue;
        int at = n++;
        while (at > 0 && s->win[out[at - 1]].rank > s->win[id].rank) {
            out[at] = out[at - 1];
            at--;
        }
        out[at] = id;
    }
    return n;
}

/* La parte `k` de `parts` de un tramo de `total` píxeles que empieza en `from`: dónde empieza y
 * cuánto mide. La última se queda con lo que sobra, así no queda una franja sin repartir. */
static void slice(int from, int total, int parts, int k, int *at, int *size)
{
    int each = total / parts;
    *at = from + k * each;
    *size = k == parts - 1 ? total - k * each : each;
}

/* El lugar de la ventana `k` de `n` en el reparto vigente. */
static scene_rect_t tile_rect(const scene_t *s, int n, int k)
{
    int top = SCENE_BAR_H, height = s->screen_h - SCENE_BAR_H;
    scene_rect_t r = { 0, top, s->screen_w, height };
    if (n == 1) return r;
    if (s->layout == SCENE_LAYOUT_COLUMNS) {
        slice(0, s->screen_w, n, k, &r.x, &r.w);
    } else if (s->layout == SCENE_LAYOUT_GRID) {
        int cols = 1;
        while (cols * cols < n) {
            cols++;
        }
        int rows = (n + cols - 1) / cols, row = k / cols;
        int in_row = row == rows - 1 ? n - row * cols : cols;      /* la última fila puede tener menos: se reparte entre las que hay */
        slice(top, height, rows, row, &r.y, &r.h);
        slice(0, s->screen_w, in_row, k - row * cols, &r.x, &r.w);
    } else if (k == 0) {
        r.w = s->split;
    } else {
        r.x = s->split;
        r.w = s->screen_w - s->split;
        slice(top, height, n - 1, k - 1, &r.y, &r.h);
    }
    return r;
}

/* El mosaico. Una ventana que el operador movió o redimensionó conserva su lugar y su tamaño, pero
 * sigue contando para el reparto: así las demás no saltan cuando se la arrastra. */
void scene_retile(scene_t *s)
{
    int tiled[SCENE_MAX_WIN];
    int n = tiled_in_order(s, tiled);
    for (int k = 0; k < n; k++) {
        scene_win_t *w = &s->win[tiled[k]];
        if (!w->moved) {
            w->outer = tile_rect(s, n, k);
        }
    }
}

/* ------------------------------------------------------------------ */
/* Z Server v2: el mosaico y el tamaño, a pedido del operador          */
/* ------------------------------------------------------------------ */

static int clamp(int v, int lo, int hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

bool scene_set_layout(scene_t *s, scene_layout_t layout)
{
    if (layout >= SCENE_LAYOUTS || layout == s->layout) return false;
    s->layout = layout;
    scene_retile(s);
    return true;
}

bool scene_split_by(scene_t *s, int delta)
{
    /* En una pantalla donde no entran dos lados de SCENE_SPLIT_MIN la división no se mueve. */
    if (s->screen_w < 2 * SCENE_SPLIT_MIN) return false;
    /* Como al redimensionar: cada pedido mueve a lo sumo una pantalla, y así la suma no desborda. */
    int split = clamp(s->split + clamp(delta, -s->screen_w, s->screen_w), SCENE_SPLIT_MIN, s->screen_w - SCENE_SPLIT_MIN);
    if (split == s->split) return false;
    s->split = split;
    scene_retile(s);
    return true;
}

/* Vuelve a numerar el mosaico en el orden que tiene: 0, 1, 2... Así `rank` queda siempre entre 0
 * y SCENE_MAX_WIN - 1, por más veces que el operador cambie el orden. */
static void renumber(scene_t *s)
{
    int tiled[SCENE_MAX_WIN];
    int n = tiled_in_order(s, tiled);
    for (int k = 0; k < n; k++) {
        s->win[tiled[k]].rank = k;
    }
}

bool scene_promote(scene_t *s, int id)
{
    int tiled[SCENE_MAX_WIN];
    if (!valid(s, id) || s->win[id].kind != SCENE_TILED) return false;
    int n = tiled_in_order(s, tiled);
    if (n == 0 || tiled[0] == id) return false;
    s->win[id].rank = s->win[tiled[0]].rank - 1;        /* antes que la primera */
    renumber(s);
    scene_retile(s);
    return true;
}

bool scene_tile(scene_t *s, int id, bool tiled)
{
    if (!valid(s, id) || s->win[id].kind == SCENE_OVERLAY) return false;
    scene_win_t *w = &s->win[id];
    if (tiled) {
        if (w->kind == SCENE_TILED && !w->moved) return false;
        if (w->kind != SCENE_TILED) {                   /* entra al final del mosaico */
            int last[SCENE_MAX_WIN];
            int n = tiled_in_order(s, last);
            w->rank = n ? s->win[last[n - 1]].rank + 1 : 0;
            w->kind = SCENE_TILED;
            renumber(s);
        }
        w->moved = false;
    } else {
        if (w->kind != SCENE_TILED || w->moved) return false;
        w->moved = true;
    }
    scene_retile(s);
    return true;
}

/* Deja un rectángulo dentro de lo que una ventana puede medir y de donde puede estar: ni menos que
 * el mínimo, ni más que la pantalla, ni sobre la barra superior, ni sin un tramo de título a mano. */
static scene_rect_t fit(const scene_t *s, scene_rect_t r)
{
    int max_w = s->screen_w > SCENE_MIN_W ? s->screen_w : SCENE_MIN_W;
    int max_h = s->screen_h - SCENE_BAR_H > SCENE_MIN_H ? s->screen_h - SCENE_BAR_H : SCENE_MIN_H;
    r.w = clamp(r.w, SCENE_MIN_W, max_w);
    r.h = clamp(r.h, SCENE_MIN_H, max_h);
    r.x = clamp(r.x, SCENE_GRIP - r.w, s->screen_w - SCENE_GRIP);
    r.y = clamp(r.y, SCENE_BAR_H, s->screen_h - SCENE_TITLE_H);
    return r;
}

static bool same_rect(scene_rect_t a, scene_rect_t b)
{
    return a.x == b.x && a.y == b.y && a.w == b.w && a.h == b.h;
}

bool scene_resize_by(scene_t *s, int id, int dw, int dh)
{
    if (!valid(s, id) || s->win[id].kind == SCENE_OVERLAY) return false;
    scene_win_t *w = &s->win[id];
    /* Cada pedido mueve a lo sumo una pantalla: así la cuenta no desborda con ningún argumento. */
    scene_rect_t want = w->outer;
    want.w += clamp(dw, -s->screen_w, s->screen_w);
    want.h += clamp(dh, -s->screen_h, s->screen_h);
    want = fit(s, want);
    if (same_rect(want, w->outer)) return false;
    w->outer = want;
    w->moved = true;
    return true;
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
    s->edges = 0;
    s->grab_dx = x - s->win[id].outer.x;
    s->grab_dy = y - s->win[id].outer.y;
}

/* Un arrastre que empieza en el marco (no en el título) cambia el tamaño. Qué bordes, según dónde
 * se apretó: el izquierdo, el derecho, el de abajo, o dos si fue cerca de una esquina inferior. */
static void resize_begin(scene_t *s, int id, int x, int y)
{
    const scene_rect_t *o = &s->win[id].outer;
    int right = o->x + o->w, bottom = o->y + o->h;
    int edges = 0;
    if (x < o->x + SCENE_BORDER || (y >= bottom - SCENE_BORDER && x < o->x + SCENE_CORNER)) edges |= SCENE_EDGE_LEFT;
    if (x >= right - SCENE_BORDER || (y >= bottom - SCENE_BORDER && x >= right - SCENE_CORNER)) edges |= SCENE_EDGE_RIGHT;
    if (y >= bottom - SCENE_CORNER) edges |= SCENE_EDGE_BOTTOM;
    if (edges == 0) return;
    s->drag = id;
    s->edges = edges;
    s->grab_dx = edges & SCENE_EDGE_RIGHT ? x - right : x - o->x;      /* del puntero al borde que lleva */
    s->grab_dy = y - bottom;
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
    } else if (p.zone == SCENE_ZONE_BORDER && w->kind != SCENE_OVERLAY) {
        resize_begin(s, p.win, x, y);
        p.drag = s->drag == p.win;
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

/* El rectángulo que le queda a una ventana cuando el puntero, que arrastra esos bordes, está en
 * (x, y). El borde que no se arrastra no se mueve: por la izquierda cambia x y el ancho a la vez. */
static scene_rect_t resized(const scene_t *s, scene_rect_t r, int x, int y)
{
    int right = r.x + r.w;
    if (s->edges & SCENE_EDGE_RIGHT) {
        r.w = clamp(x - s->grab_dx - r.x, SCENE_MIN_W, s->screen_w);
    } else if (s->edges & SCENE_EDGE_LEFT) {
        int left = clamp(x - s->grab_dx, right - s->screen_w, right - SCENE_MIN_W);
        r.x = left;
        r.w = right - left;
    }
    if (s->edges & SCENE_EDGE_BOTTOM) {
        r.h = clamp(y - s->grab_dy - r.y, SCENE_MIN_H, s->screen_h);
    }
    return fit(s, r);
}

bool scene_drag_to(scene_t *s, int x, int y, scene_rect_t *old)
{
    if (!valid(s, s->drag)) return false;
    scene_win_t *w = &s->win[s->drag];
    scene_rect_t next = w->outer;
    /* El puntero viene de otro PD: se lo acota antes de hacer cuentas con él. */
    x = clamp(x, -s->screen_w, 2 * s->screen_w);
    y = clamp(y, -s->screen_h, 2 * s->screen_h);
    if (s->edges) {
        next = resized(s, next, x, y);
    } else {
        /* Nunca sobre la barra superior, y siempre con un tramo de título a mano. */
        next.x = clamp(x - s->grab_dx, SCENE_GRIP - w->outer.w, s->screen_w - SCENE_GRIP);
        next.y = clamp(y - s->grab_dy, SCENE_BAR_H, s->screen_h - SCENE_TITLE_H);
    }
    if (same_rect(next, w->outer)) return false;
    if (old) {
        *old = w->outer;
    }
    w->outer = next;
    w->moved = true;
    return true;
}

void scene_drag_end(scene_t *s)
{
    s->drag = -1;
    s->edges = 0;
}

int scene_abs_to_px(unsigned value, unsigned max, int extent)
{
    if (extent <= 0 || max == 0) return 0;
    if (value > max) {
        value = max;
    }
    return (int)(((unsigned long long)value * (unsigned)(extent - 1)) / max);
}

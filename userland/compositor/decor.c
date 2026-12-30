/* SPDX-License-Identifier: MIT
 * decor · ver decor.h.
 */
#include "decor.h"

/* ------------------------------------------------------------------ */
/* Recorte                                                             */
/* ------------------------------------------------------------------ */

/* Una vista de `fb` limitada a `clip`. Las primitivas de gfx recortan contra
 * la superficie, así que dibujar en la vista con el origen corrido (ox, oy)
 * es dibujar en `fb` recortado. Si no queda nada, la vista mide 0. */
typedef struct view {
    gfx_surf_t s;
    int ox, oy;
} view_t;

static view_t view_of(gfx_surf_t *fb, scene_rect_t clip)
{
    scene_rect_t screen = { 0, 0, fb->w, fb->h };
    scene_rect_t r;
    view_t v = { { fb->px, 0, 0, fb->stride }, 0, 0 };
    if (!scene_rect_intersect(clip, screen, &r)) return v;
    v.s.px = fb->px + r.y * fb->stride + r.x;
    v.s.w = r.w;
    v.s.h = r.h;
    v.ox = r.x;
    v.oy = r.y;
    return v;
}

static void fill(view_t *v, int x, int y, int w, int h, uint32_t color)
{
    gfx_fill(&v->s, x - v->ox, y - v->oy, w, h, color);
}

static int text(view_t *v, int x, int y, const char *t, uint32_t color)
{
    return gfx_text(&v->s, x - v->ox, y - v->oy, t, color, GFX_TRANSPARENT) + v->ox;
}

static int textn(view_t *v, int x, int y, const char *t, int n, uint32_t color)
{
    return gfx_textn(&v->s, x - v->ox, y - v->oy, t, n, color, GFX_TRANSPARENT) + v->ox;
}

/* ------------------------------------------------------------------ */
/* Texto                                                               */
/* ------------------------------------------------------------------ */

int decor_sanitize(char *dst, const char *src, int cap)
{
    int n = 0;
    for (; src[n] && n < cap - 1; n++) {
        dst[n] = (src[n] >= 32 && src[n] < 127) ? src[n] : '?';
    }
    dst[n] = 0;
    return n;
}

static uint32_t dim(uint32_t color)
{
    return (color >> 1) & 0x007F7F7Fu;
}

/* ------------------------------------------------------------------ */
/* Ventana                                                             */
/* ------------------------------------------------------------------ */

/* Etiqueta confiable y, aparte, lo que el cliente dice de sí mismo. */
static void draw_title_bar(view_t *v, const decor_win_t *w)
{
    int y = w->outer.y + 2;
    int right = w->outer.x + w->outer.w - SCENE_BORDER;
    uint32_t trusted = w->focused ? 0x00FFFFFFu : 0x00C0C0C0u;
    int x = text(v, w->outer.x + SCENE_BORDER + 2, y, w->who, trusted);
    x = text(v, x + GFX_CW, y, w->label, trusted);
    if (w->detail) {
        x = text(v, x, y, " | ", trusted);
        x = text(v, x, y, w->detail, trusted);
    }
    if (!w->title || !w->title[0] || w->dead) return;
    /* Legible pero distinto de la etiqueta confiable: oscuro sobre el marco con foco. */
    char claim[64];
    uint32_t color = w->focused ? 0x00101010u : 0x00909090u;
    decor_sanitize(claim, w->title, sizeof claim);
    x = text(v, x, y, w->claim_prefix, color);
    int room = (right - x) / GFX_CW;
    if (room > 0) {
        textn(v, x, y, claim, room, color);
    }
}

/* true si el buffer confirmado cae entero dentro de la región del cliente. Ya
 * se validó al crearlo (wl_server.c); se repite acá porque es la última línea
 * antes de leer memoria ajena. */
static bool buffer_in_region(const decor_win_t *w)
{
    if (!w->shm || w->b_w == 0 || w->b_h == 0 || w->b_stride < w->b_w * 4u) return false;
    return (uint64_t)w->b_off + (uint64_t)w->b_stride * w->b_h <= (uint64_t)w->shm_size;
}

/* Copia los píxeles del cliente: solo donde se cruzan el contenido de la
 * ventana, el tamaño del buffer y `clip`. */
static void blit_client(gfx_surf_t *fb, scene_rect_t clip, const decor_win_t *w, scene_rect_t content)
{
    scene_rect_t screen = { 0, 0, fb->w, fb->h };
    scene_rect_t buffer = { content.x, content.y, (int)w->b_w, (int)w->b_h };
    scene_rect_t r;
    if (!buffer_in_region(w)) return;
    if (!scene_rect_intersect(content, buffer, &r)) return;
    if (!scene_rect_intersect(r, clip, &r)) return;
    if (!scene_rect_intersect(r, screen, &r)) return;
    for (int j = 0; j < r.h; j++) {
        uint32_t row = (uint32_t)(r.y - content.y + j);
        const uint32_t *src = (const uint32_t *)((const uint8_t *)w->shm + w->b_off + row * w->b_stride)
                            + (r.x - content.x);
        uint32_t *dst = fb->px + (r.y + j) * fb->stride + r.x;
        for (int i = 0; i < r.w; i++) {
            dst[i] = src[i] & 0x00FFFFFFu;
        }
    }
}

void decor_window(gfx_surf_t *fb, scene_rect_t clip, const decor_win_t *w)
{
    scene_rect_t visible;
    if (!scene_rect_intersect(clip, w->outer, &visible)) return;
    view_t v = view_of(fb, visible);
    scene_win_t geometry = { .outer = w->outer };
    scene_rect_t content = scene_content(&geometry);

    fill(&v, w->outer.x, w->outer.y, w->outer.w, w->outer.h, w->focused ? w->color : dim(w->color));
    draw_title_bar(&v, w);
    fill(&v, content.x, content.y, content.w, content.h, 0x00000000u);
    if (w->dead) {
        text(&v, content.x + 8, content.y + 8, "cliente detenido por el compositor:", DECOR_COL_TEXT);
        text(&v, content.x + 8, content.y + 28, w->dead_reason ? w->dead_reason : "error de protocolo",
             DECOR_COL_ALERT);
    } else if (w->has_buf) {
        blit_client(fb, visible, w, content);
    }
}

/* ------------------------------------------------------------------ */
/* Fondo, barra superior y cursor                                      */
/* ------------------------------------------------------------------ */

void decor_background(gfx_surf_t *fb, scene_rect_t clip)
{
    view_t v = view_of(fb, clip);
    fill(&v, clip.x, clip.y, clip.w, clip.h, DECOR_COL_BG);
}

static int text_width(const char *t)
{
    int n = 0;
    while (t[n]) {
        n++;
    }
    return n * GFX_CW;
}

void decor_bar(gfx_surf_t *fb, scene_rect_t clip, const decor_bar_t *b)
{
    static const char hint[] = "   Super+Esc operador";
    scene_rect_t bar = { 0, 0, fb->w, SCENE_BAR_H };
    scene_rect_t visible;
    if (!scene_rect_intersect(clip, bar, &visible)) return;
    view_t v = view_of(fb, visible);
    fill(&v, 0, 0, fb->w, SCENE_BAR_H, DECOR_COL_BAR);
    int x = text(&v, 8, 4, "sotOs Clementina", DECOR_COL_TEXT);
    x = text(&v, x + 16, 4, "foco:", DECOR_COL_DIM);
    if (b->focus_who) {
        fill(&v, x + 6, 6, 12, 12, b->focus_color);
        x = text(&v, x + 24, 4, b->focus_who, b->focus_color);
        text(&v, x + GFX_CW, 4, b->focus_label, DECOR_COL_TEXT);
    } else {
        text(&v, x + 8, 4, "ninguno", DECOR_COL_DIM);
    }
    int width = text_width(b->status) + text_width(hint);
    x = text(&v, fb->w - width - 8, 4, b->status, b->status_color);
    text(&v, x, 4, hint, DECOR_COL_DIM);
}

/* Flecha de 12x19: 'X' borde negro, '.' relleno blanco, ' ' transparente. */
static const char cursor_shape[DECOR_CURSOR_H][DECOR_CURSOR_W + 1] = {
    "X           ",
    "XX          ",
    "X.X         ",
    "X..X        ",
    "X...X       ",
    "X....X      ",
    "X.....X     ",
    "X......X    ",
    "X.......X   ",
    "X........X  ",
    "X.........X ",
    "X......XXXXX",
    "X...X..X    ",
    "X..X X..X   ",
    "X.X  X..X   ",
    "XX    X..X  ",
    "X     X..X  ",
    "       X..X ",
    "        XX  ",
};

scene_rect_t decor_cursor_rect(int x, int y)
{
    return (scene_rect_t){ x, y, DECOR_CURSOR_W, DECOR_CURSOR_H };
}

void decor_cursor(gfx_surf_t *fb, scene_rect_t clip, int x, int y)
{
    scene_rect_t visible;
    if (!scene_rect_intersect(clip, decor_cursor_rect(x, y), &visible)) return;
    view_t v = view_of(fb, visible);
    for (int j = 0; j < DECOR_CURSOR_H; j++) {
        for (int i = 0; i < DECOR_CURSOR_W; i++) {
            char c = cursor_shape[j][i];
            if (c != ' ') {
                fill(&v, x + i, y + j, 1, 1, c == 'X' ? 0x00000000u : 0x00FFFFFFu);
            }
        }
    }
}

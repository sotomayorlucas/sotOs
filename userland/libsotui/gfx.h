/* SPDX-License-Identifier: MIT
 * gfx.h · primitivas de dibujo por software sobre superficies XRGB8888.
 * Sin estado global, sin asignación dinámica. Todo recorta contra la superficie.
 */
#pragma once
#include <stdint.h>
#include "font8x8.h"

typedef struct gfx_surf {
    uint32_t *px;
    int w, h;
    int stride;   /* en píxeles */
} gfx_surf_t;

#define GFX_CW 8
#define GFX_CH 16

static inline void gfx_fill(gfx_surf_t *s, int x, int y, int w, int h, uint32_t c)
{
    if (x < 0) { w += x; x = 0; }
    if (y < 0) { h += y; y = 0; }
    if (x + w > s->w) w = s->w - x;
    if (y + h > s->h) h = s->h - y;
    if (w <= 0 || h <= 0) return;
    for (int j = 0; j < h; j++) {
        uint32_t *row = s->px + (y + j) * s->stride + x;
        for (int i = 0; i < w; i++) row[i] = c;
    }
}

/* Glifo 8x16 (el 8x8 con cada fila duplicada). bg con bit 31 = transparente. */
#define GFX_TRANSPARENT 0x80000000u
static inline void gfx_char(gfx_surf_t *s, int x, int y, unsigned char ch, uint32_t fg, uint32_t bg)
{
    if (ch > 127) ch = '?';
    const unsigned char *g = font8x8_basic[ch];
    for (int r = 0; r < 16; r++) {
        int yy = y + r;
        if (yy < 0 || yy >= s->h) continue;
        unsigned char bits = g[r >> 1];
        uint32_t *row = s->px + yy * s->stride;
        for (int c = 0; c < 8; c++) {
            int xx = x + c;
            if (xx < 0 || xx >= s->w) continue;
            if (bits & (1u << c)) row[xx] = fg;
            else if (!(bg & GFX_TRANSPARENT)) row[xx] = bg;
        }
    }
}

static inline int gfx_text(gfx_surf_t *s, int x, int y, const char *t, uint32_t fg, uint32_t bg)
{
    for (; *t; t++, x += GFX_CW) gfx_char(s, x, y, (unsigned char)*t, fg, bg);
    return x;
}

static inline int gfx_textn(gfx_surf_t *s, int x, int y, const char *t, int n, uint32_t fg, uint32_t bg)
{
    for (int i = 0; i < n && t[i]; i++, x += GFX_CW) gfx_char(s, x, y, (unsigned char)t[i], fg, bg);
    return x;
}

/* SPDX-License-Identifier: MIT */
#include <string.h>
#include "vt.h"

#define A_BOLD 1
#define A_REV  2

static const uint32_t pal[16] = {
    0x00101418, 0x00D04848, 0x0048B860, 0x00D0A030, 0x004888E0, 0x00B060C8, 0x0030B0B0, 0x00C8C8C8,
    0x00606870, 0x00FF7070, 0x0070E088, 0x00F0D060, 0x0080B0FF, 0x00E090F0, 0x0060E0E0, 0x00FFFFFF,
};

static vt_cell_t blank(const vt_t *t)
{
    return (vt_cell_t){ ' ', t->fg, t->bg, 0 };
}

static void clear_rows(vt_t *t, int r0, int r1)
{
    for (int r = r0; r < r1; r++) for (int c = 0; c < t->cols; c++) t->g[r][c] = blank(t);
}

void vt_init(vt_t *t, int cols, int rows)
{
    memset(t, 0, sizeof *t);
    t->fg = 7; t->bg = 0; t->cursor_on = true;
    t->cols = cols > VT_MAXC ? VT_MAXC : cols;
    t->rows = rows > VT_MAXR ? VT_MAXR : rows;
    if (t->cols < 1) t->cols = 1;
    if (t->rows < 1) t->rows = 1;
    clear_rows(t, 0, t->rows);
    t->dirty = true;
}

void vt_resize(vt_t *t, int cols, int rows)
{
    if (cols > VT_MAXC) cols = VT_MAXC;
    if (rows > VT_MAXR) rows = VT_MAXR;
    if (cols < 1) cols = 1;
    if (rows < 1) rows = 1;
    int oc = t->cols, orr = t->rows;
    t->cols = cols; t->rows = rows;
    for (int r = 0; r < rows; r++)
        for (int c = 0; c < cols; c++)
            if (r >= orr || c >= oc) t->g[r][c] = blank(t);
    if (t->cx >= cols) t->cx = cols - 1;
    if (t->cy >= rows) t->cy = rows - 1;
    t->dirty = true;
}

static void scroll(vt_t *t)
{
    for (int r = 1; r < t->rows; r++) memcpy(t->g[r - 1], t->g[r], sizeof(vt_cell_t) * (size_t)t->cols);
    clear_rows(t, t->rows - 1, t->rows);
}

static void newline(vt_t *t)
{
    if (t->cy + 1 >= t->rows) scroll(t); else t->cy++;
}

static void put(vt_t *t, unsigned char ch)
{
    if (t->wrap_pending) { t->cx = 0; newline(t); t->wrap_pending = false; }
    t->g[t->cy][t->cx] = (vt_cell_t){ ch, t->fg, t->bg, t->attr };
    if (t->cx + 1 >= t->cols) t->wrap_pending = true; else t->cx++;
}

static int par(const vt_t *t, int i, int def)
{
    return (i < t->npar && t->par[i] > 0) ? t->par[i] : def;
}

static void clampc(vt_t *t)
{
    if (t->cx < 0) t->cx = 0;
    if (t->cy < 0) t->cy = 0;
    if (t->cx >= t->cols) t->cx = t->cols - 1;
    if (t->cy >= t->rows) t->cy = t->rows - 1;
    t->wrap_pending = false;
}

static void sgr(vt_t *t)
{
    if (t->npar == 0) { t->fg = 7; t->bg = 0; t->attr = 0; return; }
    for (int i = 0; i < t->npar; i++) {
        int p = t->par[i];
        if (p == 0) { t->fg = 7; t->bg = 0; t->attr = 0; }
        else if (p == 1) t->attr |= A_BOLD;
        else if (p == 22) t->attr &= (uint8_t)~A_BOLD;
        else if (p == 7) t->attr |= A_REV;
        else if (p == 27) t->attr &= (uint8_t)~A_REV;
        else if (p >= 30 && p <= 37) t->fg = (uint8_t)(p - 30);
        else if (p == 39) t->fg = 7;
        else if (p >= 40 && p <= 47) t->bg = (uint8_t)(p - 40);
        else if (p == 49) t->bg = 0;
        else if (p >= 90 && p <= 97) t->fg = (uint8_t)(p - 90 + 8);
        else if (p >= 100 && p <= 107) t->bg = (uint8_t)(p - 100 + 8);
        else if (p == 38 || p == 48) break;   /* 256 colores / RGB: no soportado, se ignora el resto */
    }
}

static void csi(vt_t *t, unsigned char f)
{
    if (t->priv) {
        int p = par(t, 0, 0);
        if (f == 'h' || f == 'l') {
            bool on = f == 'h';
            if (p == 25) t->cursor_on = on;
            else if (p == 1049 || p == 1047 || p == 47) {
                if (on && !t->alt) {
                    memcpy(t->saved, t->g, sizeof t->g);
                    t->alt_cx = t->cx; t->alt_cy = t->cy; t->alt = true;
                    clear_rows(t, 0, t->rows); t->cx = t->cy = 0;
                } else if (!on && t->alt) {
                    memcpy(t->g, t->saved, sizeof t->g);
                    t->cx = t->alt_cx; t->cy = t->alt_cy; t->alt = false;
                }
                clampc(t);
            }
        }
        return;
    }
    switch (f) {
    case 'A': t->cy -= par(t, 0, 1); clampc(t); break;
    case 'B': t->cy += par(t, 0, 1); clampc(t); break;
    case 'C': t->cx += par(t, 0, 1); clampc(t); break;
    case 'D': t->cx -= par(t, 0, 1); clampc(t); break;
    case 'G': t->cx = par(t, 0, 1) - 1; clampc(t); break;
    case 'd': t->cy = par(t, 0, 1) - 1; clampc(t); break;
    case 'H': case 'f': t->cy = par(t, 0, 1) - 1; t->cx = par(t, 1, 1) - 1; clampc(t); break;
    case 'J': {
        int p = par(t, 0, 0);
        if (p == 2 || p == 3) clear_rows(t, 0, t->rows);
        else if (p == 0) { for (int c = t->cx; c < t->cols; c++) t->g[t->cy][c] = blank(t); clear_rows(t, t->cy + 1, t->rows); }
        else if (p == 1) { clear_rows(t, 0, t->cy); for (int c = 0; c <= t->cx; c++) t->g[t->cy][c] = blank(t); }
        t->wrap_pending = false;
        break;
    }
    case 'K': {
        int p = par(t, 0, 0);
        int c0 = p == 0 ? t->cx : 0, c1 = p == 1 ? t->cx + 1 : t->cols;
        for (int c = c0; c < c1; c++) t->g[t->cy][c] = blank(t);
        t->wrap_pending = false;
        break;
    }
    case 'm': sgr(t); break;
    case 's': t->sv_cx = t->cx; t->sv_cy = t->cy; break;
    case 'u': t->cx = t->sv_cx; t->cy = t->sv_cy; clampc(t); break;
    default: break;
    }
}

void vt_feed(vt_t *t, const char *buf, int len)
{
    for (int i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)buf[i];
        if (t->esc == 1) {
            if (ch == '[') { t->esc = 2; t->npar = 0; t->priv = false; memset(t->par, 0, sizeof t->par); }
            else if (ch == '7') { t->sv_cx = t->cx; t->sv_cy = t->cy; t->esc = 0; }
            else if (ch == '8') { t->cx = t->sv_cx; t->cy = t->sv_cy; clampc(t); t->esc = 0; }
            else t->esc = 0;
            continue;
        }
        if (t->esc == 2) {
            if (ch == '?') t->priv = true;
            else if (ch >= '0' && ch <= '9') {
                if (t->npar == 0) t->npar = 1;
                int *p = &t->par[t->npar - 1];
                if (*p < 10000) *p = *p * 10 + (ch - '0');
            } else if (ch == ';') { if (t->npar < 8) t->npar++; if (t->npar == 1) t->npar = 2; }
            else if (ch >= 0x40 && ch <= 0x7e) { csi(t, ch); t->esc = 0; }
            continue;
        }
        switch (ch) {
        case 27: t->esc = 1; break;
        case '\n': newline(t); t->wrap_pending = false; break;
        case '\r': t->cx = 0; t->wrap_pending = false; break;
        case '\b': if (t->cx > 0) t->cx--; t->wrap_pending = false; break;
        case '\t': do { put(t, ' '); } while ((t->cx & 7) && !t->wrap_pending); break;
        case 7: break;
        default:
            if (ch >= 32) put(t, ch < 127 ? ch : '?');
        }
    }
    t->dirty = true;
}

void vt_render(const vt_t *t, gfx_surf_t *s, bool focused)
{
    gfx_fill(s, 0, 0, s->w, s->h, pal[0]);
    for (int r = 0; r < t->rows; r++) {
        for (int c = 0; c < t->cols; c++) {
            vt_cell_t cell = t->g[r][c];
            uint8_t fg = cell.fg, bg = cell.bg;
            if ((cell.attr & A_BOLD) && fg < 8) fg = (uint8_t)(fg + 8);
            if (cell.attr & A_REV) { uint8_t x = fg; fg = bg; bg = x; }
            bool cur = t->cursor_on && r == t->cy && c == t->cx;
            if (cur && focused) { uint8_t x = fg; fg = bg; bg = x; if (fg == bg) { fg = 0; bg = 7; } }
            if (cell.ch == ' ' && bg == 0 && !cur) continue;
            gfx_char(s, c * GFX_CW, r * GFX_CH, cell.ch, pal[fg & 15], pal[bg & 15]);
            if (cur && !focused) {            /* cursor hueco cuando la ventana no tiene el foco */
                gfx_fill(s, c * GFX_CW, r * GFX_CH + GFX_CH - 2, GFX_CW, 2, pal[7]);
            }
        }
    }
}

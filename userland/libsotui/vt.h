/* SPDX-License-Identifier: MIT
 * vt · emulador de terminal ANSI sobre una grilla de celdas.
 *
 * Reescritura de src/orch/console_fb.c del sotOs anterior (tag
 * archive/pre-clementina), con el mismo diseño (grilla de celdas, salto diferido como xterm, pantalla alternativa, cursor guardado),
 * pero con el estado en una estructura (allá era estático: una sola instancia)
 * y con lo que faltaba para un escritorio: SGR 7 (video inverso), negrita,
 * colores de fondo, CSI G/d, y ocultar/mostrar cursor.
 *
 * No implementado: regiones de scroll, insertar/borrar línea, 256 colores,
 * UTF-8 (los bytes >= 0x80 se muestran como '?'), respuestas a CSI 6n.
 */
#pragma once
#include <stdint.h>
#include <stdbool.h>
#include "gfx.h"

#define VT_MAXC 160
#define VT_MAXR 50

typedef struct vt_cell { uint8_t ch, fg, bg, attr; } vt_cell_t;

typedef struct vt {
    int cols, rows, cx, cy;
    bool wrap_pending, cursor_on, alt;
    uint8_t fg, bg, attr;
    int esc;                 /* 0 normal, 1 tras ESC, 2 en CSI */
    bool priv;
    int par[8], npar;
    int sv_cx, sv_cy, alt_cx, alt_cy;
    vt_cell_t g[VT_MAXR][VT_MAXC];
    vt_cell_t saved[VT_MAXR][VT_MAXC];
    bool dirty;
} vt_t;

void vt_init(vt_t *t, int cols, int rows);
void vt_resize(vt_t *t, int cols, int rows);
void vt_feed(vt_t *t, const char *buf, int len);
void vt_render(const vt_t *t, gfx_surf_t *s, bool focused);

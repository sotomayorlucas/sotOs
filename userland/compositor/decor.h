/* SPDX-License-Identifier: MIT
 * decor · todo lo que el compositor dibuja: el fondo, la barra superior, el
 * marco de confianza de cada ventana, el contenido del cliente y el cursor.
 *
 * Lógica pura sobre una superficie `gfx_surf_t`: no conoce Microkit ni el
 * protocolo. Está separada para que tests/host/compositor_test.c pueda
 * comprobar, píxel por píxel, lo que sostiene a G3 (docs/ARCHITECTURE.md):
 *
 *  - El marco y la etiqueta de una ventana salen solo de `decor_win_t.label`,
 *    `.kind`, `.state`, `.color`, que el compositor llena con su tabla estática
 *    y con el estado de Mercury. Nada que venga del cliente entra ahí.
 *  - Lo que el cliente dice de sí mismo (`title`) se muestra aparte, saneado
 *    y, para un sotBox, precedido de "dice:".
 *  - Los píxeles del cliente se copian solo dentro del rectángulo de
 *    contenido, recortados, y nunca se lee fuera de su región shm: la
 *    geometría se vuelve a comprobar acá, antes de cada copia.
 *
 * Todas las funciones dibujan solo dentro de `clip`: así un repintado parcial
 * (el cursor que se mueve, una ventana que se arrastra) cuesta lo que mide.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "gfx.h"
#include "scene.h"

#define DECOR_COL_BG        0x00101820u
#define DECOR_COL_BAR       0x00182430u
#define DECOR_COL_TEXT      0x00E6E6E6u
#define DECOR_COL_DIM       0x00808890u
#define DECOR_COL_OPERATOR  0x0022A090u
#define DECOR_COL_HARDENING 0x00D08A20u
#define DECOR_COL_DECEPTION 0x00B050C8u
#define DECOR_COL_ALERT     0x00E03030u
#define DECOR_COL_DEAD      0x00606060u

#define DECOR_CURSOR_W 12
#define DECOR_CURSOR_H 19

typedef struct decor_win {
    /* De confianza: los llena el compositor, nunca el cliente. */
    scene_rect_t outer;
    const char *who;            /* "OPERADOR" o "SOTBOX" */
    const char *label;          /* nombre del cliente en la tabla estática */
    const char *detail;         /* "lucAs | hardening", o NULL */
    uint32_t color;
    bool focused;
    bool dead;
    const char *dead_reason;
    const char *claim_prefix;   /* "  dice: " para un sotBox */
    /* Del cliente: no confiable. */
    const char *title;
    const uint32_t *shm;        /* su región de píxeles, mapeada solo lectura */
    uint32_t shm_size;
    bool has_buf;
    uint32_t b_off, b_w, b_h, b_stride;
} decor_win_t;

typedef struct decor_bar {
    const char *focus_who;      /* NULL = sin foco */
    const char *focus_label;
    uint32_t focus_color;
    const char *status;         /* estado de Mercury, ya formateado */
    uint32_t status_color;
} decor_bar_t;

void decor_background(gfx_surf_t *fb, scene_rect_t clip);
void decor_window(gfx_surf_t *fb, scene_rect_t clip, const decor_win_t *w);
void decor_bar(gfx_surf_t *fb, scene_rect_t clip, const decor_bar_t *b);
void decor_cursor(gfx_surf_t *fb, scene_rect_t clip, int x, int y);
scene_rect_t decor_cursor_rect(int x, int y);

/* Copia `src` dejando solo ASCII imprimible. Devuelve la longitud. */
int decor_sanitize(char *dst, const char *src, int cap);

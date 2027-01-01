/* SPDX-License-Identifier: MIT
 * zcapture · z-core: la captura de pantalla que recibe quien la pide.
 *
 * El operador recibe la pantalla. Cualquier otro recibe un cuadro armado para
 * él ("shadow framebuffer"): el fondo, una barra superior sin datos, y sus
 * propias ventanas donde están, con su marco. No están las ventanas del
 * operador, y tampoco las de otros slots: un slot no ve los píxeles de otro por
 * ningún camino, y este no es la excepción. No se le contesta "no": se le
 * contesta eso, y nada en la respuesta dice que es distinto de lo que se ve.
 *
 * Lógica pura: dibuja con decor.c sobre la superficie que le dan.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "decor.h"

typedef struct zcap_win {
    decor_win_t look;           /* como lo dibujaría el escritorio */
    int client;                 /* de quién es */
    bool visible;
} zcap_win_t;

/* ¿Una ventana de `owner` aparece en la captura que pidió `requester`? */
bool zcapture_shows(uint32_t requester_domain, int requester, int owner);

/* Dibuja la captura en `out`. `wins` va del fondo hacia arriba; `bar` es la
 * barra de verdad, que solo se usa si quien pide es el operador. Devuelve
 * cuántas ventanas quedaron afuera. */
unsigned zcapture_render(gfx_surf_t *out, const zcap_win_t *wins, int count, uint32_t requester_domain, int requester,
                         const decor_bar_t *bar);

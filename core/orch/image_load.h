/* SPDX-License-Identifier: MIT
 * image_load · lleva la imagen de un programa de sotDB a un slot (sot/image.h):
 * pide un trozo a sotfs, se lo pasa al slot, espera que lo acepte y pide el
 * siguiente. Una carga por vez.
 *
 * No decide nada sobre la imagen: que sus páginas verifiquen lo asegura sotfs al
 * leerlas, y que valga (firma, slot, SHA-256) lo comprueba el slot. Este módulo
 * solo mira que las respuestas sean de esta carga y tengan sentido.
 */
#pragma once
#include <stdbool.h>
#include "orch.h"

typedef enum {
    IMAGE_LOAD_NOT_MINE = 0,    /* esa respuesta no es de la carga */
    IMAGE_LOAD_GOING,           /* era, y sigue */
    IMAGE_LOAD_DONE,            /* era la última, o terminó mal: la respuesta es lo que hay que mostrar */
} image_load_step_t;

/* Empieza a cargar el blob `name` en `slot_alias`. NULL, o por qué no se puede. */
const char *image_load_start(const char *slot_alias, const char *name);
/* Atiende una respuesta. Con IMAGE_LOAD_DONE la carga terminó; si la cortó este
 * módulo, deja en `r` el motivo como si lo hubiera contestado `p`. */
image_load_step_t image_load_step(orch_peer_t *p, sot_ctl_resp_t *r);
/* El operador no espera más. */
void image_load_abandon(void);

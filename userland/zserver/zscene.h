/* SPDX-License-Identifier: MIT
 * zscene · z-core: de la escena que publica z-wm a una vista en la que se puede
 * confiar (sot/zwm.h). Con esa vista se compone la pantalla y se decide a qué le
 * pega el puntero.
 *
 * z-wm decide dónde va cada ventana, pero es otro PD y se lo trata como a
 * cualquiera que escribe una región compartida: se copia con su contador
 * par/impar, y de la copia se usa solo lo que tiene sentido.
 *
 * Qué garantiza zsc_apply, para cualquier contenido de la escena:
 *  - la vista nombra solo superficies que z-core conoce (por su `gid` vigente),
 *    cada una a lo sumo una vez, y todo índice que deja en ella es válido;
 *  - los rectángulos quedan acotados: las cuentas de recorte y de "a qué le pega"
 *    que se hacen después no desbordan;
 *  - el foco es una ventana visible de la vista, o ninguno.
 * Lo que una escena válida NO puede hacer, porque no está en ella: cambiar el
 * dominio de confianza de una ventana, ni su marco, ni tapar la barra superior.
 * Verificado con CBMC (tests/cbmc/zscene_harness.c).
 *
 * Lógica pura: sin Microkit y sin memoria dinámica.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <sot/zwm.h>
#include "scene.h"

_Static_assert(Z_SCENE_MAX == SCENE_MAX_WIN, "la escena y la vista tienen el mismo lugar");

/* Hasta dónde puede estar una ventana, y cuánto puede medir por fuera. */
#define ZSC_POS_MAX 8192
#define ZSC_SIDE_MAX 4200
#define ZSC_W_MIN (2 * SCENE_BORDER + 1)
#define ZSC_H_MIN (SCENE_TITLE_H + SCENE_BORDER + 1)

typedef struct zsc_result {
    unsigned placed;            /* entradas que quedaron en la vista */
    unsigned rejected;          /* las que no: gid desconocido o repetido, o rectángulo imposible */
} zsc_result_t;

/* Copia la escena compartida. false si z-wm la estaba escribiendo y no se pudo
 * tomar entera: se sigue con la anterior. */
bool zsc_read(const z_scene_t *shared, z_scene_t *mine);

/* Arma `view` con la copia. `gid_of[i]` es el gid vigente de la superficie i de
 * z-core, o 0 si no existe; `wm_flags[i]` recibe lo que z-wm puso para ella. */
void zsc_apply(scene_t *view, const z_scene_t *mine, const uint32_t gid_of[SCENE_MAX_WIN], uint32_t wm_flags[SCENE_MAX_WIN],
               zsc_result_t *result);

/* Saca una ventana de la vista (su cliente la destruyó): no espera a z-wm. */
void zsc_remove(scene_t *view, int id);

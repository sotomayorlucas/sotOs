/* SPDX-License-Identifier: MIT
 * wm · la política de ventanas de Z Server: lo que corre en z-wm.
 *
 * Decide dónde va cada ventana (mosaico, flotantes, el lanzador como overlay),
 * cuál tiene el foco, qué hace un clic fuera del contenido, un arrastre o un
 * atajo, y en cuál de los escritorios está cada una. Lo recibe como eventos de
 * z-core y lo contesta como una escena (sot/zwm.h).
 *
 * Desde v1.4 (Z Server v2) decide además cómo se reparte el mosaico de cada
 * escritorio (tres repartos, una división que se corre, qué ventana es la
 * principal) y el tamaño de una ventana, con el teclado o arrastrando un borde.
 *
 * No ve píxeles, títulos ni teclas, y no puede: z-wm no mapea nada de eso
 * (tests/check_sdf.py). De cada ventana conoce un identificador y su dominio de
 * confianza, que es un dato que le llega y no algo que proponga.
 *
 * No guarda nada que no pueda reconstruir: si z-core lo reinicia, le vuelve a
 * contar las ventanas con el lugar que tenían (Z_SURF_RESTORE) y las adopta así.
 *
 * Lógica pura: sin Microkit y sin memoria dinámica. La geometría es la de scene.c.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <sot/zsurface.h>
#include <sot/zwm.h>
#include "scene.h"

#define WM_WORKSPACES 4u

/* Lo que z-wm guarda de cada ventana en z_scene_entry_t.flags, además de Z_WIN_VISIBLE. */
#define WM_F_SHOWN 2u           /* visible dentro de su escritorio */
#define WM_F_KIND_SHIFT 2
#define WM_F_KIND_MASK 3u
#define WM_F_MOVED 16u
#define WM_F_WS_SHIFT 5
#define WM_F_WS_MASK 3u
/* Z Server v2 (v1.4). El lugar de la ventana en el mosaico, y el reparto y la división de SU
 * escritorio (repetidos en cada ventana: es donde z-core le guarda cosas a z-wm). */
#define WM_F_RANK_SHIFT 7
#define WM_F_RANK_MASK 31u      /* 0..31: scene.c los mantiene en ese rango */
#define WM_F_LAYOUT_SHIFT 13
#define WM_F_LAYOUT_MASK 3u
#define WM_F_SPLIT_SHIFT 15
#define WM_F_SPLIT_MASK 0x1FFFFu    /* la división, en píxeles */

typedef enum { WM_NOTHING = 0, WM_CHANGED, WM_TEST_CRASH, WM_TEST_HANG } wm_action_t;

typedef struct wm {
    bool synced;                            /* ya llegó el Z_EV_RESET de este arranque */
    uint32_t epoch, acked, attention_ack;
    unsigned current;                       /* el escritorio que se ve */
    scene_t ws[WM_WORKSPACES];
    uint32_t gid[SCENE_MAX_WIN];            /* 0: ese lugar no tiene ventana */
    uint8_t trust[SCENE_MAX_WIN];
    uint8_t where[SCENE_MAX_WIN];           /* en qué escritorio está */
    int prev_focus;                         /* a quién vuelve el foco cuando se cierra el overlay */
    uint64_t ignored;                       /* eventos de otro arranque, o sin sentido */
} wm_t;

void wm_init(wm_t *w);
/* Atiende un evento. */
wm_action_t wm_event(wm_t *w, const z_wm_event_t *e);
/* Arma la escena que corresponde al estado actual. `seq` no se toca. */
void wm_scene(const wm_t *w, z_scene_t *out);
/* Publica una escena en la región compartida, con su contador par/impar. */
void wm_publish(z_scene_t *shared, const z_scene_t *scene);

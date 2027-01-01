/* SPDX-License-Identifier: MIT
 * zsurface · z-core: de la página de un cliente a una descripción de superficie
 * en la que se puede confiar (sot/zsurface.h).
 *
 * La página es del cliente y puede cambiar en cualquier momento, incluso entre
 * dos lecturas. Por eso acá cada campo se lee UNA vez, a una copia propia, y lo
 * que se valida y lo que después se usa para leer píxeles es la copia.
 *
 * Qué garantiza zs_snapshot cuando devuelve ZS_OK, para cualquier contenido de
 * la página y aunque cambie mientras se la lee:
 *  - `offset + stride * height <= frame_bytes`, sin desbordes: todo píxel
 *    (x < width, y < height) del buffer cae dentro de la región del cliente;
 *  - `active_buf_idx < num_bufs <= Z_SURFACE_BUFS_MAX`, y `offset` es el de ese buffer;
 *  - el daño está recortado a la superficie.
 * Está verificado con CBMC (tests/cbmc/zsurface_harness.c).
 *
 * Lógica pura: sin Microkit y sin memoria dinámica.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <sot/zsurface.h>

typedef enum {
    ZS_OK = 0,
    ZS_E_FREE,          /* el lugar no describe ninguna superficie */
    ZS_E_BUFS,          /* num_bufs fuera de 1..Z_SURFACE_BUFS_MAX */
    ZS_E_INDEX,         /* active_buf_idx >= num_bufs */
    ZS_E_FORMAT,
    ZS_E_SIZE,          /* ancho o alto en cero o demasiado grandes */
    ZS_E_STRIDE,        /* menor que el ancho, desalineado o enorme */
    ZS_E_BOUNDS,        /* el buffer no entra en la región de píxeles */
} zs_status_t;

/* La copia validada. Es memoria de z-core. */
typedef struct zs_snap {
    uint32_t surface_id;
    uint32_t num_bufs, active_buf_idx;
    uint32_t offset;                    /* del buffer activo en la región de píxeles */
    uint32_t width, height, stride, format;
    uint32_t damage_x, damage_y, damage_w, damage_h;
    uint32_t commit_seq;
} zs_snap_t;

/* Copia y valida una superficie. `frame_bytes` es el tamaño de la región de píxeles. */
zs_status_t zs_snapshot(const z_surface_ctrl_t *shared, uint32_t frame_bytes, zs_snap_t *out);

/* Busca en la página la superficie `surface_id` y la copia validada. Devuelve su
 * lugar (0..Z_SURFACE_MAX-1), o -1 si no hay ninguna válida con ese id. */
int zs_find(const z_client_ctrl_t *page, uint32_t surface_id, uint32_t frame_bytes, zs_snap_t *out);

const char *zs_why(zs_status_t status);

/* SPDX-License-Identifier: MIT
 * sot/zsurface.h · Z Server: lo que un cliente y z-core se dicen sobre píxeles.
 *
 * Cada cliente tiene, además de sus anillos (sot/wl.h) y de su región de
 * píxeles, dos páginas de un solo escritor:
 *
 *   z_client_ctrl_t   la escribe el cliente, z-core la mapea SOLO LECTURA
 *   z_client_done_t   la escribe z-core, el cliente la mapea SOLO LECTURA
 *
 * En la primera el cliente describe cada superficie (z_surface_ctrl_t): dónde
 * están sus buffers dentro de la región de píxeles, cuánto miden, cuál es el
 * activo, qué cambió. `commit_seq` se escribe al final: publica lo anterior. Un
 * `wl_surface.commit` por el anillo le avisa a z-core que mire.
 *
 * Qué hace z-core con eso (userland/zserver/zsurface.c), y es el contrato:
 *  - Antes de leer un solo píxel copia la cabecera entera a memoria propia, una
 *    lectura por campo, y valida LA COPIA: índice de buffer dentro de `num_bufs`,
 *    formato, medidas, y que `offset + stride * height` no pase de la región.
 *    Lo que el cliente escriba después en la página no cambia lo ya validado.
 *  - Contesta en la segunda página qué buffer está mostrando (`locked_buf_idx`:
 *    el cliente no debería dibujar ahí) y hasta qué `commit_seq` llegó.
 *
 * Por la misma página viajan dos pedidos que z-core contesta con política
 * (docs/ARCHITECTURE.md, sección 3):
 *  - captura de pantalla (`capture_req_seq`): la respuesta va a la región de
 *    captura del cliente, si el SDF le dio una. Un cliente que no es del operador
 *    recibe un cuadro sin las ventanas de nadie más. No se le dice que es así.
 *  - portapapeles (`clip_offer_*`, `clip_req_seq`): entre dominios distintos no
 *    pasa nada sin que el operador lo autorice con una tecla que atiende z-core.
 *    Lo bloqueado se contesta igual que un portapapeles vacío.
 */
#pragma once
#include <stdint.h>

#define Z_SURFACE_MAGIC 0x3153525Au     /* "ZRS1" */
#define Z_SURFACE_VERSION 1u
#define Z_SURFACE_MAX 4u                /* superficies por cliente */
#define Z_SURFACE_BUFS_MAX 4u           /* buffers por superficie */
#define Z_SURFACE_SIDE_MAX 4096u        /* ancho o alto máximo */
#define Z_CLIP_MAX 256u                 /* bytes de un portapapeles */
#define Z_PAGE_BYTES 0x1000u            /* cada una de las dos páginas */

/* Formatos de píxel: los mismos números que wl_shm. */
#define Z_FORMAT_ARGB8888 0u
#define Z_FORMAT_XRGB8888 1u

/* Dominios de confianza. Los asigna z-core por el canal del cliente (el SDF);
 * ningún otro PD los escribe ni los propone. */
#define Z_TRUST_OPERATOR 0u
#define Z_TRUST_LUCAS 1u
#define Z_TRUST_SOTHYPER 2u
#define Z_TRUST_DAVE 3u
#define Z_TRUST_DECEPTION 4u
#define Z_TRUST_DOMAINS 5u

/* Una superficie, descrita por su cliente. */
typedef struct z_surface_ctrl {
    uint32_t surface_id;                        /* el wl_surface que describe; 0 = lugar libre */
    uint32_t num_bufs;                          /* 1..Z_SURFACE_BUFS_MAX */
    uint32_t buf_offset[Z_SURFACE_BUFS_MAX];    /* dónde empieza cada buffer en la región de píxeles */
    uint32_t width, height;                     /* de todos sus buffers, en píxeles */
    uint32_t stride;                            /* bytes por fila */
    uint32_t format;                            /* Z_FORMAT_* */
    uint32_t active_buf_idx;                    /* el que hay que mostrar */
    uint32_t damage_x, damage_y, damage_w, damage_h;
    uint32_t commit_seq;                        /* se escribe al final: publica lo anterior */
} z_surface_ctrl_t;
_Static_assert(sizeof(z_surface_ctrl_t) == 64, "una superficie se describe en 64 bytes");

/* La página del cliente. */
typedef struct z_client_ctrl {
    uint32_t magic, version;
    z_surface_ctrl_t surface[Z_SURFACE_MAX];
    uint32_t capture_req_seq;                   /* cambia: "quiero una captura de la pantalla" */
    uint32_t clip_offer_seq;                    /* cambia: "copié esto" */
    uint32_t clip_offer_len;
    uint32_t clip_req_seq;                      /* cambia: "quiero pegar" */
    uint8_t clip_offer[Z_CLIP_MAX];
} z_client_ctrl_t;
_Static_assert(sizeof(z_client_ctrl_t) <= Z_PAGE_BYTES, "entra en una página");

typedef struct z_surface_done {
    uint32_t frame_done_seq;                    /* el commit_seq que z-core ya mostró */
    uint32_t locked_buf_idx;                    /* el buffer que z-core puede estar leyendo */
} z_surface_done_t;

/* La página de z-core. */
typedef struct z_client_done {
    uint32_t magic, version;
    z_surface_done_t surface[Z_SURFACE_MAX];
    uint32_t capture_done_seq;                  /* el capture_req_seq atendido */
    uint32_t capture_width, capture_height, capture_stride;     /* de lo que quedó en la región de captura */
    uint32_t clip_done_seq;                     /* el clip_req_seq atendido */
    uint32_t clip_len;                          /* 0: no hay nada (o no se dejó pasar) */
    uint8_t clip[Z_CLIP_MAX];
} z_client_done_t;
_Static_assert(sizeof(z_client_done_t) <= Z_PAGE_BYTES, "entra en una página");

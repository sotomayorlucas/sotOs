/* SPDX-License-Identifier: MIT
 * wl_tunnel · el extremo del VMM del túnel Wayland: lo que une al proxy del
 * invitado con userland/wayland_bridge y, por él, con el compositor del host.
 *
 *   invitado Linux                         sothyper_vmm_0                      compositor
 *   cliente -> socket Unix -> wl_proxy ==> wl_tunnel -> wayland_bridge ====> anillos sot/wl.h
 *                              (tramas por una virtio-console)   (bridge.c, sin cambios)  región shm (solo r)
 *
 * Es el anfitrión de wayland_bridge en sotHyper, como lo fue el servidor de
 * ABI en LucAs: le da al puente los bytes que el cliente escribió y le pide
 * los que le tiene que entregar. Lo que cambia es que acá el cliente está del
 * otro lado de un kernel invitado, así que:
 *  - los bytes llegan en tramas (wl_tunnel_proto.h), no por una llamada;
 *  - la memoria de un pool no se puede leer en el lugar: el proxy manda los
 *    bloques que cambian y este módulo los aplica a un ESPEJO del pool, en
 *    memoria propia del VMM. Ese espejo es lo que el puente lee en cada commit.
 *
 * Lógica pura: sin Microkit, sin libvmm, sin memoria dinámica. Quien lo usa le
 * pasa los bytes que el invitado escribió y retira los que hay para él
 * (guest_wl.c en el VMM; tests/host/tunnel_host.c en las pruebas).
 *
 * Qué garantiza frente a un invitado hostil:
 *  - Toda trama se valida antes de usarse: marca, tipo, largo, identificadores.
 *  - Ni el offset ni el largo de un bloque se dan por buenos: se acotan acá
 *    contra el tamaño del espejo de ESE pool. Nada se escribe fuera de la
 *    arena de espejos.
 *  - La suma de los espejos no pasa de la arena (WLT_ARENA_BYTES).
 *  - Siempre consume todo lo que el invitado mandó: nunca lo deja esperando.
 *    Si el compositor no da abasto y lo pendiente no entra, corta la conexión
 *    (y lo cuenta) antes que crecer o frenar al invitado.
 *  - Lo que llega a la región shm del slot lo escribe wayland_bridge, que
 *    valida cada copia contra el pool y contra la región; y el compositor
 *    vuelve a validar cada buffer. Este módulo no escribe la región.
 *
 * Qué NO garantiza: que lo que dibuja el invitado sea lo que su cliente
 * quiso. El proxy es código del invitado: un invitado comprometido puede
 * mandar los píxeles y los mensajes que quiera, dentro de sus ventanas.
 *
 * Límites:
 *  - Un cliente Wayland por slot.
 *  - Hasta WLT_POOLS pools; la arena de espejos se reusa recién cuando el
 *    cliente no tiene ningún pool abierto, y un pool solo puede crecer si es
 *    el último que se abrió.
 *  - El archivo que se le entrega al cliente (el mapa de teclado) no pasa de
 *    WLT_FILE_MAX bytes.
 *  - Una trama mal formada deja el túnel inservible hasta reiniciar el slot.
 *  - Los píxeles se copian tres veces (pool -> trama -> espejo -> región shm)
 *    y cruzan una consola: sirve para clientes chicos, no para video.
 *
 * TODO(clementina): un transporte de píxeles que no pase por la consola (una
 * ventana de memoria compartida entre el proxy y el VMM, con sus avisos).
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "bridge.h"
#include "wl_tunnel_proto.h"

#define WLT_OUT_BYTES 32768u        /* tramas listas para el invitado */
#define WLT_PEND_BYTES 32768u       /* bytes del cliente que esperan a que el puente los tome */
#define WLT_FILE_MAX 8192u          /* archivo más grande que se le manda al cliente (el mapa de teclado) */
/* Lugar que se exige antes de pedirle eventos al puente: un archivo entero,
 * en tres tramas como mucho, y la trama de eventos que lo nombra. */
#define WLT_OUT_RESERVE (WLT_FILE_MAX + 4u * WLT_HDR_BYTES + WLT_FRAME_MAX)

typedef enum {
    WLT_IDLE,           /* sin cliente */
    WLT_CONNECTED,
    WLT_DEAD,           /* el flujo del invitado dejó de ser creíble: hasta wlt_reset() */
} wlt_state_t;

typedef struct wlt_stats {
    uint64_t frames_in, frames_out;
    uint64_t connects;
    uint64_t hangups;           /* conexiones que cortó el VMM */
    uint64_t pool_bytes;        /* bytes de píxeles aplicados a los espejos */
    uint64_t bad_frames;        /* tramas bien delimitadas pero inválidas: descartadas */
    uint64_t overflows;         /* cortes porque lo pendiente no entraba */
    uint64_t dropped_bytes;     /* bytes del invitado descartados con el túnel muerto o sin compositor */
    const char *last_error;     /* motivo del último corte o descarte, o NULL */
} wlt_stats_t;

typedef struct wlt_mirror {
    bool open;
    uint32_t base;              /* dónde empieza en la arena */
    uint32_t size;
} wlt_mirror_t;

typedef struct wlt {
    bool has_bridge;            /* false: el sistema no tiene compositor para este slot */
    wb_t bridge;
    wlt_state_t state;
    uint8_t *arena;             /* espejos de los pools */
    uint32_t arena_bytes;
    uint32_t arena_used;
    wlt_mirror_t mirror[WLT_POOLS];
    uint32_t close_pending;     /* pools cuyo WLT_H_POOL_CLOSE falta mandar, por bit */
    bool hangup_pending;
    uint32_t next_file;

    uint8_t in[WLT_FRAME_MAX];  /* trama del invitado en armado */
    uint32_t in_len;

    uint8_t pend[WLT_PEND_BYTES];   /* tramas WLT_G_DATA completas, en orden */
    uint32_t pend_head, pend_tail;
    uint32_t pend_done;         /* bytes de la primera que el puente ya tomó */

    uint8_t out[WLT_OUT_BYTES]; /* tramas para el invitado */
    uint32_t out_len;

    wlt_stats_t stats;
} wlt_t;

/* `wl_ctrl` y `shm` son los anillos y la región hacia el compositor (extremo
 * A, como cualquier cliente), o NULL si este sistema no tiene compositor.
 * `arena` es memoria privada de quien llama, de `arena_bytes`. */
void wlt_init(wlt_t *t, void *wl_ctrl, uint32_t ring_bytes, uint8_t *shm, uint32_t shm_bytes, uint8_t *arena,
              uint32_t arena_bytes);
/* La página de sot/zsurface.h de este cliente, si el sistema tiene compositor: el puente deja
 * ahí qué buffer hay que mostrar en cada commit. */
void wlt_attach_z(wlt_t *t, void *surf_page);
/* El invitado se detuvo o se reinicia: se cierra su conexión y el túnel
 * vuelve al estado inicial. */
void wlt_reset(wlt_t *t);
/* Bytes que el invitado escribió en el dispositivo. Los consume todos. */
void wlt_from_guest(wlt_t *t, const uint8_t *bytes, uint32_t len);
/* Mueve lo pendiente en los dos sentidos. Hay que llamarla después de
 * wlt_from_guest y cuando el compositor notifica. */
void wlt_pump(wlt_t *t);
/* Lo que hay para el invitado: se mira, se escribe lo que el dispositivo
 * acepte y se descuenta. */
const uint8_t *wlt_out_peek(const wlt_t *t, uint32_t *len);
void wlt_out_consume(wlt_t *t, uint32_t len);
/* true una vez por tanda de pedidos escritos al compositor: hay que notificarlo. */
bool wlt_take_notify(wlt_t *t);
const char *wlt_state_name(const wlt_t *t);

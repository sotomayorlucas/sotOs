/* SPDX-License-Identifier: MIT
 * wl_server · el lado servidor del protocolo Wayland para UN cliente, sobre
 * los anillos de sot/wl.h.
 *
 * Lógica pura: lee pedidos de un anillo, valida, mantiene los objetos del
 * cliente y escribe eventos en el otro. No conoce Microkit, ni el framebuffer,
 * ni a los demás clientes: lo que le importa al escritorio (apareció una
 * ventana, cambió su contenido, el cliente quedó detenido) lo avisa por
 * `wls_ops_t`. Por eso la misma implementación corre en el PD compositor y en
 * las pruebas de host (tests/host/compositor_test.c, tests/host/bridge_test.c).
 *
 * Qué garantiza:
 *  - Todo pedido se valida contra una copia privada (sot_wl_recv copia antes).
 *  - Un buffer solo existe si (offset, ancho, alto, stride) caen enteros dentro
 *    de la región shm del cliente: `wls_buffer_error` es el único juez, y la
 *    geometría que queda en `wls_surface_t` es la ya validada.
 *  - Un error de protocolo detiene al cliente para siempre (`dead`): no se lo
 *    vuelve a leer. Lo que no entra en el anillo de eventos se cuenta.
 *  - Un cliente tiene a lo sumo WLS_MAX_SURFACES superficies y WLS_MAX_OBJ
 *    objetos: no puede hacer crecer nada.
 *
 * Qué no implementa: popups, subsuperficies, wl_output, wl_data_device,
 * regiones (se aceptan y se ignoran), escala y transformaciones de buffer, y
 * el daño parcial (cada commit repinta la ventana entera).
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <sot/wl.h>

#define WLS_MAX_OBJ 64
#define WLS_MAX_SURFACES 4
#define WLS_TITLE_MAX 48
#define WLS_APP_ID_MAX 32
#define WLS_PUMP_BUDGET 256     /* pedidos por llamada: un cliente no retiene al compositor */

typedef struct wls_obj {
    uint32_t id;
    uint8_t type;               /* 0 = libre */
    uint8_t slot;               /* superficie a la que pertenece, si corresponde */
    uint8_t version;            /* wl_seat: la que pidió el cliente al hacer bind */
    uint32_t off, w, h, stride; /* buffer: geometría validada. pool: w = tamaño */
} wls_obj_t;

/* Una superficie con (o camino a tener) rol de xdg_toplevel: una ventana. */
typedef struct wls_surface {
    uint32_t surface_id, xdg_id, toplevel_id;   /* 0 = todavía no existe */
    uint32_t pending_buf;       /* lo adjuntado y sin confirmar */
    bool pending_attach;
    uint32_t frame_cb;
    bool has_buf;
    uint32_t b_off, b_w, b_h, b_stride;         /* contenido confirmado, ya validado */
    char title[WLS_TITLE_MAX];  /* lo que el cliente dice; quien lo muestre debe sanearlo */
    char app_id[WLS_APP_ID_MAX];
    int conf_w, conf_h;         /* último tamaño configurado */
} wls_surface_t;

/* Avisos hacia el escritorio. Todos reciben el `ctx` de wls_init. */
typedef struct wls_ops {
    void (*toplevel_created)(void *ctx, int slot);
    void (*toplevel_destroyed)(void *ctx, int slot);
    void (*content_changed)(void *ctx, int slot);   /* buffer o título nuevos */
    void (*app_id_changed)(void *ctx, int slot);
    void (*seat_changed)(void *ctx);                /* el cliente creó su teclado o su puntero */
    void (*killed)(void *ctx);
} wls_ops_t;

typedef struct wls_client {
    sot_duplex_t io;            /* tx: hacia el cliente; rx: desde el cliente */
    uint32_t shm_size;
    const wls_ops_t *ops;
    void *ctx;
    bool dead;
    const char *dead_reason;
    bool notify;                /* se escribió algo: hay que avisarle al cliente */
    wls_obj_t obj[WLS_MAX_OBJ];
    wls_surface_t surf[WLS_MAX_SURFACES];
    uint32_t keyboard_id, pointer_id;
    uint8_t pointer_version;    /* la de su wl_seat: a un puntero no se le mandan eventos más nuevos */
    uint32_t serial, time;
    uint32_t resets;            /* conexiones que el cliente dio por terminadas */
} wls_client_t;

/* `ctrl` es la base del par de anillos visto desde el compositor (extremo B). */
void wls_init(wls_client_t *c, void *ctrl, uint32_t ring_bytes, uint32_t shm_size, const wls_ops_t *ops, void *ctx);

/* Atiende lo pendiente del cliente, hasta WLS_PUMP_BUDGET pedidos. */
void wls_pump(wls_client_t *c);

/* true si quedó algo sin atender (se agotó el presupuesto de wls_pump). */
bool wls_backlog(const wls_client_t *c);

/* true una sola vez por tanda de eventos escritos: el llamador notifica el canal. */
bool wls_take_notify(wls_client_t *c);

/* NULL si el buffer cabe entero en `pool_size` bytes; si no, el motivo. */
const char *wls_buffer_error(uint32_t pool_size, uint32_t off, uint32_t w, uint32_t h, uint32_t stride,
                             uint32_t format);

/* Eventos hacia el cliente. `slot` es el índice en surf[]. Si el cliente no
 * creó el objeto correspondiente (teclado, puntero), no hacen nada. */
void wls_configure(wls_client_t *c, int slot, int w, int h, bool activated);
void wls_keyboard_enter(wls_client_t *c, int slot, uint32_t mods);
void wls_keyboard_leave(wls_client_t *c, int slot);
void wls_keyboard_modifiers(wls_client_t *c, uint32_t mods);
void wls_keyboard_key(wls_client_t *c, uint32_t code, bool pressed);
void wls_pointer_enter(wls_client_t *c, int slot, int x, int y);
void wls_pointer_leave(wls_client_t *c, int slot);
void wls_pointer_motion(wls_client_t *c, int x, int y);
void wls_pointer_button(wls_client_t *c, uint32_t button, bool pressed);
void wls_pointer_axis(wls_client_t *c, int steps);

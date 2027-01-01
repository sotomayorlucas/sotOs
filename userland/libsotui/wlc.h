/* SPDX-License-Identifier: MIT
 * wlc · cliente Wayland mínimo sobre sot/wl.h, para los PDs nativos.
 *
 * Una ventana (xdg_toplevel) con un buffer XRGB8888 en la región shm estática,
 * teclado y puntero. Sin asignación dinámica y sin estado global: todo vive en
 * `wlc_t`. Guiado por eventos: se llama a wlc_dispatch() desde notified() y
 * devuelve qué pasó.
 *
 * Límites: una sola ventana, sin rueda ni cursor propio. Si el cliente no
 * consume las colas de teclas o de clics, lo que no entra se descarta.
 */
#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <sot/wl.h>
#include <sot/zsurface.h>
#include "gfx.h"

#define WLC_EV_CONFIGURED 1u   /* hay tamaño nuevo: redibujar todo y wlc_commit() */
#define WLC_EV_KEY        2u   /* hay teclas en la cola: wlc_next_key() */
#define WLC_EV_FOCUS      4u
#define WLC_EV_POINTER    8u
#define WLC_EV_CLIP      16u   /* llegó la respuesta a wlc_clip_request(): wlc_clip_take() */   /* el puntero se movió o hay clics: wlc_next_click() */

#define WLC_QUEUE 32

typedef struct wlc_key {
    uint32_t code;
    uint32_t state;
    uint32_t mods;
} wlc_key_t;

/* Un cambio de botón, con la posición del puntero en ese momento (en píxeles
 * de la ventana). */
typedef struct wlc_click {
    int x, y;
    uint32_t button;          /* SOT_BTN_* */
    bool pressed;
} wlc_click_t;

typedef struct wlc {
    sot_duplex_t io;
    uint32_t *shm;
    uint32_t shm_size;
    unsigned ch;
    const char *title, *app_id;
    int stage;
    uint32_t g_comp, g_shm, g_wm, g_seat;
    bool configured, focused;
    int pend_w, pend_h;       /* tamaño anunciado, a la espera del configure de xdg_surface */
    uint32_t mods;
    gfx_surf_t surf;
    wlc_key_t keys[WLC_QUEUE];
    unsigned kh, kt;
    bool pointer_inside;
    int pointer_x, pointer_y;
    wlc_click_t clicks[WLC_QUEUE];
    unsigned ch_head, ch_tail;
    z_client_ctrl_t *z;             /* la página donde este cliente describe su superficie (sot/zsurface.h) */
    const z_client_done_t *z_done;  /* y donde z-core le contesta */
    bool clip_waiting;              /* se pidió pegar y todavía no llegó la respuesta */
} wlc_t;

void wlc_init(wlc_t *c, void *ctrl, uint32_t ctrl_size, void *shm, uint32_t shm_size, unsigned ch,
              const char *title, const char *app_id);
unsigned wlc_dispatch(wlc_t *c);
bool wlc_next_key(wlc_t *c, wlc_key_t *k);
bool wlc_next_click(wlc_t *c, wlc_click_t *k);
void wlc_commit(wlc_t *c);
void wlc_set_title(wlc_t *c, const char *title);
/* Las dos páginas de sot/zsurface.h. Hay que llamarla después de wlc_init: sin
 * ellas z-core no muestra el contenido de la ventana. */
void wlc_attach_z(wlc_t *c, void *surf_page, const void *done_page);
/* Portapapeles. Copiar deja `len` bytes (hasta Z_CLIP_MAX) a disposición; pedir
 * pegar no contesta enseguida: la respuesta llega como WLC_EV_CLIP y se retira
 * con wlc_clip_take, que devuelve cuántos bytes hay (0: nada, o no se dejó pasar). */
void wlc_clip_offer(wlc_t *c, const void *data, uint32_t len);
void wlc_clip_request(wlc_t *c);
uint32_t wlc_clip_take(wlc_t *c, uint8_t out[Z_CLIP_MAX]);

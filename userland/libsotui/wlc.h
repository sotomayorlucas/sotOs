/* SPDX-License-Identifier: MIT
 * wlc · cliente Wayland mínimo sobre sot/wl.h, para los PDs nativos.
 * Una ventana (xdg_toplevel) con un buffer XRGB8888 en la región shm estática.
 * Sin asignación dinámica. Guiado por eventos: se llama a wlc_dispatch() desde
 * notified() y devuelve qué pasó.
 */
#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <sot/wl.h>
#include "gfx.h"

#define WLC_EV_CONFIGURED 1u   /* hay tamaño nuevo: redibujar todo y wlc_commit() */
#define WLC_EV_KEY        2u   /* hay teclas en la cola: wlc_next_key() */
#define WLC_EV_FOCUS      4u

typedef struct wlc_key { uint32_t code; uint32_t state; uint32_t mods; } wlc_key_t;

typedef struct wlc {
    sot_duplex_t io;
    uint32_t *shm;
    uint32_t shm_size;
    unsigned ch;
    const char *title, *app_id;
    int stage;
    uint32_t g_comp, g_shm, g_wm, g_seat;
    bool configured, focused;
    uint32_t mods;
    gfx_surf_t surf;
    wlc_key_t keys[32];
    unsigned kh, kt;
} wlc_t;

void wlc_init(wlc_t *c, void *ctrl, uint32_t ctrl_size, void *shm, uint32_t shm_size, unsigned ch,
              const char *title, const char *app_id);
unsigned wlc_dispatch(wlc_t *c);
bool wlc_next_key(wlc_t *c, wlc_key_t *k);
void wlc_commit(wlc_t *c);
void wlc_set_title(wlc_t *c, const char *title);

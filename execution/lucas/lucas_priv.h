/* SPDX-License-Identifier: MIT
 * lucas_priv.h · interfaz interna entre el núcleo de LucAs (lucas.c) y su
 * módulo gráfico (lucas_gfx.c).
 *
 * El módulo gráfico es todo lo que hace falta para que el invitado sea un
 * cliente Wayland: un socket Unix emulado, memfd y mmap, y wayland_bridge.
 * Vive aparte por una decisión de alcance (docs/ROADMAP.md, principio 1):
 * LucAs es para servicios chicos, y lo gráfico pesado va a sotHyper. Así el
 * desvío queda aislado: un slot que no se compila con SLOT_WINDOW_BRIDGE no
 * contiene este código ni atiende estas llamadas.
 *
 * No es una interfaz pública: nada fuera de execution/lucas/ la incluye.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "guest_loader.h"

/* ---- tabla de descriptores del invitado (la administra lucas.c) ---- */

typedef enum {
    FD_FREE,
    FD_CONSOLE,
    FD_SOCKET,                /* TCP, antes de listen */
    FD_LISTENER,
    FD_CONN,
    FD_UNIX,                  /* slot gráfico: socket Unix sin conectar */
    FD_WAYLAND,               /* slot gráfico: socket Unix conectado al puente */
    FD_MEMFD,                 /* slot gráfico: archivo de memoria (guest_shm.h) */
} fd_kind_t;

typedef struct fd_entry {
    fd_kind_t kind;
    int conn;                 /* FD_CONN: índice en conns[]. FD_MEMFD: archivo de guest_shm */
} fd_entry_t;

#define MAX_FDS 16

/* ---- lo que el núcleo le da al módulo gráfico ---- */

void *lucas_guest_ptr(uint64_t addr, uint64_t len);     /* NULL si el rango no es del invitado */
int lucas_fd_alloc(fd_kind_t kind, int index);
fd_entry_t *lucas_fd_get(long fd);
bool lucas_fd_readable(const fd_entry_t *f);
void lucas_return(long result);     /* reanuda al invitado con `result` en x0 */
void lucas_block(void);             /* el invitado queda bloqueado; se reintenta con el próximo evento */

/* ---- lo que el módulo gráfico le da al núcleo ---- */

/* Dónde encuentra el invitado al compositor: va en su entorno. */
#define GFX_RUNTIME_DIR "/run/sot"
#define GFX_SOCKET_NAME "wayland-0"

typedef struct gfx_status {
    const char *state;        /* "sin cliente", "conectado" o "cortado" */
    const char *error;        /* motivo del corte, o NULL */
    uint32_t commits;
    uint64_t pixel_bytes;     /* bytes de píxeles que salieron del invitado */
} gfx_status_t;

/* Una vez, al arrancar el PD: los anillos y la región shm hacia el compositor. */
void gfx_init(void *wl_ctrl, uint32_t ring_bytes, uint8_t *wl_shm, uint32_t shm_bytes);
/* En cada arranque del invitado: la arena de mmap y memfd dentro de su memoria. */
void gfx_start(const guest_mem_t *mem, uint64_t arena_base, uint64_t arena_bytes);
/* El invitado terminó, faltó o se lo detuvo: se cierra su conexión Wayland. */
void gfx_hangup(void);
/* Atiende la llamada `nr` si es una de las suyas. Devuelve false si no lo es.
 * Si lo es, *resumed dice si el invitado ya fue reanudado (false = bloqueado). */
bool gfx_syscall(long nr, const uint64_t args[6], bool *resumed);
bool gfx_readable(void);            /* el socket Wayland tiene algo para leer */
void gfx_close(const fd_entry_t *f);
void gfx_on_compositor(void);       /* el compositor notificó */
bool gfx_take_notify(void);         /* hay que notificar al compositor */
void gfx_status(gfx_status_t *out);

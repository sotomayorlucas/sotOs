/* SPDX-License-Identifier: MIT
 * wayland_bridge · traductor entre un cliente Wayland de socket y los anillos
 * de sot/wl.h del compositor del host.
 *
 * Un cliente Wayland estándar habla por un socket Unix: manda bytes y, fuera
 * de banda, descriptores de archivo (el del pool de wl_shm; recibe el del mapa
 * de teclado). El compositor de sotOs habla el mismo formato de cable, pero
 * por dos anillos y sin descriptores. Este módulo es la traducción, y nada
 * más: no tiene sockets ni llamadas al sistema. Quien lo aloja (el servidor
 * LucAs, o el VMM de sotHyper) le da los bytes y los descriptores que el
 * cliente escribió y le pide los que le tiene que entregar.
 *
 * Reenvía los mensajes sin interpretarlos, con tres excepciones:
 *  1. wl_shm.create_pool(id, fd, size): el fd no cruza. El puente le pide a su
 *     anfitrión la memoria que ese fd respalda (`pool_open`), le reserva al
 *     pool un tramo de la región shm del slot y reenvía create_pool(id, tramo).
 *     Los offsets de create_buffer se corren al tramo.
 *  2. wl_surface.commit: antes de reenviarlo copia la zona dañada del buffer
 *     adjunto, de la memoria del invitado a la región shm. Es el ÚNICO punto
 *     por el que salen píxeles del invitado, y la región siempre contiene el
 *     último cuadro confirmado, nunca uno a medio dibujar.
 *  3. wl_keyboard.keymap: el compositor anuncia "sin mapa"; el puente lo
 *     convierte en un mapa xkb fijo (keymap.h) con su fd, como exige el
 *     protocolo estándar.
 *
 * Qué garantiza:
 *  - No reserva memoria y todo está acotado: WB_MAX_OBJ objetos seguidos,
 *    WB_MAX_POOLS pools, la suma de los pools no pasa de la región shm.
 *  - Nunca lee fuera de la memoria que el anfitrión declaró para un pool ni
 *    escribe fuera de la región shm: cada copia se valida contra los dos.
 *  - El invitado no puede fabricar el pedido de transporte (objeto 0): un
 *    mensaje así corta la conexión acá.
 *
 * Qué NO garantiza: que los mensajes sean Wayland válido. Eso lo juzga el
 * compositor, que no confía en el puente más que en cualquier cliente.
 *
 * Límites: mensajes de hasta SOT_WL_MSG_MAX bytes (Wayland admite 4096); un
 * cliente por puente; si el compositor detiene al cliente por un error de
 * protocolo, el puente no se entera y el cliente queda esperando.
 * TODO(clementina): devolverle al cliente un wl_display.error en ese caso.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <sot/wl.h>
#include <sot/zsurface.h>

#define WB_MAX_OBJ 64
#define WB_MAX_POOLS 4
#define WB_MAX_FDS 4
#define WB_IN_BYTES (2u * SOT_WL_MSG_MAX)
#define WB_OUT_BYTES 4096u
#define WB_POOL_ALIGN 0x1000u

/* Lo que el puente necesita de quien lo aloja. Un "fd" es el identificador
 * con que el anfitrión nombra un descriptor del cliente: un fd real en Linux,
 * un índice de archivo en LucAs. */
typedef struct wb_ops {
    /* Toma el fd que el cliente mandó con create_pool. Devuelve un manejador
     * (>= 0) que mantiene viva esa memoria aunque el cliente cierre el fd, o -1.
     * En los dos casos el fd queda consumido: el puente no lo vuelve a nombrar. */
    int (*pool_open)(void *ctx, int fd);
    /* Memoria actual del pool y su tamaño, o NULL si ya no existe. */
    const uint8_t *(*pool_memory)(void *ctx, int handle, uint32_t *size);
    void (*pool_close)(void *ctx, int handle);
    /* Un fd nuevo, para el cliente, con el texto `text` (el mapa xkb). -1 si no se puede. */
    int (*keymap_fd)(void *ctx, const char *text, uint32_t size);
    /* El puente recibió un fd que no va a usar. */
    void (*discard_fd)(void *ctx, int fd);
} wb_ops_t;

typedef struct wb_obj {
    uint32_t id;
    uint8_t type;               /* 0 = libre */
    uint8_t pool;               /* buffer: índice de su pool */
    uint32_t off, w, h, stride; /* buffer: geometría dentro del pool del cliente */
    uint32_t format;            /* buffer: el de wl_shm */
    uint32_t attached;          /* superficie: buffer adjunto y sin confirmar */
    uint32_t committed;         /* superficie: último buffer cuyos píxeles se copiaron */
    bool attach_new;            /* superficie: el buffer cambió desde el último commit */
    bool damaged;
    int dx0, dy0, dx1, dy1;     /* superficie: daño acumulado */
} wb_obj_t;

typedef struct wb_pool {
    bool used;
    bool destroyed;             /* el cliente destruyó el wl_shm_pool; quedan buffers */
    uint32_t id;
    int handle;
    uint32_t size;              /* lo que declaró el cliente */
    uint32_t host_base;         /* dónde empieza su tramo en la región shm */
    uint32_t host_span;         /* tramo reservado (size redondeado a página) */
    uint32_t buffers;
} wb_pool_t;

typedef struct wb {
    sot_duplex_t io;            /* tx: hacia el compositor; rx: desde el compositor */
    uint8_t *shm;
    uint32_t shm_size;
    const wb_ops_t *ops;
    void *ctx;
    bool connected;
    bool broken;                /* error fatal del cliente: no se acepta nada más */
    const char *error;
    bool reset_pending;         /* falta avisarle al compositor que la conexión terminó */
    bool notify;
    wb_obj_t obj[WB_MAX_OBJ];
    wb_pool_t pool[WB_MAX_POOLS];
    uint8_t in[WB_IN_BYTES];    /* bytes del cliente todavía sin reenviar */
    uint32_t in_len;
    int in_fds[WB_MAX_FDS];
    uint32_t in_nfds;
    uint8_t out[WB_OUT_BYTES];  /* eventos todavía sin entregar al cliente */
    uint32_t out_len;
    int out_fds[WB_MAX_FDS];
    uint32_t out_nfds;
    z_client_ctrl_t *z;         /* la página donde se describen las superficies para z-core, o NULL */
    uint64_t pixels_copied;     /* bytes de píxeles que salieron del invitado */
    uint32_t commits;
} wb_t;

/* `ctrl` es la base del par de anillos vista desde el cliente (extremo A). */
void wb_init(wb_t *b, void *ctrl, uint32_t ring_bytes, uint8_t *shm, uint32_t shm_size, const wb_ops_t *ops,
             void *ctx);

/* La página de sot/zsurface.h de este cliente. Desde que se la da, cada commit
 * deja ahí qué buffer de la región shm hay que mostrar: es lo que z-core valida y
 * usa para leer píxeles. Sin ella el puente funciona igual (las pruebas de host). */
void wb_attach_z(wb_t *b, void *surf_page);

/* El cliente abrió / cerró su socket. Cerrar suelta todo y le avisa al compositor. */
bool wb_connect(wb_t *b);
void wb_disconnect(wb_t *b);

/* Bytes y fds que el cliente escribió en su socket. Devuelve cuántos bytes se
 * aceptaron (0 = no hay lugar ahora), o -1 si el cliente violó el protocolo de
 * forma que el puente no puede seguir (queda `broken`).
 * Los fds pasan a ser del puente salvo cuando devuelve 0: entonces no tomó
 * nada y el llamador reintenta con los mismos. */
int wb_write(wb_t *b, const uint8_t *data, uint32_t len, const int *fds, uint32_t nfds);

/* Bytes y fds para que el cliente lea de su socket. Los fds se entregan todos
 * junto con los primeros bytes. */
uint32_t wb_read(wb_t *b, uint8_t *data, uint32_t max, int *fds, uint32_t max_fds, uint32_t *nfds);

/* Mueve lo que haya pendiente en los dos sentidos. Hay que llamarla cuando el
 * compositor notifica. */
void wb_pump(wb_t *b);

bool wb_readable(wb_t *b);      /* hay algo para que el cliente lea */
bool wb_writable(const wb_t *b);

/* true una sola vez por tanda de pedidos escritos: el anfitrión notifica al compositor. */
bool wb_take_notify(wb_t *b);

/* SPDX-License-Identifier: MIT
 * store · el almacén de artefactos de sotFS sobre sotDB, sin dependencias de
 * Microkit.
 *
 * Qué es. Lo que sotOs guarda para buscar por clave, reemplazar de forma
 * atómica y leer verificado: los `.mrepro` de Shadow Twin y los blobs con su
 * manifiesto. Vive en la zona de sotDB del disco (sotfs.h), en un B-Tree
 * copy-on-write con punteros Merkle (core/sotdb/). Este módulo solo decide
 * QUÉ claves hay y cómo se parte un artefacto que no entra en un valor; todo lo
 * demás (páginas, confirmación atómica, hashes) es de sotDB, a través de
 * core/sotdb/ffi/sotdb.h.
 *
 * Las claves. Se ordenan byte a byte, así que los números van en big-endian:
 * recorrer un prefijo los devuelve en orden.
 *
 *   "mrepro/" + secuencia (u64 BE)        un `.mrepro` tal cual llegó (sot/evidence.h).
 *                                         La secuencia empieza en 1 y no se reusa.
 *   "meta/mrepro-next"                    u64 LE: la secuencia del próximo `.mrepro`.
 *   "manifest/" + nombre                  el manifiesto de un blob, 40 bytes:
 *                                         longitud u32 LE, trozos u32 LE, SHA-256 del contenido.
 *   "meta/export"                         40 bytes: u64 LE, el número del último paquete de
 *                                         evidencia, y su SHA-256 (sot/export.h).
 *   "blob/" + nombre + "/" + índice (u32 BE)   un trozo del blob: STORE_CHUNK bytes, salvo
 *                                         el último, que tiene lo que quede (nunca 0).
 *   "trace/" + posición (u64 BE)          un registro de sotTrace (sot/trace.h), 112 bytes, en el
 *                                         orden en que llegó. La posición empieza en 1 y no se reusa.
 *   "meta/trace-next"                     u64 LE: la posición del próximo registro de sotTrace.
 *   "payload/" + posición (u64 BE)        la carga de un señuelo (sot/evidence.h): encabezado y mensaje.
 *   "meta/payload-next"                   u64 LE: la posición de la próxima carga.
 *
 * Un nombre es [A-Za-z0-9._-]{1,32}: no puede tener '/', y por eso el prefijo
 * de un blob nunca es prefijo de otro.
 *
 * Troceo. Un valor de sotDB tiene tope de 1024 bytes. Un `.mrepro` mide hasta
 * 584 y entra entero. Un blob se parte en trozos de STORE_CHUNK = 1024 bytes;
 * el manifiesto dice cuántos son y el SHA-256 del contenido completo. Los
 * trozos, el manifiesto y, si el nombre ya existía, el borrado de los trozos
 * que sobran del anterior van en UNA transacción: tras un corte está el blob
 * anterior entero o el nuevo entero.
 *
 * Qué garantiza:
 *  - Una operación de escritura que devuelve STORE_OK ya pasó la segunda
 *    barrera de sotDB (qué vale esa barrera: README de core/sotfs/).
 *  - Lo que se entrega se leyó en ese momento del disco, cada página comparada
 *    con el hash que guarda quien la apunta. Un blob, además, se entrega solo
 *    si el SHA-256 recalculado de todos sus trozos es el de su manifiesto.
 *  - Sin `malloc`, sin recursión; los límites son las constantes de abajo.
 * Qué NO:
 *  - Hay UNA base por programa (la de sotdb.h): `store_t` guarda lo que este
 *    módulo recuerda de ella, no la base.
 *  - Nada frente a quien reescribe el disco entero con hashes coherentes, ni
 *    frente a un disco devuelto a un estado anterior: la raíz no está firmada
 *    y no hay ancla fuera del disco.
 *  - No hay borrado de artefactos ni se compacta.
 *  - Si al abrir no verifican las páginas donde están el contador de `.mrepro`
 *    o los manifiestos, la base queda STORE_ST_DAMAGED: se puede leer lo que
 *    todavía verifique y recorrer el árbol, y no se escribe más (no se sabe
 *    qué secuencia sigue). No se repara.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "sotdb.h"

#define STORE_NAME_MAX   32u
#define STORE_CHUNK      1024u
#define STORE_BLOB_MAX   (64u * STORE_CHUNK)        /* 64 KiB: 64 trozos */
#define STORE_MREPRO_MAX SOTDB_VAL_MAX
#define STORE_MANIFEST_BYTES 40u

typedef enum {
    STORE_OK = 0,
    STORE_E_STATE = -1,     /* no hay base abierta, o quedó fuera de servicio */
    STORE_E_INVAL = -2,     /* nombre o longitud inválidos */
    STORE_E_NOTFOUND = -3,
    STORE_E_CORRUPT = -4,   /* lo leído no verifica contra la raíz, o no tiene la forma esperada */
    STORE_E_HASH = -5,      /* el SHA-256 del blob no es el de su manifiesto */
    STORE_E_FULL = -6,      /* no quedan páginas en la zona de sotDB */
    STORE_E_IO = -7,        /* el dispositivo falló; lo que se estaba escribiendo no quedó */
} store_err_t;

typedef enum {
    STORE_ST_CLOSED = 0,    /* todavía no se abrió, o abrir falló: ver `why` */
    STORE_ST_OPEN,
    STORE_ST_DAMAGED,       /* abrió, pero las cuentas de este módulo no verifican: se lee, no se escribe */
    STORE_ST_FAILED,        /* se abrió y un error la dejó sin poder reabrirse: ver `why` */
} store_state_t;

typedef struct store_stats {
    uint64_t commits;           /* transacciones confirmadas desde que se abrió */
    uint64_t failed_writes;     /* escrituras que no se confirmaron */
    uint64_t corrupt_reads;     /* lecturas que no verificaron */
    uint64_t io_errors;
    uint64_t full;
    uint64_t reopens;           /* veces que hubo que reabrir tras un commit dudoso */
} store_stats_t;

typedef struct store {
    store_state_t state;
    int why;                    /* el SOTDB_E_* que la dejó cerrada o fuera de servicio */
    bool formatted;             /* esta apertura le dio formato */
    uint64_t pages;             /* tamaño de la zona, en páginas */
    uint64_t mrepro_next;       /* secuencia del próximo `.mrepro` */
    uint64_t blobs;             /* manifiestos que hay */
    store_stats_t stats;
    uint64_t trace_next;        /* la posición del próximo registro de sotTrace */
    uint64_t payload_next;      /* la posición de la próxima carga de un señuelo */
} store_t;

typedef struct store_blob_info {
    char name[STORE_NAME_MAX + 1];
    uint32_t len;
    uint32_t chunks;
    uint8_t sha256[32];
} store_blob_info_t;

#define STORE_TRACE_BYTES 112u      /* sizeof(sot_trace_rec_t): este módulo no lo interpreta */
#define STORE_TRACE_BATCH 16u       /* registros de sotTrace por transacción, como mucho */

/* ---- abrir ---- */

/* Da formato a la zona (destruye lo que hubiera) y la deja abierta y vacía. */
store_err_t store_format(store_t *st, uint64_t pages);
/* Abre la base de la zona y lee de ella las cuentas de este módulo. */
store_err_t store_open(store_t *st, uint64_t pages);

/* ---- `.mrepro` ---- */

/* Guarda un artefacto y devuelve su secuencia. `len` de 1 a STORE_MREPRO_MAX. */
store_err_t store_mrepro_put(store_t *st, const uint8_t *artifact, uint32_t len, uint64_t *seq);
/* Cuántos hay: sus secuencias son 1..cantidad. 0 si la base no está abierta o está dañada. */
uint64_t store_mrepro_count(const store_t *st);

/* ---- registros de sotTrace ---- */

/* Guarda `n` registros (1..STORE_TRACE_BATCH), de STORE_TRACE_BYTES cada uno y uno detrás de otro,
 * en UNA transacción: tras un corte están todos o ninguno. No los interpreta. */
store_err_t store_trace_put(store_t *st, const uint8_t *records, uint32_t n);
/* Cuántos hay guardados: sus posiciones van de 1 a ese número. */
uint64_t store_trace_count(const store_t *st);
/* El registro de esa posición, verificado contra la raíz. */
store_err_t store_trace_get(store_t *st, uint64_t position, uint8_t out[STORE_TRACE_BYTES]);

/* ---- cargas de señuelos (v1.3) ---- */

/* Guarda una carga (lo que mandó quien recibió un señuelo) en la posición que sigue. Una
 * transacción. `len` de 1 a STORE_MREPRO_MAX. El módulo no la interpreta. */
store_err_t store_payload_put(store_t *st, const uint8_t *payload, uint32_t len);
/* Cuántas hay guardadas: van de la posición 1 a esta. */
uint64_t store_payload_count(const store_t *st);
store_err_t store_payload_get(store_t *st, uint64_t position, uint8_t *out, uint32_t cap, uint32_t *len);
store_err_t store_mrepro_get(store_t *st, uint64_t seq, uint8_t *out, uint32_t cap, uint32_t *len);

/* ---- blobs ---- */

/* Guarda (o reemplaza) un blob entero: trozos y manifiesto, en una transacción. */
store_err_t store_blob_put(store_t *st, const char *name, const uint8_t *data, uint32_t len);
/* Lee un blob verificando el SHA-256 de su contenido completo. `out` recibe
 * hasta `cap` bytes del principio; si no verifica, `out` queda en cero y
 * `out_len` en 0. `info` es su manifiesto. */
store_err_t store_blob_get(store_t *st, const char *name, uint8_t *out, uint32_t cap, uint32_t *out_len,
                           store_blob_info_t *info);
/* Un solo trozo, y el manifiesto de su blob. Verifica el camino de sus páginas desde la
 * raíz, pero NO el SHA-256 del contenido completo: eso le toca a quien junta los trozos.
 * STORE_E_NOTFOUND si el blob no está o no tiene ese trozo. `out` tiene lugar para STORE_CHUNK. */
store_err_t store_blob_chunk(store_t *st, const char *name, uint32_t index, uint8_t *out, uint32_t *out_len,
                             store_blob_info_t *info);
/* El manifiesto que sigue a `after` en orden de nombre ("" para el primero).
 * STORE_OK y el manifiesto, o STORE_E_NOTFOUND si no hay más. */
store_err_t store_blob_next(store_t *st, const char *after, store_blob_info_t *info);

/* ---- paquetes de evidencia (sot/export.h) ---- */

/* El último número usado (0 si ninguno) y el SHA-256 de su paquete. */
store_err_t store_export_last(store_t *st, uint64_t *counter, uint8_t digest[32]);
/* Confirma en el disco que `counter` se usó para el paquete con ese SHA-256. Solo acepta el
 * que sigue al último. Hasta que esto no vuelve con STORE_OK el paquete no se firma: así un
 * número que alguien vio firmado no se vuelve a usar en este disco. */
store_err_t store_export_commit(store_t *st, uint64_t counter, const uint8_t digest[32]);

/* ---- generaciones ---- */

/* La última generación confirmada (todo en cero si no hay base abierta). */
void store_info(const store_t *st, sotdb_info_t *info);
/* Fija la última generación confirmada. Devuelve el manejador (>= 0) o un error. */
int store_snapshot(store_t *st, sotdb_info_t *info);
/* Suelta todas las generaciones fijadas; devuelve cuántas eran. */
uint32_t store_release_all(store_t *st);
/* Recorre y verifica el árbol de la generación confirmada (snapshot = -1) o de
 * una fijada. STORE_E_NOTFOUND si ese manejador no está en uso. */
store_err_t store_verify(store_t *st, int snapshot, sotdb_info_t *info);

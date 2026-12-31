/* SPDX-License-Identifier: MIT
 * sotdb.h · sotDB vista desde C: el borde entre el motor (Rust) y quien lo aloja.
 *
 * Qué es. La interfaz de `libsotdb_ffi.a`: UNA base clave-valor por programa,
 * transaccional, sobre un dispositivo de páginas de 4096 bytes que pone quien
 * enlaza la biblioteca. El motor está en core/sotdb/src/ (Rust `no_std`, sin
 * `alloc`, sin `unsafe`); esta cabecera describe lo que exporta
 * core/sotdb/ffi/, que es lo único con `unsafe` (ver su encabezado y el README).
 *
 * Qué garantiza:
 *  - Ninguna función asigna memoria ni es recursiva. El estado (unos 33 KiB)
 *    vive en memoria estática de la biblioteca, no en la pila del llamador.
 *  - Los errores son valores: negativo es error (SOTDB_E_*), 0 es "bien" o
 *    "no está", 1 es "está". Nada se imprime.
 *  - Todo dato que se entrega se leyó del dispositivo y se comparó con el hash
 *    (SHA-256) que guarda quien lo apunta, desde la raíz del superbloque.
 *  - Longitudes y punteros de salida se validan antes de usarse: una clave de
 *    más de SOTDB_KEY_MAX o un buffer chico son errores, no escrituras afuera.
 * Qué NO:
 *  - No es reentrante ni para varios hilos: una llamada por vez, y las tres
 *    funciones del dispositivo no pueden volver a llamar a sotdb_*.
 *  - Un defecto interno del motor (pánico de Rust) no vuelve: llama a
 *    sotdb_host_panic(), que tampoco debe volver.
 *  - Lo que promete `commit` vale lo que valga sotdb_dev_barrier() (README de
 *    core/sotdb/, "Modelo de fallos").
 */
#pragma once
#include <stdint.h>

#define SOTDB_PAGE_SIZE 4096u
#define SOTDB_KEY_MAX 128u
#define SOTDB_VAL_MAX 1024u
#define SOTDB_HASH_LEN 32u
#define SOTDB_SNAPSHOTS_MAX 8
#define SOTDB_MIN_PAGES 3u          /* dos superbloques y al menos una página de datos */

enum {
    SOTDB_OK = 0,
    SOTDB_E_IO = -1,                /* el dispositivo devolvió un error */
    SOTDB_E_CORRUPT = -2,           /* lo leído no es lo que se escribió; no se entrega nada */
    SOTDB_E_NO_SUPERBLOCK = -3,     /* ninguna de las dos ranuras tiene un superbloque válido */
    SOTDB_E_UNSUPPORTED = -4,       /* superbloque íntegro, de otro formato */
    SOTDB_E_TOO_LONG = -5,          /* clave o valor más largos que el máximo */
    SOTDB_E_BUFFER = -6,            /* el buffer de salida no alcanza */
    SOTDB_E_FULL = -7,              /* no quedan páginas */
    SOTDB_E_STATE = -8,             /* no hay base abierta, o el orden begin/commit no es ese */
    SOTDB_E_SNAPSHOTS = -9,         /* no quedan lugares para fijar, o ese manejador no existe */
    SOTDB_E_REOPEN = -10,           /* el commit falló al cambiar de superbloque: hay que volver a abrir */
    SOTDB_E_INTERNAL = -11,         /* se rompió una invariante del motor: es un defecto de sotDB */
    SOTDB_E_INVALID = -12,          /* parámetro inválido (puntero nulo, tamaño de dispositivo) */
};

/* Una generación confirmada: qué es y cuánto ocupa. `root` identifica su
 * contenido completo (es el hash de la página raíz del árbol; todo ceros si
 * no hay claves). */
typedef struct sotdb_info {
    uint64_t generation;
    uint64_t keys;
    uint64_t page_count;            /* páginas usadas alguna vez, superbloques incluidos */
    uint64_t max_pages;             /* tamaño del dispositivo con que se abrió */
    uint32_t height;                /* niveles del árbol (0 = vacío) */
    uint32_t snapshots;             /* generaciones fijadas en este momento */
    uint8_t root[SOTDB_HASH_LEN];
} sotdb_info_t;

/* ---- lo que pone quien aloja ---- */

/* Las tres primitivas de bloque. Devuelven 0 si salió bien. `buf` son
 * SOTDB_PAGE_SIZE bytes de la biblioteca: no se guardan después de volver. */
int sotdb_dev_read(uint64_t page_no, uint8_t *buf);
int sotdb_dev_write(uint64_t page_no, const uint8_t *buf);
int sotdb_dev_barrier(void);
/* Pánico del motor: dónde (archivo y línea del fuente Rust; `file` no termina
 * en 0). NO debe volver; si vuelve, la biblioteca se queda en un bucle. */
void sotdb_host_panic(const uint8_t *file, uint32_t file_len, uint32_t line);

/* ---- abrir ---- */

/* Crea una base vacía sobre un dispositivo de `max_pages` páginas. Destruye lo
 * que hubiera; no es atómico (tras un corte hay que volver a formatear). */
int sotdb_format(uint64_t max_pages);
/* Abre la base: lee las dos ranuras y elige la válida de mayor generación. No
 * recorre ni repara. Sirve también para reabrir después de SOTDB_E_REOPEN.
 * Suelta las generaciones fijadas. */
int sotdb_open(uint64_t max_pages);
/* 1 si hay una base abierta. */
int sotdb_is_open(void);
/* La última generación confirmada. Sin base abierta: todo en cero. */
void sotdb_info(sotdb_info_t *out);

/* ---- escribir: una transacción por vez ---- */

int sotdb_begin(void);
int sotdb_put(const uint8_t *key, uint32_t key_len, const uint8_t *val, uint32_t val_len);
/* 1 si la clave estaba y se borró, 0 si no estaba. */
int sotdb_delete(const uint8_t *key, uint32_t key_len);
/* Devuelve SOTDB_OK recién cuando la generación nueva pasó la segunda barrera;
 * `generation` puede ser nulo. Con cualquier error la transacción no se confirmó
 * (salvo SOTDB_E_REOPEN, que no sabe: hay que abrir de nuevo y mirar). */
int sotdb_commit(uint64_t *generation);
/* Descarta la transacción abierta, si hay. */
void sotdb_abort(void);

/* ---- leer ---- */

/* Lee la transacción abierta si la hay; si no, lo confirmado. 1 y el valor en
 * `val` (hasta `val_cap`), o 0 si la clave no está. */
int sotdb_get(const uint8_t *key, uint32_t key_len, uint8_t *val, uint32_t val_cap, uint32_t *val_len);
/* La primera clave >= `key` (o > si `inclusive` es 0), con su valor: así se
 * recorre un rango en orden. 1 si hay, 0 si no queda ninguna. `key_out` puede
 * ser el mismo buffer que `key`. */
int sotdb_scan(const uint8_t *key, uint32_t key_len, int inclusive, uint8_t *key_out, uint32_t key_cap,
               uint32_t *key_out_len, uint8_t *val, uint32_t val_cap, uint32_t *val_len);

/* ---- generaciones fijadas y verificación ---- */

/* Fija la última generación confirmada: sus páginas no se reciclan mientras
 * esté fijada. Devuelve un manejador (0..SOTDB_SNAPSHOTS_MAX-1) y la describe
 * en `out` (puede ser nulo). Vive en memoria: no sobrevive a reabrir. */
int sotdb_snapshot(sotdb_info_t *out);
int sotdb_release(int snapshot);
/* Recorre el árbol entero de la última generación confirmada (snapshot = -1)
 * o de una fijada: cada página se lee y se compara con el hash de quien la
 * apunta, y la cantidad de claves con la del superbloque. SOTDB_OK y la
 * generación verificada en `out`, o SOTDB_E_CORRUPT. No mira la cadena de
 * páginas libres. Cuesta claves x niveles lecturas. */
int sotdb_verify(int snapshot, sotdb_info_t *out);

/* SPDX-License-Identifier: MIT
 * guest_shm · memoria que un invitado pide con mmap y memfd_create.
 *
 * Lógica pura: no conoce Microkit ni seL4. Administra una "arena" dentro de
 * la región de memoria del invitado (la única que el sotBox tiene mapeada) y,
 * sobre ella, dos cosas:
 *   - archivos de memoria (lo que devuelve memfd_create): un tramo de la arena
 *     con un tamaño, que el invitado ve cuando lo mapea y que el servidor de
 *     ABI puede leer (así salen los píxeles de un pool de wl_shm);
 *   - mapeos anónimos.
 * tests/host/guest_shm_test.c la prueba en el host.
 *
 * Por qué alcanza: el sotBox no puede mapear nada nuevo (su espacio de
 * direcciones lo fija el SDF), así que "mapear un memfd" solo puede querer
 * decir "te digo en qué parte de tu memoria está".
 *
 * Diferencias con Linux, todas visibles para el invitado:
 *  - Todos los mapeos de un mismo archivo devuelven la MISMA dirección (en
 *    Linux son vistas distintas de las mismas páginas).
 *  - Un archivo no puede crecer más allá de lo que hay libre a continuación:
 *    no se puede mover porque puede estar mapeado.
 *  - No hay protecciones (PROT_*), ni offsets, ni mapeos parciales.
 *  - Todo está acotado: GSHM_MAX_AREAS tramos, GSHM_MAX_FILES archivos.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "guest_loader.h"

#define GSHM_MAX_AREAS 16
#define GSHM_MAX_FILES 8
#define GSHM_PAGE 4096ull

typedef struct gshm_area {
    bool used;
    uint64_t addr, len;         /* en direcciones del invitado; múltiplos de página */
} gshm_area_t;

typedef struct gshm_file {
    bool used;
    int area;                   /* -1 mientras mide 0 */
    uint64_t size;
    uint32_t refs;              /* descriptores, mapeos y pools que lo nombran */
} gshm_file_t;

typedef struct gshm {
    guest_mem_t mem;
    uint64_t base, size;        /* la arena */
    gshm_area_t area[GSHM_MAX_AREAS];
    gshm_file_t file[GSHM_MAX_FILES];
} gshm_t;

/* La arena [base, base+size) tiene que caer dentro de `mem`. */
void gshm_init(gshm_t *g, const guest_mem_t *mem, uint64_t base, uint64_t size);

/* Archivos. `gshm_file_new` devuelve un índice con una referencia, o -1. */
int gshm_file_new(gshm_t *g);
void gshm_file_retain(gshm_t *g, int file);
void gshm_file_release(gshm_t *g, int file);            /* con la última referencia se libera */
bool gshm_file_resize(gshm_t *g, int file, uint64_t size);
/* Dirección en el invitado (0 si mide 0) y puntero del host al contenido. */
uint64_t gshm_file_addr(const gshm_t *g, int file);
uint8_t *gshm_file_host(const gshm_t *g, int file, uint64_t *size);
/* Archivo cuyo contenido empieza en `addr`, o -1. */
int gshm_file_at(const gshm_t *g, uint64_t addr);

/* Mapeos anónimos: devuelven memoria en cero. 0 si no hay lugar. */
uint64_t gshm_anon_map(gshm_t *g, uint64_t len);
bool gshm_anon_unmap(gshm_t *g, uint64_t addr);

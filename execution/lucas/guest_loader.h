/* SPDX-License-Identifier: MIT
 * guest_loader · carga un ELF64 aarch64 estático en la memoria de un invitado.
 *
 * Lógica pura: no conoce Microkit ni seL4. Recibe la imagen ELF y una
 * descripción de la región de memoria del invitado, copia los segmentos, arma
 * la pila inicial de un proceso Linux y devuelve dónde empezar. La usa LucAs
 * para los sotBoxes y mercury_shadow para el dominio desechable del gemelo.
 * tests/host/loader_test.c la prueba en el host.
 *
 * Qué acepta: ET_EXEC, EM_AARCH64, little-endian, segmentos PT_LOAD enteros
 * dentro de la región. Qué no: PIE, intérprete dinámico (PT_INTERP), TLS.
 * TODO(clementina): estático-PIE y enlazado dinámico (LucAs de sotOs los tenía).
 */
#pragma once
#include <stdint.h>
#include <stddef.h>

typedef struct guest_mem {
    uint8_t *host;        /* dónde ve la región el PD que carga */
    uint64_t guest_base;  /* dónde la ve el invitado */
    uint64_t size;
} guest_mem_t;

typedef struct guest_start {
    uint64_t entry;       /* PC inicial */
    uint64_t sp;          /* SP inicial: apunta a argc */
    uint64_t brk_start;   /* primer byte después de la imagen, alineado a página */
    uint64_t brk_limit;   /* el heap no puede pasar de acá (empieza la pila) */
} guest_start_t;

enum {
    GUEST_LOAD_OK = 0,
    GUEST_LOAD_E_FORMAT = 1,    /* no es un ELF64 aarch64 ejecutable */
    GUEST_LOAD_E_RANGE = 2,     /* un segmento cae fuera de la región */
    GUEST_LOAD_E_DYNAMIC = 3,   /* pide intérprete: no soportado */
};

#define GUEST_STACK_BYTES 0x100000ull
#define GUEST_ENV_MAX 4         /* variables de entorno que caben en la pila inicial */

/* Traduce un rango del invitado a un puntero del host, o NULL si no está
 * entero dentro de la región. Es la ÚNICA forma en que el servidor de ABI
 * toca memoria del invitado. */
static inline void *guest_ptr(const guest_mem_t *m, uint64_t addr, uint64_t len)
{
    if (addr < m->guest_base) return NULL;
    uint64_t off = addr - m->guest_base;
    if (off > m->size || len > m->size - off) return NULL;
    return m->host + off;
}

int guest_load(const guest_mem_t *m, const uint8_t *elf, size_t elf_len, const char *argv0, guest_start_t *out);

/* Como guest_load, con entorno: `envp` es una lista de cadenas "NOMBRE=valor"
 * terminada en NULL (o NULL). Se copian a lo sumo GUEST_ENV_MAX; cada una debe
 * ser corta (van en la pila, que mide GUEST_STACK_BYTES). */
int guest_load_env(const guest_mem_t *m, const uint8_t *elf, size_t elf_len, const char *argv0,
                   const char *const *envp, guest_start_t *out);

/* SPDX-License-Identifier: MIT
 * pe_image · carga un PE32+ de consola (ARM64) en la memoria de un invitado.
 *
 * Lógica pura, como guest_loader de LucAs: no conoce Microkit ni seL4. Copia las
 * secciones, aplica las reubicaciones, resuelve los imports contra la lista
 * congelada de dave_api.h y arma los trampolines. tests/host/pe_test.c lo prueba.
 *
 * Qué acepta: PE32+ (magia 0x20B), ARM64, ejecutable, de consola, con secciones
 * enteras dentro de la imagen y la imagen entera dentro de la región; imports por
 * nombre de kernel32.dll y ws2_32.dll que estén en la lista; reubicaciones DIR64.
 * Las secciones se copian todas, sean de código o de datos (.text, .rdata, .data,
 * .pdata, .reloc): lo que en el archivo mide menos que en memoria queda en cero,
 * que es como llega .bss. La imagen se carga donde está la región, no donde el
 * archivo prefiere: toda dirección absoluta que trae (una tabla de punteros en
 * .rdata, un puntero inicializado en .data) se corrige con sus reubicaciones.
 * Los permisos de cada sección NO se aplican: la región entera es de lectura,
 * escritura y ejecución para el programa (el plano del sistema es estático).
 * Qué rechaza, por su nombre: otra máquina, DLL, GUI, .NET, TLS, imports
 * demorados, imports por ordinal, y cualquier función o biblioteca de más. Lo que
 * no entiende no lo ignora: no lo carga.
 *
 * El archivo es entrada no confiable. Todo offset y todo largo se compara con lo
 * que hay antes de usarse, y ningún lazo depende de un número del archivo sin una
 * cota de acá.
 *
 * Trampolines. Cada import apunta a cuatro instrucciones en una página que arma
 * el cargador:
 *     movz w16, #n      el número de la función en dave_api.h
 *     movz x7, #1       seL4 busca su número de llamada en x7: el 1 no es ninguno
 *     svc  #0           falta UnknownSyscall, que atiende el PD padre
 *     ret
 * x7 es el octavo argumento de la convención ARM64 de Windows; ninguna función de
 * la lista tiene ocho. Por eso acá no existe el problema P-01 de LucAs: el valor
 * de x7 en una llamada lo pone el cargador, no el programa.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define PE_IMAGE_MAX 0x200000u          /* SizeOfImage más grande que se acepta */
#define PE_SECTIONS_MAX 16u
#define PE_IMPORTS_MAX 64u              /* funciones importadas en total */
#define PE_TRAMPOLINE_BYTES 16u

typedef struct pe_mem {
    uint8_t *host;                      /* dónde ve la región el PD que carga */
    uint64_t guest_base;                /* dónde la ve el invitado */
    uint64_t size;
} pe_mem_t;

#define PE_ARGS_BYTES 4096u             /* la página de argumentos y entorno */

/* La región queda: imagen | trampolines (una página) | argumentos y entorno (una página) | heap | pila. */
typedef struct pe_start {
    uint64_t entry, sp;
    uint64_t trampolines;               /* dirección del trampolín de la función 0 */
    uint64_t args;                      /* una página en cero, que llena quien carga (v1.4): la línea de comandos y el entorno */
    uint64_t heap, heap_end;
} pe_start_t;

typedef enum {
    PE_OK = 0,
    PE_E_FORMAT = 1,        /* no es un PE32+ bien formado */
    PE_E_MACHINE = 2,       /* no es ARM64 */
    PE_E_KIND = 3,          /* DLL, GUI, .NET, TLS o imports demorados */
    PE_E_RANGE = 4,         /* algo cae fuera de la imagen, o la imagen no entra en la región */
    PE_E_IMPORT = 5,        /* importa algo que no está en la lista (o por ordinal) */
    PE_E_RELOC = 6,         /* una reubicación de un tipo que no se admite */
} pe_status_t;

/* Lo que faltó, si el resultado es PE_E_IMPORT: "biblioteca!función". */
#define PE_MISSING_MAX 64u

pe_status_t pe_load(const pe_mem_t *m, const uint8_t *file, size_t len, pe_start_t *out, char missing[PE_MISSING_MAX]);

/* Un rango del invitado como puntero del host, o NULL si no está entero en la región. */
static inline void *pe_ptr(const pe_mem_t *m, uint64_t addr, uint64_t len)
{
    if (addr < m->guest_base) return NULL;
    uint64_t off = addr - m->guest_base;
    if (off > m->size || len > m->size - off) return NULL;
    return m->host + off;
}

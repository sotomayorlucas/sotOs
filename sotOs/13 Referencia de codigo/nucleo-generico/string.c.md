---
tipo: referencia-codigo
area: nucleo-generico
fuente: sotkernel/core/string.c
tags: [referencia, codigo, nucleo-generico]
estado: completo
---

# core/string.c

**Propósito del archivo:** la única «libc» del kernel: `memset`, `memcpy`, `memmove` (el compilador puede emitir llamadas a ellas). Implementaciones byte a byte, sin optimizar. En el host de pruebas se usa la libc real. Declaradas en [[kstring.h]].

## Estructuras y constantes
Ninguna.

## Funciones

### `memset`
`void *memset(void *d, int c, size_t n)`  ·  `string.c:6`

**Qué hace:** escribe `(uint8_t)c` en `n` bytes desde `d`, hacia adelante.
**Parámetros:** `d` — destino; `c` — valor (se trunca a 8 bits); `n` — bytes (0 no hace nada).
**Devuelve:** `d`. **Estado que toca:** la memoria destino.
**La usan:** `k_init`, `k_retype`, `k_wake_all`, `k_arena_reap` (en [[kern.c]]).

### `memcpy`
`void *memcpy(void *d, const void *s, size_t n)`  ·  `string.c:16`

**Qué hace:** copia `n` bytes de `s` a `d` hacia adelante.
**Precondiciones:** las regiones no deben solaparse (con solapamiento hacia adelante el resultado es incorrecto; usar `memmove`).
**Devuelve:** `d`. **Estado que toca:** destino. **La usan:** ningún llamador explícito en el kernel (ni `kern.c` ni `arch/x86_64/`: grep de `memcpy(` en `core/` sólo encuentra su definición); queda para las llamadas que emita el compilador. `test_harness.c:124` (copia de la cola de dormidos) también la llama, pero ese binario se enlaza con la libc del host, no con este archivo.

### `memmove`
`void *memmove(void *d, const void *s, size_t n)`  ·  `string.c:27`

**Qué hace:** si `d < s` copia hacia adelante; si no, hacia atrás (`p[n] = q[n]` con `n` decreciente), así que tolera solapamiento en ambos sentidos.
**Devuelve:** `d`. **Estado que toca:** destino. **La usan:** `k_schedule` (desplaza la cola de ejecución).
**Notas:** la comparación de punteros `p < q` entre objetos distintos es técnicamente no definida en C, pero es lo estándar en implementaciones de kernel.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

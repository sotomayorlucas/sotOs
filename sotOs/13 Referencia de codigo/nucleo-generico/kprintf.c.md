---
tipo: referencia-codigo
area: nucleo-generico
fuente: sotkernel/core/kprintf.c
tags: [referencia, codigo, nucleo-generico]
estado: completo
---

# core/kprintf.c

**Propósito del archivo:** formateador mínimo para el anillo 0: `%c %s %d %u %x %p %%`, con modificador `l`/`ll` (cualquier cantidad de `l` cuenta como «largo» de 64 bits). Sin estado ni asignación; la única memoria es un buffer de 24 bytes en pila. Emite carácter a carácter por `console_putc` (provista por la capa de arquitectura). Interfaz en [[kprintf.h]]; la usa `arch/x86_64/panic.c` y unos 60 sitios de `kprintf(`.

## Estructuras y constantes
Sin estructuras. Sin ancho ni precisión: cualquier otro carácter tras `%` se imprime literal con su `%` (las `l` ya consumidas se pierden: `%lq` imprime `%q`).

## Funciones

### `putnum`
`static void putnum(uint64_t v, unsigned base, int neg)`  ·  `kprintf.c:11`

**Qué hace:** convierte `v` a dígitos en `base` (dígitos `0-9a-f` minúsculas) en un buffer de 24 bytes (de atrás hacia adelante, bucle `do/while` que corta si `n` llega al tamaño del buffer); si `neg` imprime `-` primero; luego emite los dígitos en orden. `v == 0` imprime `0`.
**Parámetros:** `v` — valor sin signo; `base` — 10 o 16; `neg` — ≠ 0 para anteponer `-`.
**Estado que toca:** sólo salida por `console_putc`.
**Notas:** el tope de 24 caracteres cubre 64 bits en base 10 (20 dígitos) y en base 16 (16).
**La usan:** `kvprintf`.

### `kvprintf`
`void kvprintf(const char *fmt, va_list ap)`  ·  `kprintf.c:27`

**Qué hace:** recorre `fmt`; los caracteres que no son `%` se emiten tal cual. Tras `%` cuenta las `l` consecutivas (`lng`) y despacha:
- `c`: `va_arg(int)` como carácter. `s`: `const char *`; `NULL` imprime `(null)`.
- `d`: `int64_t` si `lng` sino `int`; imprime el valor absoluto (`-(uint64_t)v` si negativo) con `-` por delante, base 10.
- `u`: sin signo (`uint64_t` o `unsigned`), base 10. `x`: ídem en base 16, sin prefijo.
- `p`: imprime `0x` y el puntero en base 16 (sin relleno).
- `%`: un `%`. Cualquier otro: imprime `%` y el carácter; si el formato terminaba (`'\0'`) imprime sólo `%` y retrocede `fmt` para que el `for` termine.
**Parámetros:** `fmt` — formato; `ap` — argumentos (el llamador hace `va_start/va_end`).
**Estado que toca:** consume `ap`; salida por consola.
**Usa:** `putnum`, `console_putc` · **La usan:** `kprintf`, `arch/x86_64/panic.c`.
**Notas:** `%d` con `lng` y `%u`/`%x` con `lng` leen 64 bits; sin `l` leen 32. `%ld` y `%lld` son equivalentes.

### `kprintf`
`void kprintf(const char *fmt, ...)`  ·  `kprintf.c:84`

**Qué hace:** `va_start`, `kvprintf(fmt, ap)`, `va_end`.
**Estado que toca:** salida por consola. **Usa:** `kvprintf`.
**Notas:** el atributo `format(printf, 1, 2)` hace que el compilador valide los argumentos.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

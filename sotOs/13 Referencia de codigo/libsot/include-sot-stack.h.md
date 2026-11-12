---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/stack.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/stack.h

**Propósito del archivo:** construye la pila inicial de un hijo ([[include-sot-spawn.h]] la usa en el lanzamiento). `sot_stack_build` escribe argc / argv / envp / auxv / cadenas / program headers en `buf`, una ventana sobre el tope de la pila del hijo (`buf[len-1]` es el byte justo debajo de `top`; `top` es la dirección en el hijo de `buf + len`), y devuelve el `rsp` inicial. Layout de menor a mayor dirección, como espera el crt de musl: `argc`, `argv[0..argc-1]`, 0, `envp[0..envc-1]`, 0, pares `(tipo, valor)*`, `(0,0)`; encima, las cadenas y una copia de los program headers. `rsp` queda alineado a 16 y apunta a `argc`. Lógica pura, sin llamadas al kernel.

## Estructuras y constantes

- `SOT_STACK_MAXSTR` = 64 — máximo de cadenas de argv y de envp (cada una).
- Tipos de auxv: `SOT_AT_PHDR` = 3, `SOT_AT_PHENT` = 4, `SOT_AT_PHNUM` = 5, `SOT_AT_PAGESZ` = 6, `SOT_AT_SYSINFO` = 32 (definida, no usada en este archivo), `SOT_AT_IPC_BUFFER_PTR` = 67 (va del IPC buffer del hijo), `SOT_AT_TCB` = 69 (slot del TCB del hijo, `SOT_CS_TCB` en el lanzamiento).
- `struct sot_auxv` — `type`, `val`: una entrada de auxv.

## Funciones

### `sot_stack_build`
`static inline int sot_stack_build(uint8_t *buf, size_t len, uint64_t top, int argc, const char *const *argv, int envc, const char *const *envp, const void *phdrs, size_t phdr_bytes, size_t phent, const struct sot_auxv *aux, int naux, uint64_t *sp)`  ·  `stack.h:26`

**Qué hace:** con `cur = top` (dirección del próximo byte a escribir, creciendo hacia abajo) y `base = top - len`: rechaza (-1) `argc`/`envc` fuera de `[0, 64]` o `len > top`. Si `phdrs && phdr_bytes`: copia los program headers justo bajo `top` y recuerda `phdr_addr`. Luego copia las cadenas de argv (de la última a la primera, con su NUL, de modo que `argv[0]` queda en la dirección más baja) guardando sus direcciones, y después las de envp igual. Cada paso falla con -1 si no cabe. Calcula `n_aux = naux + 1 + (phdrs ? 3 : 0)` y `words = 1 + argc + 1 + envc + 1 + 2*n_aux + 2`; alinea `cur` a 16 hacia abajo y, si `(cur - words*8) & 15 != 0`, resta 8 más (así `at = cur - words*8` queda alineado a 16). Verifica que cabe. Escribe, con 8 bytes little-endian por palabra: `argc`; las `argc` direcciones de argv; 0; las direcciones de envp; 0; `AT_PAGESZ=4096`; si hay phdrs, `AT_PHDR=phdr_addr`, `AT_PHNUM=phdr_bytes/phent`, `AT_PHENT=phent`; las entradas `aux[]` tal cual; y `AT_NULL (0,0)`. `*sp = at`.
**Parámetros:** `buf`/`len` — ventana de escritura (dueño: llamador; se escribe solo dentro de ella) · `top` — dirección del hijo de `buf+len` · `argv`/`envp` — cadenas C · `phdrs`/`phdr_bytes`/`phent` — copia opcional de program headers (si `phdrs == NULL` o `phdr_bytes == 0` no se agregan las tres entradas ni la copia) · `aux`/`naux` — entradas extra (no se validan) · `sp` — salida.
**Devuelve:** 0 y `*sp`; -1 si algún argumento es inválido o no cabe (`*sp` sin tocar).
**Estado que toca:** solo `buf`.
**Precondiciones e invariantes:** `phent` distinto de 0 si hay phdrs (se divide). No pone a cero el resto de `buf` (el llamador lo hace antes). `rsp` resultante es múltiplo de 16 y apunta a `argc`.
**Usa:** macro local `W64` · **La usan:** `sot_spawn_launch`, tests de host.
**Notas:** `phdrs` se copia como bytes crudos; el valor de `AT_PHNUM` es `phdr_bytes / phent`.

### `W64`
`#define W64(v) do { uint64_t v_ = (v); for (int b_ = 0; b_ < 8; b_++) buf[w - base + (uint64_t)b_] = (uint8_t)(v_ >> (8 * b_)); w += 8; } while (0)`  ·  `stack.h:82`

**Qué hace:** macro local de `sot_stack_build` (se define en la línea 82 y se anula con `#undef W64` en la 100): escribe la palabra `v` en little-endian en `buf` en la posición correspondiente a la dirección `w` y avanza `w` en 8.
**Parámetros:** `v` — palabra de 64 bits (se evalúa una vez).
**Devuelve:** nada (es una sentencia).
**Estado que toca:** `buf` y la variable local `w` de `sot_stack_build`; usa `base` de ese ámbito.
**Precondiciones e invariantes:** `w` dentro de la ventana (lo garantiza la comprobación de tamaño previa).
**La usa:** solo `sot_stack_build`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

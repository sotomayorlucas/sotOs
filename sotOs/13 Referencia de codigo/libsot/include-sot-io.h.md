---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/io.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/io.h

**Propósito del archivo:** puertos de E/S, interrupciones y consola de depuración para libsot (anillo 3). Cada llamada es una sola entrada al kernel (`SOT_OBJ_FN` = `sot_obj` salvo override); nada se decodifica en espacio de usuario. Con `SOT_HOST_IPC` solo existe una variante de prueba que modela los puertos al nivel heredado (stub bajo `tests/host`).

## Estructuras y constantes

- `sot_io_in_t` — `{ int error; uint32_t result; }`: resultado de leer un puerto; `error != 0` cuando la capacidad no cubre el puerto (o `1` por `rc < 0`); `result` el valor (0 si error). Se define en ambas variantes (host y real).
- `SOT_OBJ_FN` — como en [[include-sot-mem.h]].
- Argumento `size` de puertos: 1, 2 o 4 bytes.
- Flags de `sot_irq_get`: bit 8 = `level` (disparo por nivel), bit 9 = `active_low`.

## Funciones

### `sot_io_in8`
Dos definiciones según la compilación. (a) Host con `SOT_HOST_HAS_IOPORT`: `static inline sot_io_in_t sot_io_in8(uint64_t cap, uint16_t port)`  ·  `io.h:21`: llama al stub `sot_X86_IOPort_In8(cap, port)` y copia `error`/`result`. (b) Real: `static inline sot_io_in_t sot_io_in8(uint64_t cap, uint16_t port)`  ·  `io.h:49`: `sot_io_in(cap, port, 1)`.

**Qué hace:** lee un byte del puerto `port` con la capacidad IOPort `cap`.
**Parámetros:** `cap` — slot de la capacidad IOPort · `port` — número de puerto.
**Devuelve:** `sot_io_in_t` (ver arriba).
**Estado que toca:** ninguno en el espacio de usuario; el kernel ejecuta `in`.
**Usa:** `sot_io_in` (real) o el stub (host) · **La usan:** drivers de usuario.

### `sot_io_in`
`static inline sot_io_in_t sot_io_in(uint64_t cap, uint16_t port, unsigned size)`  ·  `io.h:34`

**Qué hace:** `SOT_OBJ_IOPORT_IN(cap, port, size)`; si el retorno es `< 0` devuelve `{error = 1, result = 0}`; si no `{0, (uint32_t)rc}`.
**Parámetros:** `size` — 1, 2 o 4.
**Devuelve:** `sot_io_in_t`.
**Estado que toca:** ninguno propio.
**Notas:** el valor leído viaja en el mismo `rax` que los errores, pero no hay ambigüedad: el kernel (`objs.c`, caso `SOT_OBJ_IOPORT_IN`) lee con `inb/inw/inl` y asigna el valor sin signo a un `int64_t` (siempre `>= 0`, hasta `0xFFFFFFFF`); los errores son `-SOT_EPERM` (capacidad inexistente, no IOPort, `size` distinto de 1/2/4 o puerto fuera del rango de la capacidad).
**La usan:** `sot_io_in8/16/32`.

### `sot_io_out`
`static inline int sot_io_out(uint64_t cap, uint16_t port, unsigned size, uint32_t val)`  ·  `io.h:44`

**Qué hace:** `SOT_OBJ_IOPORT_OUT(cap, port, size, val)`.
**Devuelve:** 0, o -1 si el kernel devuelve `< 0` (la capacidad no cubre el puerto).
**La usan:** `sot_io_out8/16/32`.

### `sot_io_in16`
`static inline sot_io_in_t sot_io_in16(uint64_t cap, uint16_t port)`  ·  `io.h:50`

**Qué hace:** `sot_io_in(cap, port, 2)`.

### `sot_io_in32`
`static inline sot_io_in_t sot_io_in32(uint64_t cap, uint16_t port)`  ·  `io.h:51`

**Qué hace:** `sot_io_in(cap, port, 4)`.

### `sot_io_out8`
`static inline int sot_io_out8(uint64_t cap, uint16_t port, uint8_t v)`  ·  `io.h:52`

**Qué hace:** `sot_io_out(cap, port, 1, v)`. **Devuelve:** 0 o -1.

### `sot_io_out16`
`static inline int sot_io_out16(uint64_t cap, uint16_t port, uint16_t v)`  ·  `io.h:53`

**Qué hace:** `sot_io_out(cap, port, 2, v)`. **Devuelve:** 0 o -1.

### `sot_io_out32`
`static inline int sot_io_out32(uint64_t cap, uint16_t port, uint32_t v)`  ·  `io.h:54`

**Qué hace:** `sot_io_out(cap, port, 4, v)`. **Devuelve:** 0 o -1.

### `sot_irq_ack`
`static inline int sot_irq_ack(uint64_t handler)`  ·  `io.h:57`

**Qué hace:** `SOT_OBJ_IRQ_ACK(handler)`: desenmascara la línea otra vez (queda enmascarada mientras hay una señal pendiente).
**Devuelve:** 0 o -1.
**Estado que toca:** la máscara de la línea en el kernel.

### `sot_irq_set`
`static inline int sot_irq_set(uint64_t handler, uint64_t ntf)`  ·  `io.h:60`

**Qué hace:** `SOT_OBJ_IRQ_SET(handler, ntf)`: vincula el handler a una notificación (slot con derecho de escritura) y desenmascara.
**Devuelve:** 0 o -1.

### `sot_irq_get`
`static inline int sot_irq_get(uint64_t ctl, unsigned gsi, int level, int active_low, uint64_t dst)`  ·  `io.h:64`

**Qué hace:** `SOT_OBJ_IRQ_GET(ctl, gsi | level<<8 | active_low<<9, dst)`: un handler sin vincular para la interrupción global `gsi`, desde la capacidad IRQCtl, en el slot vacío `dst`.
**Parámetros:** `ctl` — slot IRQCtl · `gsi` · `level`, `active_low` — booleanos · `dst` — slot destino vacío.
**Devuelve:** 0 o -1.

### `sot_putc`
`static inline void sot_putc(char c)`  ·  `io.h:71`

**Qué hace:** `sot_syscall3(SOT_SYS_WRITE, &c, 1, 0)`: un byte a la consola de depuración (COM1). Resultado ignorado. Solo en la variante no-host.
**Parámetros:** `c` — byte.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

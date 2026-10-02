---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/libsot/sot.h
tags: [referencia, codigo, libsot]
estado: completo
---

# libsot/sot.h

**Propósito del archivo:** el lado de usuario del ABI de sotKernel ([[include-sotk-abi.h]]): autónomo (freestanding), solo encabezado, sin dependencias. Cada llamada al kernel es una instrucción `syscall` con el número en `rax`; el resultado vuelve en `rax` (negativo = `-errno`). Corre en anillo 3. Es la base de [[include-sot-ipc.h]], [[include-sot-mem.h]], [[include-sot-io.h]].

## Estructuras y constantes

- `struct sot_msg` — mensaje en registros: `badge` (en recepción: el badge del emisor; en envío viaja el slot en `rdi`), `w[4]` (palabras en `rsi, rdx, r8, r9`; en `sot__xfer` `w[0]` es la palabra de info y `w[1..3]` las palabras 0..2 del mensaje).
- Las constantes de syscalls y objetos viven en [[include-sotk-abi.h]].

## Funciones

### `sot_syscall3`
`static inline int64_t sot_syscall3(uint64_t nr, uint64_t a, uint64_t b, uint64_t c)`  ·  `sot.h:14`

**Qué hace:** `syscall` con `rax = nr`, `rdi = a`, `rsi = b`, `rdx = c`. Declara clobbers de `rcx`, `r11` y memoria.
**Devuelve:** `rax`.
**Estado que toca:** el que el kernel efectúe.
**La usan:** `sot_write`, `sot_yield`, `sot_sleep`, `sot_exit`, `sot_putc`.

### `sot_syscall5`
`static inline int64_t sot_syscall5(uint64_t nr, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e)`  ·  `sot.h:23`

**Qué hace:** igual, con `r8 = d` y `r9 = e` además (cinco argumentos).
**Devuelve:** `rax`.
**La usa:** `sot_obj`.

### `sot_obj`
`static inline int64_t sot_obj(uint64_t op, uint64_t a, uint64_t b, uint64_t c, uint64_t d)`  ·  `sot.h:35`

**Qué hace:** `sot_syscall5(SOT_SYS_OBJ, op, a, b, c, d)`: la operación `SOT_OBJ_*` va en `rdi`, sus argumentos en `rsi, rdx, r8, r9`.
**Parámetros:** `op` — `SOT_OBJ_*` · `a..d` — argumentos de la operación.
**Devuelve:** el resultado del kernel (`< 0` = error).
**Estado que toca:** objetos y capacidades del kernel.
**La usan:** todas las funciones de mem/proc/cspace/io/spawn vía `SOT_OBJ_FN`.

### `sot_ipc`
`static inline int64_t sot_ipc(uint64_t nr, uint64_t slot, struct sot_msg *m)`  ·  `sot.h:47`

**Qué hace:** `syscall` con `rax = nr`, `rdi = slot`, `rsi = m->w[0]`, `rdx = m->w[1]`, `r8 = m->w[2]`, `r9 = m->w[3]`. Al volver escribe `m->badge = rdi` y `m->w[0..3] = rsi, rdx, r8, r9` (los registros de entrada son «+»).
**Parámetros:** `nr` — `SOT_SYS_CALL/RECV/REPLY/SEND/SIGNAL/WAIT` · `slot` — endpoint o notificación (con `SOT_IPC_NB` para no bloquear) · `m` — entra y sale.
**Devuelve:** `rax`.
**Estado que toca:** `*m`.
**La usan:** `sot_call`, `sot_send`, `sot_recv`, `sot_reply`, `sot_signal`, `sot_wait`, `sot__xfer`.

### `sot_call`
`static inline int64_t sot_call(uint64_t ep, struct sot_msg *m)`  ·  `sot.h:64`

**Qué hace:** `sot_ipc(SOT_SYS_CALL, ep, m)`: envía y espera la respuesta (que queda en `m`).

### `sot_send`
`static inline int64_t sot_send(uint64_t ep, struct sot_msg *m)`  ·  `sot.h:65`

**Qué hace:** `sot_ipc(SOT_SYS_SEND, ep, m)`.

### `sot_recv`
`static inline int64_t sot_recv(uint64_t ep, struct sot_msg *m)`  ·  `sot.h:66`

**Qué hace:** `sot_ipc(SOT_SYS_RECV, ep, m)`: el mensaje y el badge quedan en `m`.

### `sot_reply`
`static inline int64_t sot_reply(struct sot_msg *m)`  ·  `sot.h:67`

**Qué hace:** `sot_ipc(SOT_SYS_REPLY, 0, m)`: responde al último llamador.

### `sot_signal`
`static inline int64_t sot_signal(uint64_t nf)`  ·  `sot.h:68`

**Qué hace:** manda `SOT_SYS_SIGNAL` sobre la notificación `nf` con un mensaje de ceros.
**Devuelve:** `rax`.

### `sot_wait`
`static inline int64_t sot_wait(uint64_t nf, uint64_t *word)`  ·  `sot.h:69`

**Qué hace:** `SOT_SYS_WAIT` sobre `nf` con un mensaje de ceros; guarda en `*word` el `badge` devuelto (la palabra de la notificación).
**Parámetros:** `nf` — slot de notificación · `word` — salida.
**Devuelve:** `rax`.

### `sot_write`
`static inline int64_t sot_write(const void *buf, size_t n)`  ·  `sot.h:78`

**Qué hace:** `sot_syscall3(SOT_SYS_WRITE, buf, n, 0)`: escribe `n` bytes en la consola de depuración.
**Devuelve:** el resultado del kernel.
**La usan:** `sot_puts`, `sot_puthex`.

### `sot_yield`
`static inline void sot_yield(void)`  ·  `sot.h:79`

**Qué hace:** `SOT_SYS_YIELD`: cede la CPU. En host el macro `sot_yield` puede redirigirse a `sot_Yield` ([[include-sot-host_ipc.h]]).

### `sot_sleep`
`static inline void sot_sleep(uint64_t ticks)`  ·  `sot.h:80`

**Qué hace:** `SOT_SYS_SLEEP` con `rdi = ticks`.

### `sot_exit`
`static inline __attribute__((noreturn)) void sot_exit(int code)`  ·  `sot.h:83`

**Qué hace:** `SOT_SYS_EXIT` con `rdi = code`; si por algún motivo volviera, entra en un bucle infinito de `ud2`.
**Parámetros:** `code` — código de salida.
**Devuelve:** no vuelve.

### `sot_strlen`
`static inline size_t sot_strlen(const char *s)`  ·  `sot.h:91`

**Qué hace:** cuenta bytes hasta el NUL.
**Devuelve:** longitud. Estado que toca: ninguno.

### `sot_puts`
`static inline void sot_puts(const char *s)`  ·  `sot.h:100`

**Qué hace:** `sot_write(s, sot_strlen(s))` (sin salto de línea).

### `sot_puthex`
`static inline void sot_puthex(uint64_t v)`  ·  `sot.h:103`

**Qué hace:** imprime `0x` seguido de 16 dígitos hex en minúscula (con ceros a la izquierda) de `v`, con un único `sot_write` de 18 bytes.
**Parámetros:** `v`.
**Notas:** el buffer es `char b[19]` con `"0x"` inicial; no escribe NUL ni salto de línea.

### `sot_bootinfo`
`static inline const struct sot_bootinfo *sot_bootinfo(void)`  ·  `sot.h:114`

**Qué hace:** devuelve `(const struct sot_bootinfo *)SOT_BOOTINFO_VA`: la página de información de arranque que el kernel mapea de solo lectura en el espacio del root task.
**Devuelve:** puntero fijo; solo válido en el root task.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

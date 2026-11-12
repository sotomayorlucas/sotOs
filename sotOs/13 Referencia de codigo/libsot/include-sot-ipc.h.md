---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/ipc.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/ipc.h

**Propósito del archivo:** el vocabulario IPC nativo de sotOs (anillo 3). Un mensaje es un VALOR en la pila del llamador (`sot_msg_t`): etiqueta, longitud y hasta `SOT_MSG_WORDS` palabras; no hay «registros de mensaje» implícitos compartidos entre llamadas, así que cada función dice exactamente sobre qué mensaje trabaja. Cada llamada es una entrada al kernel (`sot__xfer` → `sot_ipc` de [[libsot-sot.h]]): las palabras 0..2 viajan en registros, las 3.. y las capacidades por el IPC buffer del hilo (`struct sot_ipcbuf` de [[include-sotk-abi.h]]), que el kernel lee y escribe en el espacio de cada lado. Con `SOT_HOST_IPC` se usa [[include-sot-host_ipc.h]] en lugar del camino real.

## Estructuras y constantes

- `SOT_MSG_WORDS` = 120 — palabras que caben en el IPC buffer (límite heredado de longitud de mensaje; igual a `SOT_MSG_MAX`).
- `sot_msg_t` (`struct sot_message`): `label` (etiqueta, 52 bits útiles), `len` (palabras en uso), `ncaps` (capacidades que acompañan; en envío, `caps[0..ncaps-1]`), `caps[3]` (slots a enviar), `badge` (en recepción: el badge de la capacidad que usó el emisor), `w[120]` (palabras).
- `sot__ipcbuf` (`extern __thread struct sot_ipcbuf *`) — IPC buffer del hilo actual, registrado con el kernel al crear el hilo; lo fija sotrt al arrancar el hilo. Solo fuera de host.
- `sot__faultframe` (`extern __thread volatile uint64_t *`) — marco registrado con `SOT_OBJ_SET_FAULTFRAME` (NULL = ninguno): los mensajes de falta con `SOT_FAULT_FRAME` en la etiqueta traen sus palabras allí.
- `SOT__NB` = `1ULL << 62` — bit en el slot: no bloquear (igual a `SOT_IPC_NB`).

## Funciones

### `sot_msg_init`
`static inline void sot_msg_init(sot_msg_t *m, uint64_t label)`  ·  `ipc.h:31`

**Qué hace:** `label = label`, `len = 0`, `ncaps = 0`, `badge = 0`. No toca `caps[]` ni `w[]`.
**Parámetros:** `m` — mensaje a preparar · `label`.
**Devuelve:** nada.
**Estado que toca:** `*m`.
**Usa:** nada · **La usan:** `sot_msg_reply_label`, `sot_msg_reply_sysret`, todo cliente/servidor.

### `sot_msg_add_cap`
`static inline void sot_msg_add_cap(sot_msg_t *m, sot_cap_t cap)`  ·  `ipc.h:41`

**Qué hace:** `m->caps[m->ncaps++] = cap`: una capacidad viaja con el mensaje.
**Parámetros:** `cap` — slot en NUESTRO CNode.
**Estado que toca:** `m->caps`, `m->ncaps`.
**Precondiciones e invariantes:** sin comprobación de límite: a lo sumo 3 (`caps[3]`); el kernel solo las pasa por un endpoint con derecho `SOT_GRANT`, y el receptor necesita un destino armado con `sot_msg_recv_slot`.

### `sot_msg_put`
`static inline void sot_msg_put(sot_msg_t *m, uint64_t v)`  ·  `ipc.h:48`

**Qué hace:** añade una palabra: `m->w[m->len++] = v`.
**Precondiciones e invariantes:** sin comprobación de límite (`len < 120`).

### `sot_msg_set`
`static inline void sot_msg_set(sot_msg_t *m, unsigned i, uint64_t v)`  ·  `ipc.h:55`

**Qué hace:** `w[i] = v` y, si `i >= len`, `len = i + 1`. Las palabras intermedias que nunca se fijaron se dejan como estaban (no se ponen a cero).
**Parámetros:** `i` — índice (debe ser `< 120`, no se comprueba).

### `sot_msg_get`
`static inline uint64_t sot_msg_get(const sot_msg_t *m, unsigned i)`  ·  `ipc.h:63`

**Qué hace:** devuelve `w[i]` si `i < SOT_MSG_WORDS`, o 0 si no. No mira `len`: en recepción `sot__xfer` pone a cero lo no enviado.
**Devuelve:** la palabra o 0.
**Estado que toca:** ninguno.

### `sot__ib`
`static inline struct sot_ipcbuf *sot__ib(void)`  ·  `ipc.h:78`

**Qué hace:** devuelve `sot__ipcbuf` (el IPC buffer del hilo). Versión real; en host la define [[include-sot-host_ipc.h]].
**Devuelve:** puntero (NULL si el hilo no registró buffer).
**Estado que toca:** lee la variable de hilo.
**La usan:** `sot__xfer`, `sot_msg_recv_slot`.

### `sot__xfer`
`static inline int64_t sot__xfer(uint64_t nr, uint64_t slot, const sot_msg_t *in, sot_msg_t *out)`  ·  `ipc.h:87`

**Qué hace:** una entrada IPC. Si `in != NULL`: `n = min(in->len, 120)`; copia `w[3..n-1]` a `ib->mr[i]`; copia hasta 3 `caps` a `ib->caps[]`; arma `raw.w[0] = SOT_INFO(label, n, ncaps)` y `raw.w[1..3] = in->w[0..2]` (siempre las lee, aunque `len < 3`). Llama `sot_ipc(nr, slot, &raw)`. Si `out != NULL`: `label`, `len` (recortada a 120), `ncaps` salen de `raw.w[0]`; `badge = raw.badge`; `w[0..2] = raw.w[1..3]`; `w[3..len-1]` desde `ib->mr`; todo lo no enviado se pone a 0 (a partir de `max(len,3)` hasta 120, y `len..2`). Si la etiqueta trae `SOT_FAULT_FRAME` y hay `sot__faultframe`: quita ese bit, fija `len = SOT_FAULTFRAME_WORDS` (19) y copia las 19 palabras del marco, para que el llamador vea el mismo mensaje por cualquiera de los dos caminos.
**Parámetros:** `nr` — `SOT_SYS_CALL/SEND/RECV/REPLY/WAIT/SIGNAL` · `slot` — slot de capacidad (con `SOT__NB` para no bloquear) · `in` — a enviar, o NULL · `out` — donde recibir, o NULL (`in` y `out` pueden ser el mismo mensaje, como en `sot_msg_call`).
**Devuelve:** el resultado de `sot_ipc` (rax: 0 u -errno).
**Estado que toca:** `*out`, el IPC buffer del hilo (`mr[3..]`, `caps[]`), el marco de faltas (lee).
**Precondiciones e invariantes:** el hilo debe tener IPC buffer si `len > 3` o hay caps; si no, el kernel solo pasa registros. El badge de recepción llega en `raw.badge` (rdi).
**Usa:** `sot__ib`, `SOT_INFO`, `SOT_INFO_LEN/LABEL/NCAPS`, `sot_ipc` · **La usan:** todas las `sot_msg_*` de este archivo.

### `sot_msg_recv_slot`
`static inline void sot_msg_recv_slot(sot_cap_t cnode, uint64_t index, uint64_t depth)`  ·  `ipc.h:136`

**Qué hace:** escribe `recv_cnode`, `recv_index`, `recv_depth` en el IPC buffer: dónde caen las capacidades que lleguen en la próxima recepción (slot `index` del CNode `cnode`). Se consume en una transferencia: hay que armarlo antes de cada recv.
**Parámetros:** `cnode`, `depth` — el kernel actual no los usa (según abi.h «cnode/depth unused») · `index` — primer slot destino; las siguientes caps van en `index+1...` (un slot ocupado se salta).
**Estado que toca:** `*sot__ib()`.
**Precondiciones e invariantes:** el hilo tiene IPC buffer.

### `sot_msg_call`
`static inline void sot_msg_call(sot_cap_t ep, sot_msg_t *m)`  ·  `ipc.h:147`

**Qué hace:** `sot__xfer(SOT_SYS_CALL, ep, m, m)`: envía `m` a `ep` y espera la respuesta, que reemplaza a `m`. El resultado de la syscall se descarta.
**Parámetros:** `ep` — endpoint · `m` — entra y sale.
**Notas:** los errores (p. ej. `-SOT_ENOTEP`) no se informan; el llamador debe inspeccionar `m`.

### `sot_msg_send`
`static inline void sot_msg_send(sot_cap_t ep, const sot_msg_t *m)`  ·  `ipc.h:153`

**Qué hace:** `sot__xfer(SOT_SYS_SEND, ep, m, NULL)`: envío bloqueante hasta que haya receptor.

### `sot_msg_nbsend`
`static inline void sot_msg_nbsend(sot_cap_t ep, const sot_msg_t *m)`  ·  `ipc.h:160`

**Qué hace:** igual con `ep | SOT__NB`: no bloquea; se descarta si nadie espera.

### `sot_msg_recv`
`static inline void sot_msg_recv(sot_cap_t ep, sot_msg_t *m)`  ·  `ipc.h:167`

**Qué hace:** `sot__xfer(SOT_SYS_RECV, ep, NULL, m)`: bloquea hasta recibir; el mensaje reemplaza `m` (incluye `badge`).

### `sot_msg_nbrecv`
`static inline int sot_msg_nbrecv(sot_cap_t ep, sot_msg_t *m)`  ·  `ipc.h:174`

**Qué hace:** recv con `SOT__NB`; no bloquea.
**Devuelve:** 1 si el mensaje resultante tiene `badge`, `len` o `label` distintos de 0; 0 si está vacío (nada en cola, badge 0). Un mensaje real con badge 0, longitud 0 y etiqueta 0 se confunde con «nada».
**Estado que toca:** `*m`.

### `sot_msg_poll`
`static inline int sot_msg_poll(sot_cap_t ntf, sot_msg_t *m)`  ·  `ipc.h:182`

**Qué hace:** espera no bloqueante sobre una notificación: `sot__xfer(SOT_SYS_WAIT, ntf | SOT__NB, NULL, m)`; la palabra que contenía aterriza en `m->badge`.
**Devuelve:** 1 si `m->badge != 0`, 0 si no había nada pendiente.

### `sot_msg_reply`
`static inline void sot_msg_reply(const sot_msg_t *m)`  ·  `ipc.h:190`

**Qué hace:** `sot__xfer(SOT_SYS_REPLY, 0, m, NULL)`: responde al llamador del que este hilo recibió por última vez.

### `sot_msg_reply_label`
`static inline void sot_msg_reply_label(uint64_t label)`  ·  `ipc.h:197`

**Qué hace:** arma un mensaje vacío con `label` (`sot_msg_init`) y lo responde con `sot_msg_reply`.
**Usa:** `sot_msg_init`, `sot_msg_reply`.

### `sot_msg_reply_sysret`
`static inline void sot_msg_reply_sysret(uint64_t ret)`  ·  `ipc.h:208`

**Qué hace:** completa la syscall en la que espera un hilo (una falta en layout de marco) con resultado `ret`, en una sola entrada: mensaje con etiqueta `SOT_REPLY_SYSRET` y la palabra 0 = `ret`. El kernel pone `ret` en `rax`, avanza `rip` pasada la instrucción `syscall` (rcx/r11 reflejan rip/rflags como SYSRET) y deja el resto de registros como estaban.
**Parámetros:** `ret` — valor para `rax` del guest (negativo = -errno al estilo Linux).
**Usa:** `sot_msg_init`, `sot_msg_put`, `sot_msg_reply` · **La usan:** handlers de guests (orch/Lucas).

### `sot_msg_reply_recv`
`static inline void sot_msg_reply_recv(sot_cap_t ep, const sot_msg_t *reply, sot_msg_t *next)`  ·  `ipc.h:219`

**Qué hace:** el lazo del servidor: `sot__xfer(SOT_SYS_REPLY, 0, reply, NULL)` y luego `sot__xfer(SOT_SYS_RECV, ep, NULL, next)`.
**Parámetros:** `ep` — endpoint del que recibir · `reply` — respuesta · `next` — siguiente mensaje.
**Notas:** no es una syscall fusionada: son dos entradas al kernel (Reply y luego Recv), como dice el comentario del código.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

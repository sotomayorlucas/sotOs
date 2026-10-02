---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/host_ipc.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/host_ipc.h

**Propósito del archivo:** transporte de mensajes de los tests de HOST (`tests/host`): modelan el kernel a nivel de mensaje con stubs de `sot_Call / sot_Recv / sot_Reply / ...`, de modo que las `sot_msg_*` de [[include-sot-ipc.h]] corren sobre esos stubs y no sobre el kernel. Solo se incluye cuando el encabezado de stubs del test define `SOT_HOST_IPC`; nunca forma parte de una compilación para el target. Reemplaza `sot__ib` y `sot__xfer` del camino real.

## Estructuras y constantes

- `#pragma weak` sobre `sot_Call`, `sot_Send`, `sot_NBSend`, `sot_Recv`, `sot_NBRecv`, `sot_Poll`, `sot_Reply`, `sot_GetMR`, `sot_SetMR`, `sot_Yield`: cada test enlaza solo los stubs que necesita; los demás quedan sin resolver (débiles) y no se llaman.
- `SOT__NB` = `1ULL << 62` — mismo bit de «no bloquear» en el slot.
- `sot_Yield` (declaración) y `#define sot_yield sot_Yield` (macro de objeto, no función): en host, `sot_yield` pasa a ser el stub heredado (se define después de que `libsot/sot.h` ya declaró la versión real, así que los usos posteriores se reescriben).

## Funciones

### `sot__ib`
`static inline struct sot_ipcbuf *sot__ib(void)`  ·  `host_ipc.h:21`

**Qué hace:** devuelve la dirección de un `struct sot_ipcbuf` estático (único, compartido por todos los hilos del test), puesto a cero en el arranque.
**Devuelve:** puntero a ese buffer.
**Estado que toca:** ninguno (la estática se crea en la primera llamada).
**La usa:** `sot_msg_recv_slot` ([[include-sot-ipc.h]]).

### `sot__xfer`
`static inline int64_t sot__xfer(uint64_t nr, uint64_t slot, const sot_msg_t *in, sot_msg_t *out)`  ·  `host_ipc.h:31`

**Qué hace:** emula una entrada IPC sobre la API heredada. `nb = slot & SOT__NB`, `ep = slot` sin ese bit. Si `in != NULL`: `sot_SetMR(i, w[i])` para `i < in->len` (sin recortar a 120) y `info = sot_MessageInfo_new(label, 0, ncaps, len)`; si no, `info` vacío. Según `nr`: `SOT_SYS_CALL` → `info = sot_Call(ep, info)`; `SOT_SYS_SEND` → `sot_NBSend` o `sot_Send` según `nb`, y devuelve 0; `SOT_SYS_RECV` → `sot_NBRecv`/`sot_Recv(ep, &badge)`; `SOT_SYS_WAIT` → `sot_Poll(ep, &badge)`; `SOT_SYS_REPLY` → `sot_Reply(info)` y devuelve 0; cualquier otro `nr` (p. ej. `SOT_SYS_SIGNAL`) devuelve -1 sin hacer nada. Si `out != NULL` (CALL/RECV/WAIT): `label`, `len` (recortada a 120), `ncaps` (`extraCaps`) de `info`, `badge`, `w[i] = sot_GetMR(i)` para `i < len` y 0 hasta 120.
**Parámetros/Devuelve:** como `sot__xfer` real; devuelve 0 salvo `nr` desconocido (-1).
**Estado que toca:** el modelo de mensajes del test (registros de mensaje heredados), no un kernel.
**Precondiciones e invariantes:** las capacidades (`in->caps`) NO se transfieren; solo se informa su cantidad en la info. No emula el marco de faltas (`SOT_FAULT_FRAME`) ni el IPC buffer.
**Usa:** `sot_SetMR`, `sot_GetMR`, `sot_MessageInfo_*`, `sot_Call`, `sot_Send`, `sot_NBSend`, `sot_Recv`, `sot_NBRecv`, `sot_Poll`, `sot_Reply` · **La usan:** todas las `sot_msg_*` en los tests de host.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/check_tla.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/check_tla.sh

**Propósito del archivo:** corre todas las configuraciones del modelo TLA+ `BklIpi` (protocolo BKL/IPI/ack) y EXIGE el resultado esperado: los dos diseños correctos deben pasar y los tres defectos deben fallar con el diagnóstico correcto. Un modelo que nunca falla no prueba nada, así que una configuración defectuosa que pase hace fallar el script. Lo llama `just test-sotkernel-tla`.

**Argumentos:** ninguno.
**Qué comprueba (vía [[tools-tlc.sh]]):** `BklIpi.cfg` → `No error has been found` (kill asíncrono + espera con sondeo: sin deadlock, reap seguro); `BklIpi-waits-poll.cfg` → sin error (kill espera los acks pero la espera sondea: también seguro); `BklIpi-defect.cfg` → `Deadlock reached` (kill espera + espera ciega con IF=0: DEADLOCK, como en la nota de diseño); `BklIpi-reap.cfg` → `Invariant ReapSafe is violated` (reap ignora acks: use-after-free); `BklIpi-noepoch.cfg` → `Invariant NoRunAfter is violated` (el retorno a usuario omite la comprobación de época).
**Código de salida:** 0 si las cinco coinciden; 1 si alguna no (imprime `FAIL · <cfg> · expected /regex/` y hasta 3 líneas `Error`/`No error`).
**Qué defecto detecta:** el deadlock de un kill que espera con IF=0, el reap sin acks y la falta de verificación de época.

## Funciones

### `run`
`run() { # cfg expected-regex description }`  ·  `check_tla.sh:8`

**Qué hace:** ejecuta `bash ./tlc.sh <cfg> BklIpi.tla` capturando la salida; si coincide con la regex esperada (`grep -Eq`) imprime `OK   · <cfg> · <desc>`, si no `FAIL ...` y pone `fail=1`.
**Parámetros:** `$1` — cfg; `$2` — regex esperada; `$3` — descripción.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

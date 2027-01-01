# Mercury · la frontera formal

Heredado de MercuriOS v0.5 y repartido en PDs de Microkit.

| Directorio | Qué es | Origen |
|---|---|---|
| `langsec/` | `comic`: lenguaje de contratos, dos compiladores (Rust y Python), comic-vm, gramáticas, especificación, pruebas | MercuriOS, sin cambios salvo `build.sh`, `tests/dual.sh` y las gramáticas nuevas (respuestas Modbus; pedidos y respuestas DNP3, RESP y, desde v1.3, HTTP). El lenguaje y los generadores no se tocaron |
| `capsules/` | cápsulas MCP1 firmadas con Ed25519; SHA-256, SHA-512 | nuevo (el formato es de MercuriOS) |
| `gate/` | `mercury_gate`: el PD por el que pasa todo. `proto.h` es lo que el gate le pide a un protocolo, y `proto_modbus.c`, `proto_dnp3.c`, `proto_resp.c` y, desde v1.3, `proto_http.c` son los cuatro que hay. `session.c` interpreta la máquina de sesión que declara un protocolo. `decoy.c`, `dnp3_decoy.c`, `resp_decoy.c` y `decoy_tables.c` son los señuelos del perfil deception; `mrepro.c` arma los artefactos `.mrepro` | nuevo |
| `dnp3/` | lo de DNP3 que comparten el gate y Shadow Twin: `dnp3_link.c` (CRC-16 y bloques, **escrito a mano**: es lo que `comic` no puede expresar) y `dnp3_app.c` (qué es cada código de función) | nuevo en v0.4 |
| `resp/` | lo de RESP que comparten el gate y Shadow Twin: `resp_wire.c` (largos en decimal, fines de línea y nombres de comandos, **escrito a mano** por la misma razón) | nuevo en v0.8 |
| `http/` | lo de HTTP/1.1: `http_wire.c` (líneas, cabeceras y largo del cuerpo, **escrito a mano** por la misma razón). Es la etapa que no deja pasar un mensaje que se pueda leer de dos maneras; su encabezado dice el subconjunto, regla por regla | nuevo en v1.3 |
| `shadow_twin/` | `mercury_shadow`: oráculo comic-vm, un gemelo desechable por slot auditado y su watchdog. `audit.h` es lo que le pide a un protocolo, con `audit_modbus.c`, `audit_dnp3.c` y `audit_resp.c`. `tick.c` es `shadow_tick`, el PD que le marca el tiempo | diseño de MercuriOS, código nuevo |

## Qué cambió respecto de MercuriOS

- **Dónde se valida.** MercuriOS validaba cada mensaje dentro del camino de IPC
  de su propio microkernel. Eso exigiría modificar seL4. Acá valida un PD, y lo
  que obliga a pasar por él es el grafo de capacidades.
- **Qué backend decide.** Allá, comic-vm con contratos cargados como
  contenedores. Acá el gate usa el reconocedor C generado, con los contratos
  fijados en el build, y comic-vm queda en Shadow Twin como segunda opinión.
- **Cómo se observa al legado.** Allá, un arnés que proyectaba los campos que
  libmodbus había leído. Acá el gemelo es el binario sin instrumentar.
- **El timer.** MercuriOS no tenía: un legado que no terminaba colgaba todo.
  Acá el resto del sistema sigue (MCS) y, desde v0.3, Shadow Twin tampoco se
  queda esperando: cada muestra tiene un plazo, contado en ticks de
  `shadow_tick`, y un gemelo que no termina se reinicia.
- **`.mrepro`.** El oráculo de MercuriOS los emitía, minimizados. Acá los arma
  y los persiste el gate (en sotFS) a partir del veredicto de Shadow Twin, sin
  minimizar (P-06).

## Cambiar lo que aparenta un slot en deception

Las tablas están en `gate/decoy_tables.c` y son datos. Para un slot Modbus:
tramos de direcciones con su contenido (`decoy_range_t`) y qué excepción
contestar según por qué rechazó el contrato (`decoy_reject_t`). Para un slot
DNP3 (`dnp3_decoy_table_t`): las banderas de sus entradas binarias, los
valores de sus entradas analógicas y qué bits de IIN2 contestar a un pedido
rechazado. Para uno RESP (`resp_decoy_table_t`): claves con su valor y qué
error contestar. Para uno HTTP (`http_decoy_table_t`, en
`gate/http_decoy_tables.c`): qué páginas "existen" y qué contesta cada una
según el método lea o escriba, qué se contesta a lo demás, y en qué errores el
gate cierra la conexión después de contestar. Cada slot apunta a la suya en la
tabla `slots[]` de `gate.c`.
`tests/host/gate_test.c` fija lo que contesta el slot 0 para tres registros, y
`tests/dnp3_test_frames.py` repite a mano la tabla del slot 2 para comparar
cada señuelo byte a byte; si se cambia una tabla hay que cambiar esas pruebas
y `tests/smoke_qemu.py`.

## Agregar un contrato

1. Escribir `langsec/grammars/NOMBRE.comic` (sintaxis en `langsec/spec/COMIC-v0.md`).
2. Agregarlo a `CONTRACTS` en el `Makefile`: se genera `build/gen/NOMBRE.h`.
3. Usar `NOMBRE_parse()` donde corresponda y leer los campos de la cinta.
4. Agregarlo a `langsec/build.sh`, a `langsec/tests/dual.sh` y a los lazos de
   `tests/langsec.sh`, y correrlo.

## Agregar un protocolo

Un protocolo es un par de contratos (pedido y respuesta) más lo que el gate
tiene que saber para usarlos. `gate.c` no se toca.

1. Los dos contratos, como arriba. Si el protocolo tiene algo que `comic` no
   puede expresar, va en una etapa previa, pura y sin estado, en su propio
   directorio (como `dnp3/dnp3_link.c`, `resp/resp_wire.c` o `http/http_wire.c`), y se documenta como escrita a mano:
   qué valida esa etapa y qué valida el contrato, por separado.
2. `gate/proto_NOMBRE.c` con su `gate_proto_t` (`gate/proto.h` dice qué es
   cada campo y las reglas: sin estado propio, veredicto de un reconocedor
   generado, campos leídos de la cinta). Si un mensaje solo vale después de
   otro, una tabla de reglas de sesión (`gate/session.h`): qué evento es cada
   mensaje, y qué estado sigue. Lo que no está en la tabla se corta.
3. `shadow_twin/audit_NOMBRE.c` con su `audit_proto_t`, si se lo va a auditar:
   cómo se lee lo que contesta el legado.
4. La fila de un slot que lo declare (`system/README.md`, "Agregar un slot").
5. Sus casos en `tests/host/gate_test.c`, con las tramas esperadas armadas por
   una implementación que no comparta código con el sistema.

Tres cosas del descriptor existen desde v1.3, por HTTP, y sirven a cualquier
protocolo: `answers_in_order` (las respuestas no llevan número: con un pedido
sin contestar el gate no contesta nada por su cuenta, corta), el valor
`PROTO_ANSWER_LAST` (un señuelo después del cual el gate cierra) y
`decoy_unframed` (qué contestar, en deception, a bytes que no llegaron a ser un
mensaje). Y de todo mensaje que recibe un señuelo el gate manda la carga entera
a `sotfs` (`sot/evidence.h`), sea del protocolo que sea.

Lo que una conexión puede recordar es un estado, un byte y una clave de hasta
256 bytes. Lo que pida más (reensamblar fragmentos, contar, medir tiempo) no
entra por acá: eso es P-13.

## Pruebas

`tests/langsec.sh` corre las de MercuriOS que no dependen de su kernel, sobre
todos los contratos, incluidos los de DNP3 y RESP. No corre CBMC ni los mutantes
(hace falta `cbmc`), ni el cruce con Suricata. `tests/host/capsule_test.c`
cubre las cápsulas, `tests/host/dnp3_link_test.c` la etapa de enlace de DNP3
con sus contratos detrás, `tests/host/resp_wire_test.c` la de RESP,
`tests/host/http_wire_test.c` la de HTTP (v1.3), `tests/host/session_test.c` el
motor de sesiones, y `tests/host/gate_test.c` el gate con los cuatro
protocolos. Las etapas a mano de DNP3 y RESP y sus tablas de sesión pasan
además por CBMC (`make verify`); la de HTTP, todavía no.

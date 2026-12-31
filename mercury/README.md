# Mercury · la frontera formal

Heredado de MercuriOS v0.5 y repartido en PDs de Microkit.

| Directorio | Qué es | Origen |
|---|---|---|
| `langsec/` | `comic`: lenguaje de contratos, dos compiladores (Rust y Python), comic-vm, gramáticas, especificación, pruebas | MercuriOS, sin cambios salvo `build.sh` y la gramática de respuestas |
| `capsules/` | cápsulas MCP1 firmadas con Ed25519; SHA-256, SHA-512 | nuevo (el formato es de MercuriOS) |
| `gate/` | `mercury_gate`: el PD por el que pasa todo. `decoy.c` y `decoy_tables.c` son los señuelos del perfil deception; `mrepro.c` arma los artefactos `.mrepro` | nuevo |
| `shadow_twin/` | `mercury_shadow`: oráculo comic-vm, gemelo desechable y su watchdog. `tick.c` es `shadow_tick`, el PD que le marca el tiempo | diseño de MercuriOS, código nuevo |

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

Las tablas están en `gate/decoy_tables.c` y son datos: tramos de direcciones
con su contenido (`decoy_range_t`) y qué excepción contestar según por qué
rechazó el contrato (`decoy_reject_t`). Cada slot apunta a la suya en la tabla
`slots[]` de `gate.c`. `tests/host/gate_test.c` fija lo que contesta el slot 0
para tres registros; si se cambia esa tabla hay que cambiar esa prueba y
`tests/smoke_qemu.py`.

## Agregar un contrato

1. Escribir `langsec/grammars/NOMBRE.comic` (sintaxis en `langsec/spec/COMIC-v0.md`).
2. Agregarlo a `CONTRACTS` en el `Makefile`: se genera `build/gen/NOMBRE.h`.
3. Usar `NOMBRE_parse()` donde corresponda y leer los campos de la cinta.
4. Agregarlo a `langsec/build.sh` y correr `tests/langsec.sh`.

## Pruebas

`tests/langsec.sh` corre las de MercuriOS que no dependen de su kernel. No
corre CBMC ni los mutantes (hace falta `cbmc`), ni el cruce con Suricata.
`tests/host/capsule_test.c` cubre las cápsulas.

# sotTrace

Un solo registro de lo que pasó en el sistema: numerado, encadenado, guardado
en sotDB y exportable como un paquete firmado que se comprueba afuera. Nuevo en
v1.3. El contrato está en
[sot/trace.h](../ipc_contracts/include/sot/trace.h); el porqué, en
[ARCHITECTURE.md](../../docs/ARCHITECTURE.md), sección 3.17; lo que **no**
garantiza, en la sección 6.

| Archivo | Qué es |
|---|---|
| `trace.c`, `trace.h` | la lógica, pura: leer las páginas de eventos, numerar, encadenar, recordar los últimos. Sin Microkit: se prueba en el host |
| `trace_pd.c` | el PD `sot_trace`: conecta esa lógica con las cuatro páginas que lee, con el anillo hacia `sotfs` y con `sotsh` |

Guardar y exportar es de `sotfs` ([core/sotfs/](../sotfs/README.md)): `sot_trace`
no tiene disco ni clave.

## La idea en un dibujo

```
 mercury_gate ───┐  cada fuente escribe SU página de eventos (un solo escritor)
 mercury_shadow ─┤
 z_core ─────────┼──► sot_trace ──► anillo ──► sotfs ──► sotDB ("trace/" + posición)
 sotsh_orch ─────┘    solo lee                            └─► trace export
                      ▲
                 trace_tick (lo despierta cada 100 ms)
```

`sot_trace` no tiene canal hacia ninguna fuente y no escribe nada que ellas
lean. Ninguna se entera de que la leen, y ninguna lo espera. Eso lo comprueba
`tests/check_sdf.py` sobre el plano del sistema (invariante I23), con nueve
defectos plantados: por ejemplo, darle a `sot_trace` permiso de escritura sobre
la página de la frontera, o un canal hacia ella.

## Un registro

112 bytes (`sot_trace_rec_t`):

| Campo | Quién lo pone | Qué es |
|---|---|---|
| `seq` | `sot_trace` | desde 1 en cada arranque, sin saltos |
| `source` | `sot_trace`, según de qué página leyó | `gate`, `shadow`, `z_core` u `orch`. Una fuente no puede decir que es otra |
| `mount` | `sotfs`, al guardarlo | en qué arranque pasó |
| `ev` | la fuente | el evento tal cual, 64 bytes: clase, slot, conexión, estado, largo y los primeros 32 bytes del mensaje |
| `chain` | `sot_trace` | SHA-256 del `chain` anterior, de `seq`, de `source` y de `ev`. El primero parte de 32 ceros |

Como cada `chain` incluye al anterior, sacar, cambiar o reordenar un registro
cambia todos los que siguen.

## Probarlo

Todo, con un comando (unos dos minutos, arranca QEMU dos veces):

```sh
python3 tests/trace_qemu.py
```

A mano, con `make run`: mandar tráfico y mirar.

```
sotsh> trace tail 5
sot_trace: #3 gate RECHAZA slot=0 c0 st=3 12b 000400010006010300000002 5f1c0e6b9a42
sot_trace: #4 shadow TIPO-I slot=0 ...
sotsh> trace slot 0
sotsh> trace status
sotsh> trace export
```

`trace export` escribe el paquete en el puerto serie. Con ese texto en un
archivo:

```sh
python3 tools/verify_forensic_bundle.py --key build/gen/keys/sotfs_pk.h serie.log
python3 tools/verify_forensic_bundle.py --key build/gen/keys/sotfs_pk.h --jsonl paquete.jsonl serie.log
```

El segundo deja además el paquete limpio, un objeto JSON por renglón.

## El paquete

Tres clases de renglón, en este orden:

```
sotfs: traza {"pos":7,"montaje":1,"seq":7,"fuente":"gate","tipo":"RECHAZA","slot":0,"ev":"…","src":0,"cadena":"…"}
sotfs: traza-carga {"pos":1,"montaje":1,"evento":9,"slot":5,"conn":20,"tipo":"SENUELO-ESCRIBE","clase":12,"estado":0,"largo":93,"bytes":"…"}
sotfs: traza-firma {"registros":12,"desde":1,"hasta":12,"generacion":14,"raiz":"…","sha256":"…","cargas":1,"sha256_cargas":"…","clave":"desarrollo","firma":"…"}
```

- `traza`: un registro. `ev` y `cadena` son lo que vale; `fuente`, `tipo` y
  `slot` están para leerlo sin decodificar, y el verificador comprueba que
  digan lo mismo.
- `traza-carga`: lo que mandó, entero, quien recibió un señuelo (sección 3.18 de
  ARCHITECTURE.md). `evento` es el número que ese mensaje tiene en la página de
  la frontera: con eso y con `montaje` se encuentra su registro.
- `traza-firma`: Ed25519 de `sotfs` sobre todo lo anterior y sobre la
  generación y la raíz Merkle de sotDB de donde salió. El formato exacto de lo
  firmado está en [sot/fs_ctl.h](../ipc_contracts/include/sot/fs_ctl.h).

## Para ejercitar

Ideas para un trabajo práctico, de menor a mayor:

1. Correr `tests/trace_mutants.py` y leer los 15 defectos que planta en
   `trace.c`. Elegir uno y explicar qué comprobación de
   `tests/host/trace_test.c` lo detecta y por qué.
2. Falsificar un paquete a mano (cambiar el slot de un evento) y recalcular la
   cadena para que cierre. ¿Qué comprobación lo delata igual?
3. El orden entre fuentes es el de lectura, no el real (sección 6). Proponer un
   cambio que lo mejore sin darle a `sot_trace` un canal hacia sus fuentes.
4. No hay rotación: la zona de sotDB se llena. Diseñar una que no rompa la
   cadena.

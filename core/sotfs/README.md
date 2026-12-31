# sotFS · evidencia persistente

Un disco usado como **una bitácora de solo agregar**, con registros tipados,
CRC64 encadenado y escritura verificada por relectura. Es lo que sotOs persiste
desde v0.3: eventos de la frontera, artefactos `.mrepro` de Shadow Twin y blobs
con su SHA-256.

| Archivo | Qué es |
|---|---|
| `sotfs.h` | el formato en disco, qué garantiza y qué no, y la interfaz |
| `sotfs.c` | montaje (recorrido), WAL, blobs y lectura de lo persistido. Sin Microkit, sin `malloc` |
| `crc64.c` | CRC-64/XZ |
| `sotfs_pd.c` | el PD `sotfs`: une `sotfs.c` con el driver de bloques, con `mercury_gate` y con `sotsh` |

`sotfs.c` no hace E/S: pide una operación de bloques por vez y espera que le
digan cómo terminó. Por eso el mismo archivo corre en el PD y en
`tests/host/sotfs_test.c`, que le corta escrituras en cada sector, le cambia
bits, le miente sobre lo que escribió y le llena el disco.

## El PD

```
 mercury_gate ── evidencia (sot/evidence.h, un anillo que solo el gate escribe) ──► sotfs ◄── sot/ctl.h ── sotsh_orch
                                                                                     │
                                                                  colas de sDDF, un pedido por vez
                                                                                     ▼
                                                                              virtio_blk_drv ── disco
```

Son sus tres vecinos y no tiene otros (`tests/check_sdf.py`, I15 e I16).
Shadow Twin no le habla: sus hallazgos llegan a través del gate, que arma el
`.mrepro` con su propia copia de la entrada.

- **Nunca frena a la frontera.** Solo lee el anillo del gate. Con el disco
  lento, lleno o ausente, el anillo se llena y es el gate quien descarta y
  cuenta (`mercury status`).
- **Lo que entrega, lo releyó.** `fs log`, `fs mrepro` y `fs get` releen del
  disco y verifican CRC64 (o SHA-256) en ese momento.
- **Al montar** recorre toda la bitácora verificando. Da formato solo a un
  disco cuyo bloque 0 está en blanco; con cualquier otra cosa que no sea un
  superbloque válido, no monta y no escribe.

| En `sotsh` | Qué hace |
|---|---|
| `fs status` | estado del disco, registros verificados al montar, contadores de lo descartado y de errores |
| `fs log` | los últimos eventos de la frontera, releídos |
| `fs mrepro` / `fs mrepro <n>` | los últimos `.mrepro`; con `n`, el n-ésimo más nuevo entero (entrada, respuesta del gemelo, hash del contrato) |
| `fs put <nombre> <texto>`, `fs get <nombre>`, `fs blobs` | el almacén de blobs con SHA-256 |

## Qué se carga desde el disco hoy

Evidencia y blobs registrados a mano, nada más. Las imágenes de los invitados,
los contratos y las claves siguen embebidos en el build: el orquestador no
carga nada desde acá todavía (`TODO(clementina)` en `sotfs_pd.c`; P-11). Por
control solo entran blobs de hasta 1 KiB; el formato admite más (la prueba de
host registra uno de 11 KiB en trozos) pero no hay por dónde traerlos.

## Qué NO es

No es el sotFS del sotOs anterior (un grafo tipado con reescrituras
todo-o-nada, unas 3.500 líneas). De aquel se conserva la idea del WAL con
secuencia y CRC64; el grafo, los inodos y la asignación de bloques **no se
migraron** y no hay plan de hacerlo mientras lo que haya que guardar sea
evidencia que se agrega y se lee. No hay directorios, ni POSIX, ni borrado.

## Límites

Están completos en las cabeceras de `sotfs.h` y `sotfs_pd.c`. Los que más
importan:

- El CRC64 detecta accidentes, no adversarios: quien puede escribir el disco
  puede recalcularlo. Solo los blobs tienen además SHA-256, y nada está firmado.
- Un registro está persistido cuando su grupo se escribió y se releyó igual.
  No se le pide al dispositivo que vacíe cachés.
- La bitácora no recupera espacio: cuando el disco se llena, lo nuevo se
  rechaza y se cuenta.
- Si un registro del medio se daña, la bitácora termina ahí: lo posterior no se
  lee aunque esté sano.
- DMA: `sotfs` le pasa al driver la dirección física de su buffer de datos y no
  hay IOMMU (`system/README.md`). El driver y el dispositivo ven todo lo que se
  guarda.
- Sin hora: la frontera no tiene reloj. El orden lo dan las secuencias y los
  registros de montaje.
- Sin disco conectado no hay reintento ni conexión en caliente.

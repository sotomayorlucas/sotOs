# sotFS · evidencia persistente

Un disco repartido en **dos zonas fijas**: una **bitácora de solo agregar**
para los eventos de la frontera, y **sotDB** ([core/sotdb/](../sotdb/README.md))
para lo que hay que buscar por clave, reemplazar de forma atómica y leer
verificado: los artefactos `.mrepro` de Shadow Twin y los blobs con su
manifiesto. Es lo que sotOs persiste; la bitácora desde v0.3, sotDB desde v0.6.

| Archivo | Qué es |
|---|---|
| `sotfs.h` | el reparto del disco y el formato de la bitácora, qué garantiza y qué no, y la interfaz |
| `sotfs.c` | superbloque, montaje (recorrido) y WAL de la bitácora. Sin Microkit, sin `malloc` |
| `store.h`, `store.c` | el almacén de artefactos sobre sotDB: qué claves hay y cómo se trocea un blob. Sin Microkit, sin `malloc` |
| `crc64.c` | CRC-64/XZ |
| `sotfs_pd.c` | el PD `sotfs`: une todo lo anterior con el driver de bloques, con `mercury_gate` y con `sotsh`, y le da bloques a sotDB |

`sotfs.c` no hace E/S: pide una operación de bloques por vez y espera que le
digan cómo terminó. Por eso el mismo archivo corre en el PD y en
`tests/host/sotfs_test.c`, que le corta escrituras en cada sector, le cambia
bits, le miente sobre lo que escribió y le llena el disco. `store.c` corre en
el PD y en `tests/host/store_test.c` sobre el mismo motor de sotDB compilado
para el host, contra una imagen que falla en cada operación.

## El PD

```
 mercury_gate ── evidencia (sot/evidence.h, un anillo que solo el gate escribe) ──► sotfs ◄── sot/ctl.h ── sotsh_orch
                                                                                     │
                                                                          colas de sDDF (un cliente)
                                                                                     ▼
                                                                              virtio_blk_drv ── disco
```

Son sus tres vecinos y no tiene otros (`tests/check_sdf.py`, I15 e I16).
Shadow Twin no le habla: sus hallazgos llegan a través del gate, que arma el
`.mrepro` con su propia copia de la entrada. **El SDF no cambió con sotDB**: no
hay PD nuevo, ni región, ni canal.

- **Nunca frena a la frontera.** Solo lee el anillo del gate. Con el disco
  lento, lleno o ausente, o con este PD ocupado o detenido, el anillo se llena
  y es el gate quien descarta y cuenta (`mercury status`).
- **Lo que entrega, lo leyó recién y lo verificó.** `fs log` relee del disco y
  verifica CRC64; `fs mrepro` y `fs get` leen de sotDB, cada página comparada
  con el SHA-256 que guarda quien la apunta, desde la raíz; `fs get`, además,
  con el SHA-256 del contenido completo.
- **Al montar** recorre toda la bitácora verificando, y abre la base (abrir no
  recorre el árbol: lee los dos superbloques). Da formato solo a un disco cuyo
  bloque 0 está en blanco; con cualquier otra cosa que no sea un superbloque
  válido, no monta y no escribe.

| En `sotsh` | Qué hace |
|---|---|
| `fs status` | estado de las dos zonas: registros verificados al montar, generación y raíz de sotDB, contadores de lo descartado y de errores |
| `fs log` | los últimos eventos de la frontera, releídos |
| `fs mrepro` / `fs mrepro <n>` | los últimos `.mrepro`; con `n`, el n-ésimo más nuevo entero (entrada, respuesta del gemelo, hash del contrato) |
| `fs put <nombre> <texto>`, `fs get <nombre>`, `fs blobs` | el almacén de blobs con SHA-256 |
| `fs snapshot` / `fs snapshot release` | fija la generación confirmada de sotDB e informa su número y su raíz; `release` suelta las fijadas. Hasta 8, en memoria: no sobreviven a un reinicio |
| `fs verify` | recorre el árbol entero de la generación confirmada y de cada fijada, página por página, y muestra generación y raíz Merkle; dice `NO VERIFICA` si una página no es la que apunta su padre |

Las cuatro primeras filas son las de v0.3 y contestan lo mismo que antes, con
una diferencia a la vista: un `.mrepro` ya no se nombra por su lugar en la
bitácora (`fs7`) sino por su secuencia propia (`#1`, `#2`, ...), y su línea en
el serie de depuración dice `merkle=ok` donde decía `crc64=ok`.

## El reparto del disco

```
 bloque 0            superbloque de sotFS ("SOTFS\0v2")
 bloques 1 .. N      la bitácora                              N = total - 1 - total/2
 bloques N+1 .. fin  sotDB: su página p es el bloque N+1+p    total/2 bloques
```

En el disco de 16 MiB de `make run`: bitácora en los bloques 1 a 2047, sotDB
del 2048 al 4095. El reparto lo calcula una función (`sotfs_layout`) a partir
del tamaño y queda escrito en el superbloque; al montar no se acepta otro.

**Por qué así.** `sotfs` sigue siendo el único cliente de `virtio_blk_drv`
(I15 e I16 no cambian). Las alternativas eran un segundo cliente del driver
(un PD `sotdb` con su partición) o un segundo disco con su driver: las dos
agregan PDs, canales y regiones de DMA a lo que hay que auditar, para guardar
lo mismo. El costo de esta: el PD `sotfs` es más grande (aloja el motor) y
mientras sotDB escribe no atiende otra cosa.

**Por qué los eventos siguen en la bitácora.** Son muchos, chicos y llegan en
ráfagas: un grupo de la bitácora son dos operaciones de disco para decenas de
eventos; en sotDB cada confirmación son unas veinte para una clave. Nadie los
busca por clave ni los reemplaza.

**Un disco con el formato viejo** (el superbloque `SOTFS\0v1` de v0.3 a v0.5,
con la bitácora ocupando todo el disco) **no se monta, no se migra y no se
toca**: `fs status` y el serie dicen por qué. Migrarlo en el lugar sería
reescribir evidencia, porque la zona que hoy es de sotDB ahí podía tener
registros. Para leerlo sirve el `tests/sotfs_image.py` de v0.5; para usar el
disco con v0.6 hay que ponerlo en blanco.

## Cómo le da bloques a sotDB

El motor de sotDB es síncrono: llama a `read_page`, `write_page` o `barrier` y
espera el resultado. El PD implementa las tres sobre la misma cola de sDDF
(`sotfs_pd.c`, "Disco, en forma síncrona"):

- Manda el pedido y **se queda mirando la cola de respuestas**, cediendo el
  procesador entre miradas, hasta 500 períodos (unos 5 segundos). Si no hay
  respuesta da el disco por perdido, la operación falla y no manda más.
- Usa el último bloque del buffer de DMA; la bitácora, los otros quince. Un
  pedido de la bitácora puede estar en vuelo al mismo tiempo: las respuestas
  se reparten por identificador.
- Acota cada página contra la zona: fuera de ella no se lee ni se escribe.
- **Escribir es escribir, releer y comparar** con la copia del motor, igual
  que hace la bitácora con sus grupos.

Para que esa espera no moleste, el SDF tiene que cumplir cuatro cosas, que son
la invariante I20 de `tests/check_sdf.py` (con sus defectos plantados): el
driver de bloques, `mercury_gate` y `net_stack` con más prioridad que `sotfs`;
el presupuesto de `sotfs` menor que su período; y una pila de 64 KiB.

Medido en QEMU (emulación TCG): cada operación síncrona esperó un período de
10 ms; guardar un `.mrepro` son unas veinte. No se midió en ningún otro lado.

## Qué significa `barrier`

**Hoy, casi nada, y por eso no se depende de ella.** El PD le manda al driver
un pedido de vaciado (`BLK_REQ_FLUSH`) y espera su respuesta, porque es lo que
el contrato de sotDB pide. Pero sotOs **no comprobó ni afirma que ese pedido
tenga efecto en el medio**: que vuelva bien no se toma como prueba de que lo
escrito sea estable.

Lo que queda de verdad es lo mismo que tenía la bitácora:

- Una página de sotDB se da por escrita cuando el dispositivo dio la escritura
  por completa **y al releerla devolvió lo mismo**. Un commit devuelve bien
  cuando eso pasó con todas sus páginas y, después, con el superbloque.
- **Sobrevive a que muera el emulador**: `tests/sotdb_faults_qemu.py` mata a
  QEMU con SIGKILL con una transacción a medio escribir, y al reabrir está la
  última generación confirmada, entera.
- **No se afirma nada sobre un corte de energía** del anfitrión o de una
  máquina real: depende de la caché del dispositivo y de la del anfitrión, que
  no controlamos ni medimos. El argumento de atomicidad de sotDB supone un
  `barrier` que cumple; con uno que no cumple, tras un corte de energía puede
  faltar la última transacción o, peor, quedar un superbloque que apunta a
  páginas que no llegaron. Eso último se detecta al leer (los hashes no
  cierran) y no se repara.

## Qué se carga desde el disco hoy

Evidencia y blobs registrados a mano, nada más. Las imágenes de los invitados,
los contratos y las claves siguen embebidos en el build: el orquestador no
carga nada desde acá todavía (`TODO(clementina)` en `sotfs_pd.c`; P-11). Por
control solo entran blobs de hasta 1 KiB; el almacén admite hasta 64 KiB (la
prueba de host registra uno de 11 KiB y uno de 64 KiB, en trozos de 1 KiB) pero
no hay por dónde traerlos.

Desde v0.9 hay dos cosas más. Una se carga: los slots 3 y 4 pueden correr un
programa guardado acá como blob, si está firmado (`slot 3 load <blob>`,
[sot/image.h](../ipc_contracts/include/sot/image.h)). Este PD entrega sus trozos
verificados desde la raíz; que la imagen valga lo decide el slot. Los blobs de
ese tamaño los pone `tools/sotfs_put.c`, con la máquina apagada. La otra sale:
`fs export [n]` arma con un `.mrepro` un paquete numerado y firmado con la clave
de este PD ([sot/export.h](../ipc_contracts/include/sot/export.h)), que se
comprueba con `tools/verify_evidence.py`. El último número usado y el SHA-256 de
su paquete están en la clave `meta/export` de sotDB.

## Si el motor de sotDB entra en pánico

Un pánico de Rust es un defecto del motor (una invariante rota, un desborde
aritmético), no un dato malo del disco: los datos malos son errores, no
pánicos. La biblioteca llama a `sotdb_host_panic()` y el PD: lo dice por el
serie de depuración con el archivo y la línea, y **se detiene** con una falta
deliberada, que el monitor de Microkit informa. No vuelve a escribir el disco
ni a contestar. El gate sigue, descarta y cuenta; `sotsh` deja de recibir
respuestas de `fs`. No hay reinicio automático del PD.

Se prueba de verdad, con una imagen aparte (`build/probe/loader.img`: el mismo
sistema con un `sotfs` donde `fs verify` provoca el pánico) en
`tests/sotdb_faults_qemu.py`, y en el host en `tests/host/store_test.c`.

## Qué NO es

No es el sotFS del sotOs anterior (un grafo tipado con reescrituras
todo-o-nada, unas 3.500 líneas). De aquel se conserva la idea del WAL con
secuencia y CRC64; el grafo, los inodos y la asignación de bloques **no se
migraron**. No hay directorios, ni POSIX, ni borrado de artefactos.

## Límites

Están completos en las cabeceras de `sotfs.h`, `store.h` y `sotfs_pd.c`, y en
el README de sotDB. Los que más importan:

- **Nada de esto está verificado formalmente.** Ni la bitácora, ni el motor de
  sotDB, ni su borde con C. Hay pruebas, y dicen qué cubren.
- **Volver el disco entero (o solo el superbloque más nuevo de sotDB) a un
  estado anterior coherente no se detecta.** No hay firma ni contador fuera
  del disco. Las pruebas lo dejan asentado (`store_test.c`,
  `sotdb_faults_qemu.py`): se abre la generación vieja y `fs verify` la da por
  buena. Mirar la raíz que muestra `fs verify` y anotarla en otro lado es,
  hoy, la única ancla, y es manual.
- Quien puede escribir el disco puede rearmar una base entera con hashes
  coherentes, o recalcular los CRC64 de la bitácora. El Merkle detecta
  accidentes y cambios parciales; no autentica a nadie.
- Una página de sotDB dañada se detecta y no se repara: lo que cuelga de ella
  queda ilegible. Si es una de las que el almacén lee al abrir, la base queda
  `CORRUPTA`: se lee lo que verifique y no se escribe más.
- La bitácora no recupera espacio y la base no se compacta. Cuando una zona se
  llena, lo nuevo de esa zona se rechaza y se cuenta; no se prestan lugar.
- Si un registro del medio de la bitácora se daña, termina ahí: lo posterior
  no se lee aunque esté sano.
- Las generaciones fijadas viven en memoria y retienen espacio mientras duran.
- DMA: `sotfs` le pasa al driver la dirección física de su buffer de datos y no
  hay IOMMU (`system/README.md`). El driver y el dispositivo ven todo lo que se
  guarda.
- Sin hora: la frontera no tiene reloj. El orden lo dan las secuencias y los
  registros de montaje.
- Sin disco conectado no hay reintento ni conexión en caliente.

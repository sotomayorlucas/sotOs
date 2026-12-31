# Hoja de versiones

"Clementina" es el nombre en clave de la 1.0. Lo que hay hoy es anterior.

| Versión | Objetivo | Estado |
|---|---|---|
| **v0.1** | Consolidación, historial, documentación y reproducibilidad | hecha |
| **v0.1.1** | Track 0: contratos IPC y cápsulas | hecha |
| **v0.2** | nanoVM gobernada por Mercury y escritorio interactivo | hecha |
| **v0.3** | Persistencia, recuperación y auditoría reproducible | hecha, con lo que quedó afuera anotado abajo |
| **v0.4** | Segundo protocolo detrás de Mercury (DNP3) | hecha, con lo que quedó afuera anotado abajo |
| **v0.5** | Portabilidad RISC-V (`rv64gc`) | hecha sobre QEMU, con lo que quedó afuera anotado abajo |
| después de v0.5 | Resultados formales iniciales y material docente | pendiente, sin número de versión todavía |
| **v1.0 Clementina** | Distribución estable, documentada y reproducible | pendiente |

## Qué contiene cada una

**v0.1.** El corte vertical: escritorio, consola, red → Mercury → sotBox Linux,
Shadow Twin. El árbol anterior de sotOs queda en el tag `archive/pre-clementina`.

**v0.1.1 · Track 0.** Lo que tocan todos los PDs, antes de trabajar en paralelo:
anillos de un solo escritor (P-04) y cápsulas firmadas con una clave por enlace
(P-05). Desde acá los contratos de `core/ipc_contracts/` y el formato de las
cápsulas se consideran congelados.

**v0.2 · dos carriles, y la unión.**

- *Ejecución real:* sotHyper detrás de Mercury (P-09). Toca `execution/` y
  `system/`.
- *Escritorio usable:* puntero, varias ventanas, mover; `wayland_bridge` con un
  cliente Wayland real (P-10, parte de P-07). Toca `userland/` y
  `drivers/virtio_input/`.
- *La unión (v0.2.0):* los dos carriles en un solo sistema. `mercury_gate`
  gobierna una tabla de slots (0: LucAs, 1: nanoVM de sotHyper), cada uno con
  su puerto, su clave y su atenuación; la nanoVM entra al escritorio con red y
  con ventanas (`wayland_bridge` corre en su VMM); `sotsh` y el lanzador
  manejan los dos.

Lo que v0.2 **no** hizo y sigue abierto: más LucAs (P-03, que por el principio
1 de más abajo ya no es prioridad), un reloj para el slot de la nanoVM, Shadow
Twin para una nanoVM, y GTK o SDL (faltan interfaces en el compositor). Está en
[OPEN_PROBLEMS.md](OPEN_PROBLEMS.md), P-09 y P-10.

Durante v0.2 `wayland_bridge` corrió primero sobre un slot gráfico de LucAs,
con nueve llamadas al sistema que el slot de red no tenía. Contradecía el
principio 1 y se conservó a sabiendas, marcado como andamio, hasta que el
puente pudo correr sobre sotHyper. Con la unión se borró entero; LucAs atiende
otra vez 17 llamadas (`tests/check_lucas_syscalls.py`).

**v0.3 · persistencia y auditoría.** Lo que entró (v0.3.0):

- *sotFS* como PD sobre virtio-blk (P-11): una bitácora de solo agregar con
  WAL y CRC64, donde `mercury_gate` persiste sus eventos y los `.mrepro`, y un
  almacén de blobs verificado por SHA-256. `sotsh` la lee (`fs …`).
- *Shadow Twin* (P-06): watchdog por muestra con reinicio automático del
  gemelo, y un `.mrepro` persistido por cada hallazgo.
- *Deception*: tablas de señuelos por slot y métricas por clase.
- *Deuda de v0.2*: un cupo de conexiones por slot en `net_stack` y en el gate.

Lo que el plan de v0.3 nombraba y **no** entró: comparar las respuestas del
slot real con las del gemelo, minimizar los hallazgos, y usar sotFS para
cargar la imagen de un slot (hoy sigue embebida). Tampoco entró nada que
autentique lo persistido. Está en [OPEN_PROBLEMS.md](OPEN_PROBLEMS.md), P-06 y
P-11. Tocó `core/sotfs/`, `mercury/gate/`, `mercury/shadow_twin/`,
`drivers/net_stack/` y `system/`.

**v0.4 · segundo protocolo.** DNP3 sobre TCP detrás de Mercury, para mostrar
que la frontera no está hecha a medida de Modbus. Lo que entró (v0.4.0):

- *Un contrato para DNP3*, de pedidos y de respuestas, de un fragmento por
  trama: sincronía, longitud, control de enlace, direcciones, cabecera de
  transporte, control de aplicación, código de función e IIN. **`comic` no
  cambió**: lo que el lenguaje no puede expresar (el CRC-16 de la cabecera y
  de cada bloque, y el corte en bloques) lo hace una etapa de unas cien
  líneas escrita a mano, delante del reconocedor generado
  (`mercury/dnp3/dnp3_link.c`). Qué valida cada parte está en
  [ARCHITECTURE.md](ARCHITECTURE.md), sección 3.9.
- *Un protocolo por slot.* `gate.c` no nombra ninguno: cada fila de su tabla
  apunta a un descriptor (`mercury/gate/proto.h`). Hay un tercer slot, el 2,
  que habla DNP3 por `:20000`; los otros dos siguen en Modbus/TCP.
- *Atenuación propia de DNP3*, de una tabla de funciones: en solo lectura
  pasan `READ` y `CONFIRM` y se corta todo lo demás. Y señuelos con sus CRC,
  validados por el contrato de salida.
- *Un legado real*: opendnp3 2.0.1 sin modificar, como proceso Linux sobre
  LucAs, que sigue atendiendo 17 llamadas.
- *Shadow Twin audita dos slots*, cada uno con su gemelo y su contrato, y
  encuentra en DNP3 dos Tipo I y el primer Tipo II real del proyecto. Sus
  `.mrepro` se persisten en sotFS y se releen después de reiniciar.

Lo que quedó afuera **a propósito**, como insumo de P-13 y sin resolver a
mano en `gate.c`: el reensamblado de varios fragmentos, la secuencia de
seleccionar y después operar, las respuestas no solicitadas, el modo
confirmado y las tramas de gestión de la capa de enlace, y la autenticación
segura. Lo que quedó afuera **sin haberlo buscado**: los objetos DNP3 son
opacos para el contrato (no hay con qué recorrer una lista de encabezados en
`comic`); los CRC quedaron fuera del contrato; un `.mrepro` no guarda tramas
de más de 260 bytes; y la búsqueda de diferenciales fue a mano. Está en
[OPEN_PROBLEMS.md](OPEN_PROBLEMS.md), P-02, P-06 y P-13, y en
[ARCHITECTURE.md](ARCHITECTURE.md), sección 6. Tocó `mercury/`,
`execution/lucas/`, `system/`, `userland/` (una ventana y unas filas más) y
`tests/`.

**v0.5 · RISC-V.** El corte vertical en `qemu_virt_riscv64` (P-08), con las
diferencias de plataforma aisladas en `system/` y `drivers/`. Es la
arquitectura donde la prueba de seL4 con MCS está más cerca
([ARCHITECTURE.md](ARCHITECTURE.md), sección 6). Lo que entró (v0.5.0):

- *Dos arquitecturas desde un árbol.* `make` y `make ARCH=riscv64`. Lo que
  depende de la máquina salió del `Makefile`, de `layout.h` y de las pruebas
  a un directorio por placa (`system/board/<placa>/`); lo que depende de la
  arquitectura en LucAs, a un archivo por arquitectura detrás de seis
  funciones. Está todo en una tabla ([ARCHITECTURE.md](ARCHITECTURE.md),
  sección 9).
- *El mismo sistema en RISC-V*: red, Mercury con sus dos contratos, los dos
  slots LucAs con sus invitados `riscv64` en las mismas 17 llamadas, Shadow
  Twin, sotFS con persistencia, el escritorio y `sotsh`. `mercury/`,
  `core/orch/`, `userland/` y los contratos no cambiaron.
- *Las mismas pruebas*, con la arquitectura como parámetro. Lo que una placa
  no tiene sale como omitido, con el motivo.
- *`check_sdf.py` compara cada SDF con su máquina* (device tree, memoria del
  kernel) y los dos SDF entre sí.

Lo que quedó afuera **porque no hay con qué**: sotHyper en RISC-V (libvmm
0.2.0 no tiene esa arquitectura y el kernel del SDK no trae la extensión H),
y con él el slot 1, el cliente Wayland real y lo que se prueba a través de
sus ventanas. Lo que quedó afuera **sin haberlo buscado**: hardware real; una
configuración del kernel que herede la prueba (la de esta placa no la hereda,
por cuatro razones); y mediciones que valgan fuera de una emulación (las que
hay son de QEMU y están dichas así). Está en
[OPEN_PROBLEMS.md](OPEN_PROBLEMS.md), P-08. Tocó `system/`, `drivers/`,
`execution/lucas/` (el borde de la arquitectura, y el arreglo de una carrera
propia al cerrar conexiones), `core/sotfs/` (una espera al arrancar, por otra
carrera propia que la placa nueva dejó a la vista), el `Makefile` y `tests/`.

**Después de v0.5.** Primeros resultados formales: el reconocedor generado
(P-02), el SDF (P-12), contratos con estado (P-13), y el problema de x7 en
LucAs (P-01). Antes eran la v0.5; se corrieron para dar lugar al segundo
protocolo y todavía no tienen número de versión.

Fuera hasta nuevo aviso: daVE, y el perfil deception completo (personas, red
sintética). Las dos cosas de las que dependía ese perfil ya están (sotHyper
detrás de Mercury desde v0.2, sotFS desde v0.3); lo que hay hoy de deception
son tablas de señuelos sin estado.

## Principios de alcance (v0.2 en adelante)

Son el criterio con el que se revisa cada rama antes de integrarla. Una rama que
contradice uno de estos puntos no entra, o entra con el desvío aislado y escrito.

### 1. No subirse a la cinta de correr de las ABIs

LucAs es para servicios chicos y estáticos, donde importa que el slot sea
mínimo. La compatibilidad con software Linux sin modificar la da sotHyper, con
`wayland_bridge` para lo gráfico. No se planifica llevar LucAs a cientos de
llamadas al sistema ni retomar daVE mientras ese camino resuelva el problema.

En la práctica: si una pieza nueva necesita muchas llamadas que LucAs no tiene
(sockets Unix, `mmap` de archivos, hilos), se integra sobre sotHyper en lugar de
agrandar LucAs.

### 2. Cuidar lo que hay que poder verificar

`comic-rs` y `mercury_gate` están en el TCB de G1 y G2. No se le agrega
complejidad al lenguaje `comic` sin una razón que lo justifique frente a P-02
(verificar el reconocedor), y no se escriben más máquinas de estado de
protocolo a mano dentro de `gate.c`. Toda necesidad nueva de estado de sesión se
anota como insumo de P-13 (contratos con estado) en vez de resolverse ad hoc.

En v0.4 este principio decidió dos cosas. Los CRC de DNP3 no entraron al
lenguaje: van en una etapa aparte, chica, pura y declarada como escrita a
mano, porque un predicado de suma de control y largos calculados habrían
tocado los dos front-ends, los tres backends y la máquina virtual. Y un
protocolo nuevo entra al gate como un descriptor sin estado; si no se puede
escribir sin estado, no entra.

### 3. Pensar en salir de QEMU

El destino es hardware real y `rv64gc`, donde la verificación de MCS está más
cerca (P-08). Por eso:

- Lo específico de una máquina (direcciones físicas, offsets de virtio,
  detalles del GICv2 o del PLIC) vive en `system/` y `drivers/`. Fuera de ahí
  se rechaza o se aísla detrás de una constante de `layout.h`. Desde v0.5 hay
  dos máquinas y esto se puede comprobar: cada una tiene su directorio en
  `system/board/`, y ni el `Makefile` ni las pruebas nombran una.
- Lo específico de una arquitectura que no se puede sacar de donde está (los
  registros y la instrucción de una llamada al sistema, en LucAs y en sus
  invitados) va en un archivo por arquitectura con una interfaz común chica,
  no en `#ifdef` repartidos.
- Todo lo que toca DMA queda aislado y documentado. Hoy no hay IOMMU: un driver
  le da direcciones físicas al dispositivo y nada lo acota. En una placa con
  IOMMU/SMMU eso cambia, y el código tiene que estar en un lugar donde se pueda
  cambiar.

### 4. Auditar el TCB y el SDF en cada integración

Cada rama que agrega PDs, regiones o canales dice cómo queda el TCB en
`ARCHITECTURE.md` y lo prueba en `tests/check_sdf.py`. En particular:

- **sotHyper con Split-TCP.** El lwIP interno del VMM queda dentro del slot: si
  se compromete, no puede saltearse `mercury_gate` ni hablar con
  `virtio_net_drv` o `net_stack`. Tiene que ser una invariante comprobada, no
  una frase.
- **Puntero y `wayland_bridge`.** Lo que se agregue a `sot/input.h` y `sot/wl.h`
  mantiene un solo escritor por región (I8). Ningún cliente amplía el TCB de
  G1/G2 ni puede falsificar un marco de confianza (G3).
- **Varios slots.** Un slot nuevo no comparte nada con los que ya hay: todo
  camino entre dos slots pasa por `mercury_gate`, `sotsh_orch` o el compositor
  (I10), y la fila que se le agrega al gate coincide con el SDF (I14). Si se
  lo audita, su gemelo solo habla con `mercury_shadow` (I19).
- **Persistencia.** El disco es de `sotfs` y de nadie más (I15), y `sotfs`
  habla con el driver, con `mercury_gate` y con `sotsh_orch` (I16). Quien
  quiera persistir algo nuevo lo hace llegar por uno de esos caminos, no con
  un canal propio: así se resolvió el `.mrepro` de Shadow Twin, que persiste
  el gate. Y un reloj nuevo no puede ser `timer_driver` (I18).

### 5. Servir a dos comunidades

- **Honestidad sobre los límites**, al nivel de `ARCHITECTURE.md` §6: nada de
  humo sobre verificación formal ni sobre la seguridad del DMA.
- **Infraestructura reutilizable hacia upstream.** Los drivers y arreglos que le
  sirven a la comunidad de seL4 (`drivers/virtio_input/`, lo que surja sobre
  sDDF) se mantienen limpios, sin dependencias del resto de sotOs, y bajo
  BSD-2-Clause para poder proponerlos.

## Cómo se trabaja en paralelo

1. Un carril por directorio y por rama; los contratos compartidos no se tocan
   dentro de un carril.
2. Los PDs nuevos se prueban primero en un perfil SDF propio (un archivo
   aparte en `system/`, como `clementina_nanovm.system`) y recién después
   entran a `system/clementina.system`.
3. Nada entra a `main` sin `make test` en verde: invariantes del SDF, pruebas
   de host, `tests/langsec.sh` y el corte vertical en QEMU.

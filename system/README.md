# system · la topología

| Archivo | Qué es |
|---|---|
| `clementina.system` | el sistema: escritorio, red, Mercury, Shadow Twin, el disco con sotFS y tres slots (0: LucAs con Modbus/TCP, 1: nanoVM de sotHyper, 2: LucAs con DNP3) |
| `clementina_nanovm.system` | el slot 1 solo, sin escritorio: red, gate, VMM y `sotsh` por puerto serie. Mismos binarios |
| `include/layout.h` | las direcciones y tamaños del SDF que también necesita el código C, y la tabla de puertos de los slots |

## Perfiles

Hay dos sentidos de "perfil" y conviene no mezclarlos.

- **Perfil de Mercury** (`hardening`, `deception`): es estado en ejecución de
  `mercury_gate`. Se cambia con `mercury profile …` o desde el lanzador. La
  topología es la misma.
- **Perfil de sistema**: otro SDF. Hoy hay uno solo aparte del principal.

## Por qué sigue habiendo un perfil sin escritorio

Desde v0.2 el slot de la nanoVM vive en `clementina.system`. El perfil
`clementina_nanovm.system` se conserva, reducido a lo que cuesta poco:

- **No tiene binarios propios de la frontera.** Usa el mismo `mercury_gate.elf`
  (su tabla de slots tiene el 0 y el 2 ausentes) y el mismo `sothyper_vmm.elf` (sin
  anillos hacia un compositor). Lo único que se compila aparte es `sotsh` con el
  manifiesto de este SDF y la terminal serie.
- **Sirve para lo que el escritorio no puede:** acá `sotsh` habla por el puerto
  serie, así que `tests/smoke_nanovm_mercury.py` puede leer los contadores del
  VMM, del gate y la consola del invitado. En el escritorio esa salida va a una
  ventana y una prueba solo ve la red y los píxeles.
- `tests/check_sdf.py` exige que el lado no confiable y el slot sean idénticos
  en los dos archivos (N7): no pueden divergir sin que falle.
- **No tiene disco.** Ni `virtio_blk_drv`, ni `sotfs`, ni Shadow Twin: el gate
  no tiene mapeado el anillo de evidencia, trata a `sotfs` como ausente y no
  persiste nada (N9).

## El disco y su DMA

`virtio_blk_drv` (sDDF, sin modificar) usa el transporte virtio-mmio 16
(`0x0a002000`, IRQ 64). Se eligió porque cae al principio de una página de
4 KiB que no comparte con ningún otro driver: los transportes van de a ocho por
página (0 y 1, entrada; 8, red; 31, GPU), y el 16 es el primero de la tercera.

| Región | Dirección física | Quién la mapea | Para qué |
|---|---|---|---|
| `mmio_virtio_blk` | `0x0a002000` | `virtio_blk_drv` | registros del dispositivo |
| `mr_blk_virtq` | `0x50020000` (64 KiB) | `virtio_blk_drv` | la virtqueue |
| `mr_blk_headers` | `0x50030000` (64 KiB) | `virtio_blk_drv` | encabezados de pedido |
| `mr_blk_data` | `0x50040000` (64 KiB) | **solo `sotfs`** | los datos que se leen y escriben |

Las tres `mr_blk_*` son DMA: el dispositivo las toca por su dirección física y
no hay IOMMU que lo acote. Están fuera de la RAM que administra el kernel (que
empieza en `0x6000_0000`), como las de red, y `check_sdf.py` comprueba que
ninguna región con dirección fija se superponga con otra. `sotfs` recibe la
dirección física de su buffer del SDF (`setvar … region_paddr`) y se la pasa
al driver en cada pedido, que es lo que haría un virtualizador de sDDF: acá no
hay virtualizador porque el disco tiene un solo cliente. En una placa con IOMMU
esto se reemplaza por su configuración; todo lo que habría que cambiar está en
este directorio y en `layout.h`.

`mr_blkq_*` son las colas del protocolo de sDDF entre el driver y `sotfs`: las
escriben los dos, como las `mr_netq_*`. Son las únicas regiones nuevas de v0.3
con más de un escritor y están listadas una por una en `check_sdf.py` (I17).

El disco de QEMU es una imagen cruda: `make run` usa `build/sotfs.img` y las
pruebas, una propia en un directorio temporal o en `build/test/`. Sin disco
conectado el driver no llega a iniciar y `sotfs` informa "sin dispositivo"; el
resto del sistema arranca igual.

## Los slots y sus puertos

`mercury_gate` gobierna una tabla estática de slots. Lo que define a cada uno
está en tres lugares que `tests/check_sdf.py` mantiene de acuerdo (I14):

| | slot 0 | slot 1 | slot 2 |
|---|---|---|---|
| PD | `lucas_slot_0` (+ `sotbox_0`) | `sothyper_vmm_0` (+ VM `sotbox_nanovm_0`) | `lucas_slot_2` (+ `sotbox_2`) |
| Puerto TCP (`layout.h`) | `:502` | `:5020` | `:20000` |
| Protocolo (`slots[]` de `gate.c`) | Modbus/TCP | Modbus/TCP | DNP3 |
| Anillos del gate | `mr_stream_gate_slot0_*`, `slot0_vaddr` | `mr_stream_gate_slot1_*`, `slot1_vaddr` | `mr_stream_gate_slot2_*`, `slot2_vaddr` |
| Canal del gate | 3 | 7 | 9 |
| Enlace de cápsulas | `gate_slot0` | `gate_slot1` | `gate_slot2` |
| Canal del compositor | 20 | 21 | 22 |
| Canal de `sotsh_orch` | 4 | 6 | 8 |
| Shadow Twin | sí (`twin_slot_0`, canales 3 y 4 de `mercury_shadow`, enlace `shadow_twin0`) | no | sí (`twin_slot_2`, canales 7 y 8, enlace `shadow_twin2`) |
| Cupo de conexiones (`L_SLOT_CONNS`) | 4 | 4 | 4 |
| Tabla de señuelos (`decoy_tables.c`) | `bombeo` | `medidor` | `subestacion` |

## Agregar un slot

1. Copiar el bloque de un slot existente con sus regiones (`mr_stream_gate_slotN_*`,
   `mr_ctl_shell_slotN_*`, `mr_wl_slotN_*` y la memoria de su invitado).
2. Darle un canal a `mercury_gate`, uno al compositor (id 22..29) y uno a `sotsh_orch`.
3. Agregar su fila a `slots[]` en `mercury/gate/gate.c` (con su puerto en
   `layout.h`, su protocolo, su enlace en `LINKS` del `Makefile` y su tabla de
   señuelos en `mercury/gate/decoy_tables.c`), el par en `core/orch/orch.c` y
   el cliente en `userland/compositor/main.c`. Si es un slot LucAs, una
   variante de `lucas.c` en el `Makefile` con su identidad, su contrato y su
   imagen de invitado (como `lucas_slot2.elf`).
4. `net_stack` escucha en los puertos de `L_SLOT_PORTS`; lwIP tiene que tener
   lugar para un socket de escucha más (`MEMP_NUM_TCP_PCB_LISTEN`). El cupo de
   conexiones del slot nuevo (`L_SLOT_CONNS` lugares propios en `net_stack` y
   en el gate) y el fondo de lwIP salen solos de `L_SLOT_COUNT`.
5. Sumar el slot nuevo a los invariantes de `tests/check_sdf.py` y correrlo.
6. Si lo va a auditar Shadow Twin: un gemelo (`twin_slot_N` y su sotBox, con
   su par de anillos de flujo y de control hacia `mercury_shadow` y nada más),
   su fila en `twins[]` de `mercury/shadow_twin/shadow.c`, su enlace
   `shadow_twinN`, `audited = true` en la fila del gate y su entrada en
   `TWINS` de `check_sdf.py` (I19). Una ventana más achica las de la columna
   derecha del escritorio: las coordenadas de `tests/smoke_qemu.py` dependen
   de eso.

Los blobs de configuración de los componentes de sDDF los genera
`tools/mkcfg` desde `layout.h`; upstream usa `sdfgen` y un SDF generado. Acá el
SDF se escribe a mano porque es el documento que se lee.

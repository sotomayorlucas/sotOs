# Reporte de migración · sotOs 1.0 "Clementina"

Qué se leyó, qué se migró, qué se descartó y qué falta. Las cifras de líneas son
`wc -l` crudo sobre los árboles de origen, tomadas el 2026-12-30.

Orígenes:

| Origen | Dónde está hoy | Estado al leerlo |
|---|---|---|
| sotOs anterior | tag `archive/pre-clementina` de este repositorio (commit `4e238e17`) | árbol completo: sotKernel, orch, LucAs x86_64, daVE, sotFS, `formal/` |
| MercuriOS v0.5 | **fuera de este repositorio.** Proyecto aparte, sin repositorio público al 2026-12-30 | sin git; su README dice v0.5, corrida sobre `3cd64f8` |

**Cómo leer las rutas de este documento.** Toda ruta que aparece como "origen" en
sotOs (`src/orch`, `sotkernel/…`, `docs/hardening.md`…) es una ruta dentro del
tag `archive/pre-clementina`, no del árbol actual. Para verla:

```sh
git show archive/pre-clementina:docs/hardening.md
git ls-tree archive/pre-clementina src/lucas/
```

Las rutas de MercuriOS (`kernel/user/…`, `comic-rs/…`) son de ese proyecto
externo y se dan como referencia histórica: lo que se trajo de él está en
`mercury/langsec/` y `execution/lucas/guest/include/`, y la sección 4.1 dice
exactamente qué.

La misión nombraba una carpeta `MercuriOs`; la copia de trabajo se llamaba
`mercurios-v0.5`.

## 1. Hallazgos del relevamiento que condicionan el diseño

1. **LucAs nunca corrió sobre seL4 sin modificar.** tag `archive/pre-clementina`: `docs/hardening.md:80-100`
   lista 8 parches locales al kernel. El 0002 (`seL4_TCBFlag_linuxABI`) convertía
   toda syscall de un hilo invitado en una falta. Sin ese parche, una syscall
   Linux cuyo registro coincide con un número de syscall de seL4 se ejecuta como
   llamada al kernel. En Clementina el kernel no se parchea, así que el trap de
   LucAs es diseño nuevo (ver `execution/lucas/README.md` y OPEN_PROBLEMS P-01).
2. **orch era un monolito.** `src/orch/CMakeLists.txt` enlaza LucAs, daVE, sotFS,
   sotNet, sotguard, sottrace, persona y lwIP en un solo ELF. Los nombres de
   componente no eran procesos aislados. En Clementina cada uno es un PD o no existe.
3. **El ADR 0002 de sotOs rechazaba Microkit** ("genera código, abstrae el modelo
   de caps"). Clementina lo reemplaza; no hay ADR que registre el paso de seL4 a
   sotKernel.
4. **El compositor Wayland de sotOs era de una sola ventana**, sin foco,
   apilado, decoraciones ni teclado, y confiaba en palabras controladas por el
   invitado en `create_pool`/`resize` (`main.c:594-605`, `:686-700`). Se reescribe.
5. **Todo el virtio de sotOs era PCI moderno con polling, sin IRQ.** No había
   transporte MMIO. Los drivers pasan a sDDF.
6. **"Capability-first" no existía como concepto en sotshell.** La autoridad era
   "tener el endpoint de orch". En Clementina se le da contenido concreto
   (ver `userland/sotsh/README.md`).
7. **`sotfs/op_log.c` no es un log de operaciones** (colapsa líneas repetidas de
   consola). La trazabilidad real es el WAL.
8. **"Tier 3" tenía dos significados** (REVOKED en procd, egress autorizado en
   LucAs). No se migra la numeración de tiers; los perfiles de Clementina son
   `hardening` y `deception`.
9. **MercuriOS no tenía LICENSE.** Resuelto al publicar: ver sección 6.

## 2. Inventario de sotOs

| Componente | Ruta de origen | Líneas | Acoplamiento a sotKernel | x86_64 | Destino en Clementina |
|---|---|---|---|---|---|
| Kernel, libsot, rt, spec | `sotkernel/{core,include,rt,libsot,spec}` | ~18.000 | es el kernel | sí | **Descartado.** Sustituido por seL4 upstream |
| Módulo VM ring 0 (VMX/SVM) | `sotkernel/core/arch/x86_64/{vm,vmx,svm}*` | 3.010 | es el kernel | sí | **Descartado.** seL4 trae su propio soporte de vCPU |
| VMM y modelo de dispositivos PC | `sotkernel/root/vmm*` | 7.288 | duro | sí | **Descartado.** `execution/sothyper/` se escribe sobre libvmm |
| root (arranque, delegación) | `src/root` | 2.800 | duro | parcial | **Descartado.** Lo hace el SDF de Microkit |
| orch (cajas, faltas, drivers) | `src/orch` | 31.344 | duro | parcial | **Reescrito** como `core/orch/` (PD `sotsh_orch`) |
| LucAs: traps, memoria, procesos | `src/lucas` (núcleo) | ~15.000 | duro | sí | **Reescrito**, subconjunto mínimo aarch64 en `execution/lucas/` |
| LucAs: VFS y handlers de red | `src/lucas/handlers_*`, `backends_*` | ~27.000 | blando | parcial | **Diferido** |
| LucAs: lógica pura | `path_matcher`, `vma_table`, tablas | ~3.000 | ninguno | casi no | **Diferido** (extraíble limpio) |
| daVE (ABI NT) | `dave/`, `src/orch/dave_*` | ~94.700 | blando | sí | **Diferido.** PE x64 no corre nativo en aarch64 |
| sotFS núcleo (grafo, WAL) | `src/sotfs/{graph,rewrite,io,wal,blkdev,crc64}` | ~3.500 | ninguno | no | **Rediseñado en v0.3**, solo la bitácora: ver sección 4.2 y 7.6. El grafo no se migró |
| sotFS drivers virtio PCI | `src/sotfs/storage_virtio_*`, `virtio_pci_modern.c` | 1.684 | duro | sí | **Descartado.** sDDF |
| sotnet | `src/sotnet` | 4.797 | blando | poco | **Descartado para TCP** (lwIP vía sDDF); señuelos DNS diferidos |
| net-synth | `src/net-synth` | 7.780 | blando | RNG/reloj | **Diferido** (perfil deception completo) |
| sotguard, sottrace, anomaly | `src/{sotguard,sottrace,anomaly}` | ~2.400 | ninguno/blando | reloj | **Diferido**; su rol lo cubre el log de eventos de Mercury |
| procd, sto, mgmtd, sotinit, sotcron | `src/...` | ~6.800 | blando | parcial | **Diferido** |
| sotshell | `src/sotshell` | 9.258 | blando | no | ver sección 4 |
| Compositor y canary Wayland | `src/wayland-*` | 1.193 | duro | no | **Reescrito** en `userland/compositor/` (desde v1.1, `userland/zserver/`) |
| Consola ANSI y fuente | `src/orch/console_fb.c`, `console_font8x8.h` | 431 | ninguno | no | ver sección 4 |
| persona | `persona/` | 739 | ninguno | contenido | **Diferido** |
| host (sothostd, SIEM) | `host/` | ~13.000 | ninguno | QEMU/COM | **Diferido** |
| formal (TLA+, Isabelle) | `formal/` | ~1.900 | ninguno | no | **No migrado.** Modelan STO y el CSpace de sotKernel |

Sobre `formal/`: según su propio README los resultados son reducidos (dos
teoremas de STO sin `sorry`, un `sorry` en `sotFS_delta`, sesión Isabelle sin
reconstruir). No son pruebas del C y no se citan como verificación de Clementina.

## 3. Inventario de MercuriOS v0.5

| Pieza | Ruta de origen | Líneas | Destino en Clementina |
|---|---|---|---|
| comic-rs (compilador de contratos, Rust std) | `comic-rs/src` | ~2.770 | ver sección 4 |
| comic.py (segundo front-end, oráculo dual) | `comic/` | 1.842 | ver sección 4 |
| Gramáticas | `grammars/*.comic` | 282 | ver sección 4 |
| comic-vm (`verify`, intérprete, SHA-256; no_std) | `cvm/` | ~1.070 | ver sección 4 |
| Especificación | `spec/COMIC-v0.md` | 574 | ver sección 4 |
| Microkernel rv64gc (S-Mode) | `kernel/src` | ~1.850 | **Descartado.** Su rol lo cumple seL4; ver sección 5 |
| Tareas de U-Mode (emisor, receptor, oráculo, sandbox) | `kernel/user` | ~1.400 | ver sección 4 |
| shadow.py (oráculo fuera de línea) | `shadow/` | 191 | ver sección 4 |
| monitor/ (cruce con Suricata) | `monitor/` | — | **No migrado** (arnés de host, depende de Suricata) |
| tests/ (dual, diferencial, mutantes, CBMC) | `tests/` | — | ver sección 4 |
| resultados/ | `resultados/` | — | **No migrado.** Son evidencia de MercuriOS v0.5 en rv64/QEMU 8.2, no de Clementina |

## 4. Qué se migró

Tres categorías, para que no se confundan: **copiado** (el archivo es el de
origen), **rediseñado** (misma idea, código nuevo) y **nuevo**.

### 4.1 Copiado

| Destino | Origen | Cambios |
|---|---|---|
| `mercury/langsec/comic-rs/`, `comic/`, `cvm/`, `spec/`, `tests/` | MercuriOS, mismos nombres | ninguno (`comic/` conserva el nombre para que las pruebas corran sin tocarlas) |
| `mercury/langsec/grammars/*.comic` | MercuriOS `grammars/` | ninguno; se agregó `modbus_tcp_response.comic`, que es nuevo |
| `mercury/langsec/build.sh` | MercuriOS `build.sh` | clang y sanitizadores opcionales con aviso; sin `legacy/` |
| `execution/lucas/guest/include/` | MercuriOS `kernel/user/c/include/` | ninguno |
| `execution/lucas/guest/libmodbus-3.1.10.sha256` | MercuriOS `kernel/user/c/` | ninguno; los 9 hashes coinciden con el tarball pinneado |
| `userland/sotsh/history.[ch]` | sotOs `src/sotshell/` | una línea de procedencia |
| `userland/libsotui/font8x8.h` | sotOs `src/orch/console_font8x8.h` | `static const` |

Las pruebas heredadas de comic pasan con el toolchain pinneado
(`tests/langsec.sh`, fail=0), y `grammar_hash` del contrato Modbus es el mismo
que en MercuriOS (`f76b0bae…`). No se corrieron: CBMC, los mutantes, el cruce
con Suricata ni las pruebas del microkernel de MercuriOS. En esta máquina
faltan clang y libasan, así que tampoco corrieron el segundo compilador de C ni
los sanitizadores.

### 4.2 Rediseñado

| En Clementina | Idea que viene de | Qué se conserva y qué no |
|---|---|---|
| `mercury/gate/gate.c` | el camino de IPC validado del kernel de MercuriOS | el punto de validación y el tap PRE_GUARD; ahora es un PD y usa el backend C |
| `mercury/shadow_twin/shadow.c` | `kernel/user/oracle05.rs`, `sandbox05.c` | la clasificación Tipo I-IV y el dominio desechable; desde v0.3, con watchdog y `.mrepro` (que arma el gate); sin minimización |
| `core/sotfs/` (v0.3) | sotFS de sotOs (`src/sotfs/wal.c`, `crc64.c`) | la idea de un WAL con secuencia y CRC64; el código es nuevo y es solo una bitácora: sin grafo, sin inodos, sin asignación de bloques |
| `mercury/capsules/` | la gramática MCP1 | el formato; firma Ed25519 propia desde v0.1.1 |
| `execution/lucas/` | LucAs de sotOs | la idea de atender faltas de syscall en espacio de usuario; 17 llamadas contra ~250, y aarch64. El número se comprueba sobre el binario |
| `execution/lucas/guest/linux_libc.c` | `kernel/user/c/libc.c` de MercuriOS | la interfaz que espera libmodbus; ahora hace syscalls de Linux reales |
| `execution/sothyper/vmm.c` | sotHyper de sotOs | el rol; todo el código es otro (libvmm) |
| `userland/zserver/` (hasta v1.0, `userland/compositor/`) | `src/wayland-compositor/` | el formato de cable; el resto es nuevo |
| `userland/libsotui/vt.[ch]` | `src/orch/console_fb.c` | el diseño (grilla, salto diferido, pantalla alternativa); con estado en una estructura |
| `userland/sotsh/main.c`, `core/orch/` | sotshell y orch | el rol de consola de operador; comandos y transporte nuevos |

### 4.3 Nuevo

`core/ipc_contracts/`, `drivers/virtio_input/`, `drivers/net_stack/`,
`userland/sotos-term/`, `userland/sot-launcher/`, `userland/mercury-ui/`,
`userland/libsotui/wlc.[ch]`, `mercury/langsec/grammars/modbus_tcp_response.comic`,
`tools/`, `tests/` (salvo lo heredado en `mercury/langsec/tests/`), `system/`.
Y de v0.2: `userland/wayland_bridge/`, `drivers/serial_term/`, y en
`execution/sothyper/` todo salvo el rol (Split-TCP, el túnel Wayland
`wl_tunnel.[ch]` y `guest_wl.[ch]`, y el proxy `guest/wl_proxy.c`).
Y de v0.3: `core/sotfs/sotfs_pd.c`, `mercury/gate/decoy.[ch]`,
`decoy_tables.c` y `mrepro.[ch]`, `mercury/shadow_twin/tick.c`, las cabeceras
`sot/evidence.h`, `sot/verdict.h`, `sot/fs_ctl.h` y `sot/shadow_ctl.h`, y
`tests/persist_two_boots.py`, `tests/sotfs_image.py` y
`tests/host/sotfs_test.c`.
Y de v0.4: `mercury/dnp3/`, las gramáticas `dnp3_request.comic` y
`dnp3_response.comic`, `mercury/gate/proto.h`, `proto_modbus.c` (lo que estaba
dentro de `gate.c`), `proto_dnp3.c` y `dnp3_decoy.[ch]`,
`mercury/shadow_twin/audit.h`, `audit_modbus.c` (lo que estaba dentro de
`shadow.c`) y `audit_dnp3.c`, `execution/lucas/guest/dnp3/` y
`guest/link_cxx.ld`, y `tests/dnp3_frames.py`, `dnp3_vectors.py`,
`dnp3_test_frames.py`, `dnp3_guest_on_linux.py` y `tests/host/dnp3_link_test.c`.

### 4.4 Desvíos respecto del SDF de referencia de la misión

`system/clementina.system` parte de la topología que traía la misión. Para que
arrancara hubo que cambiar esto:

| Referencia | Clementina | Por qué |
|---|---|---|
| `mercury_gate` comparte anillos con `virtio_net_drv` | cinco PDs en el medio: virtualizadores y copiador de sDDF, y `net_stack` (lwIP) | el driver de sDDF habla con sus virtualizadores, y alguien tiene que terminar TCP; se lo dejó del lado no confiable |
| GPU en `0x0a002000`, IRQ 64 | `0x0a003000` (bus.31), IRQ 79 | el driver de sDDF fija el offset `0xe00` dentro de su página |
| `virtio_gpu_drv` mapea el scanout `r` | no lo mapea: solo recibe su dirección física | no necesita leerlo |
| sin regiones DMA para GPU e input | agregadas | las virtqueues necesitan memoria con dirección física conocida |
| un slot nanoVM (`sothyper_vmm_0`) | dos slots en el escritorio desde v0.2: uno LucAs (`lucas_slot_0`) y la nanoVM (`sothyper_vmm_0`), cada uno con su puerto | en v0.1 hubo solo el de LucAs, como permitía la misión; la nanoVM entró al cerrar v0.2 |
| sin PDs para lanzador ni monitor | `sot_launcher`, `mercury_ui` | pedidos en el anexo del escritorio |
| `mercury_shadow` solo con el tap | más un gemelo (`twin_slot_0` + `twinbox_0`) | el dominio desechable de Shadow Twin |
| drivers "sin techo" | `budget`/`period` en los de red | por omisión Microkit da 1000/1000 µs, que es presupuesto completo |
| regiones con `phys_addr` en RAM | DMA en `0x5000_0000..` | el kernel del SDK solo administra desde `0x6000_0000`; esas direcciones existen en QEMU y quedan como memoria de dispositivo |

Las cuatro propiedades que la misión le atribuía a ese grafo se mantienen, con
un matiz en la tercera: los presupuestos MCS acotan la CPU del sotBox, pero no
se midió latencia.

## 5. Qué se descartó y por qué

- **Todo `sotkernel/`**, incluido su módulo VMX/SVM de ring 0 y su VMM. Invariante 1
  y 2 de la misión. No se copió ningún archivo de ese directorio.
- **El microkernel rv64gc de MercuriOS** (`kernel/src`). Validar cada mensaje en
  el camino de IPC del kernel exigiría modificar seL4. En Clementina la validación
  ocurre en un PD de frontera (`mercury_gate`) por el que el grafo de capacidades
  obliga a pasar.
- **Los parches a seL4 de la etapa previa de sotOs** (borrados en `d9246ece`).
- **`shm_pool.c` y `wl_ctl.h`** (transferencia de capacidades de frame por
  página): en Microkit las regiones son estáticas.

## 6. Licencias

- sotOs: MIT, "Copyright (c) 2026 BASE4 Security". Casi ningún archivo trae SPDX.
- `console_font8x8.h`: dominio público (Daniel Hepper, sobre fuentes VGA de IBM).
- MercuriOS: no traía archivo de licencia. Su titular lo publica en este
  repositorio bajo MIT, Copyright (c) 2026 BASE4 Security (decidido el 2026-12-30).
- seL4 (GPL-2.0-only el kernel), Microkit, sDDF y libvmm (BSD-2-Clause) y lwIP
  (BSD-3-Clause) no se copian: se obtienen con `third_party/fetch.sh`.
- Los compiladores cruzados son herramientas de build y tampoco se copian: el
  de Arm (AArch64) y, desde v0.5, xPack GNU RISC-V Embedded GCC 14.2.0-3
  (GCC y binutils, GPL-3.0-or-later; el empaquetado, MIT), con el sha256 que
  publica el proyecto en `third_party/pins.lock`. Ningún binario del sistema
  enlaza `libgcc`, `newlib` ni `libstdc++`, en ninguna de las dos
  arquitecturas: no hay código GPL del compilador dentro de una imagen. El
  target de Rust para RISC-V (`riscv64gc-unknown-none-elf`) es parte del
  mismo toolchain 1.97.0 (MIT o Apache-2.0).
- Los dos códigos legados que se confinan tampoco se copian ni se modifican:
  libmodbus 3.1.10 (LGPL-2.1-or-later) y, desde v0.4, opendnp3 2.0.1
  (Apache-2.0, commit `db120680` en `third_party/pins.lock`). Cada uno se
  enlaza estáticamente en su programa invitado (`build/guest/modbus_server.elf`,
  `build/guest/dnp3_outstation.elf`) y en ningún PD del sistema. El invitado
  DNP3 junta opendnp3 con código propio bajo MIT; quien redistribuya ese
  binario tiene que conservar el aviso de licencia y el archivo `NOTICE` de
  opendnp3.

## 7. Qué falta

### 7.1 No migrado, con directorio pero sin código

Hoy, nada. sotFS dejó esta lista en v0.3 (ver 7.6) y dAVE en v0.9: se escribió
de nuevo, mucho más chico que el daVE del sotOs anterior, que no se migró
(`execution/dave/README.md`).

Las dos tablas de abajo se pusieron al día en v1.4. El detalle de cada versión
está en su entrada, de 7.4 a 7.17.

### 7.2 Incompleto

| Pieza | Qué falta |
|---|---|
| sotHyper | introspección, varios puertos y contratos, egreso gobernado, un reloj propio, endurecer la emulación de dispositivos, Shadow Twin para una nanoVM, varios vCPU, y un reinicio que sea confiable con conexiones entrando (hoy no lo es). Desde v0.2 es el slot 1 del escritorio (red por Split-TCP, consola virtio, control desde `sotsh`, ventanas por `wayland_bridge`); límites en `execution/sothyper/README.md` |
| LucAs | todo salvo 17 llamadas de un proceso de un hilo, en aarch64 y, desde v0.5, en riscv64; el problema de x7 (P-01) no está resuelto en aarch64 y en riscv64 tiene otra forma. El slot gráfico de v0.2 (9 llamadas más) se retiró |
| `mercury_gate` | gobierna siete slots (cuatro en RISC-V) y cuatro protocolos: Modbus/TCP, DNP3 desde v0.4, RESP desde v0.8 y HTTP/1.1 desde v1.3 (un subconjunto estricto, de mensajes de hasta 292 bytes), cada slot con su contrato, su clave, su cupo de conexiones y su tabla de señuelos; desde v0.8 con estado de sesión acotado. Faltan: plazos (no tiene reloj), cargar los contratos desde el disco, y un perfil por slot (hoy es uno para toda la frontera) |
| `wayland_bridge` | corre sobre sotHyper desde v0.2; desde v0.9 con dos programas de Alpine sin modificar (`havoc` y `swayimg`), hasta tres clientes por nanoVM. Falta lo que pide un toolkit (GTK, Qt, SDL) y un transporte de píxeles que rinda (`userland/wayland_bridge/README.md`) |
| Shadow Twin | audita los slots 0, 2, 3 y, desde v1.4, el 6 (un gemelo dAVE), con un gemelo cada uno; no el 1, el 4 ni el 5. Desde v0.3 tiene watchdog y `.mrepro` persistidos. Faltan: minimización, comparar respuestas, proyección de la dirección en lecturas, y un cuelgue real del gemelo con qué probar el watchdog (hoy se provoca con un gancho) |
| Cápsulas | firmadas con Ed25519 desde v0.1.1, una clave y una secuencia por enlace (uno por slot). Faltan rotación y custodia de claves; las de desarrollo son públicas |
| Compositor | puntero, varias ventanas por cliente, foco por clic, apilado y mover: hechos en v0.2. Desde v1.1 es Z Server: `z_core` compone y `z_wm` decide, y se puede reiniciar con el escritorio en uso. Desde v1.4 (Z Server v2): tres repartos del mosaico y ventanas que cambian de tamaño, con el teclado o arrastrando un borde. Faltan minimizar y maximizar, popups, subsuperficies, `wl_output` y mouse relativo |
| Anillos | de un solo escritor desde v0.1.1. Falta modelarlos bajo memoria débil |
| Teclado | solo distribución US, sin Caps Lock |
| Perfil deception | desde v0.3, tablas de señuelos por slot (lecturas con valores estables, eco de escrituras, excepción según el motivo del rechazo), sin estado entre pedidos. Desde v1.1, captura de pantalla señuelo; desde v1.2, dos slots marcados como señuelo con huella de red, demora y excepciones del equipo que aparentan (7.15). Nada de personas con estado, red sintética ni señuelos de sotOs, y una sola dirección IP. Desde v1.3 cada señuelo tiene su dirección IP, hay páginas señuelo de HTTP y se guarda entero lo que manda quien recibe un señuelo (7.16) |
| Almacenamiento | desde v0.3, sotFS: una bitácora con CRC64. Desde v0.6 la bitácora guarda solo los eventos y los `.mrepro` y los blobs viven en sotDB, dentro de `sotfs`: transaccional y con un SHA-256 por página. Desde v0.9 los programas de los slots 3 y 4 se cargan desde ahí, firmados, y la evidencia sale firmada y numerada. Faltan: un ancla contra un disco vuelto atrás (el contador sirve solo si alguien afuera vio un paquete anterior), un `barrier` que el medio cumpla, recuperar espacio (7.6 y 7.9) |
| Portabilidad | desde v0.5, dos placas de QEMU: `qemu_virt_aarch64` y `qemu_virt_riscv64` (rv64gc), esta sin sotHyper. Ningún hardware real (7.8) |
| CI | `.github/workflows/ci.yml` corre en GitHub desde que se subieron las ramas v0.6 a v1.2. El mismo commit a veces pasa y a veces no: las pruebas de QEMU esperan tiempos fijos y los corredores son lentos. Desde v1.3 el CI alarga esas esperas (`SOTOS_SLOW`); falta ver si alcanza |
| sotTrace | desde v1.3: un registro único, encadenado, en sotDB, con exportación firmada. Faltan rotación o cupo (la zona se puede llenar), una hora, que el verificador lleve memoria para avisar de un disco vuelto atrás, y verificación acotada de su lógica |
| Estilo | `docs/CODE_STYLE.md` se adoptó a mitad del trabajo. Lo cumplen `mercury/gate/`, `mercury/shadow_twin/`, `execution/lucas/`, `execution/sothyper/`, `userland/mercury-ui/`, `userland/sot-launcher/`, `userland/zserver/`, `userland/wayland_bridge/`, `userland/libsotui/wlc.c`, `drivers/virtio_input/` y `tests/`. Todavía tienen líneas con varias sentencias y funciones largas: `userland/zserver/gpu_backend.c`, `userland/libsotui/vt.c`, `userland/sotsh/main.c` (salvo lo agregado en v0.2), `core/orch/orch.c`, `core/ipc_contracts/include/sot/*.h` (salvo las cabeceras nuevas de v0.3). En v0.3 se reescribió con el estilo la tabla de conexiones de `drivers/net_stack/net_stack.c`; `core/sotfs/` y lo nuevo de `mercury/gate/` lo cumplen |

### 7.3 Marcas `TODO(clementina)` en el árbol

Lista regenerada al integrar v0.6 (`git grep -n 'TODO(clementina)'`, sin
`docs/` ni `tests/`). Las de `core/sotdb/README.md` son las de sotDB: qué dice
cada una está en 7.9.

- `core/orch/README.md:22`
- `core/sotdb/README.md:316`
- `core/sotdb/README.md:319`
- `core/sotdb/README.md:322`
- `core/sotdb/README.md:323`
- `core/sotdb/README.md:324`
- `core/sotdb/README.md:326`
- `core/sotdb/README.md:328`
- `core/sotdb/README.md:329`
- `core/sotdb/README.md:330`
- `core/sotdb/README.md:332`
- `core/sotdb/README.md:333`
- `core/sotdb/README.md:334`
- `core/sotdb/README.md:336`
- `core/sotdb/README.md:338`
- `core/sotfs/sotfs_pd.c:58`
- `execution/dave/README.md:24`
- `execution/lucas/guest_image.S:3`
- `execution/lucas/guest_loader.c:57`
- `execution/lucas/guest_loader.h:12`
- `execution/lucas/lucas.c:41`
- `execution/lucas/lucas.c:437`
- `execution/lucas/lucas.c:797`
- `execution/sothyper/README.md:263`
- `execution/sothyper/README.md:279`
- `execution/sothyper/README.md:303`
- `execution/sothyper/README.md:342`
- `execution/sothyper/vmm.c:49`
- `execution/sothyper/wl_tunnel.h:50`
- `.github/workflows/ci.yml:6`
- `mercury/shadow_twin/shadow.c:64`
- `mercury/shadow_twin/shadow.c:66`
- `system/board/qemu_virt_riscv64/board.mk:33`
- `userland/zserver/wl_server.c:439`
- `userland/libsotui/keymap.h:4`
- `userland/wayland_bridge/README.md:124`
- `userland/wayland_bridge/bridge.h:40`

### 7.4 La unión de v0.2.0: qué cambió, qué se retiró y qué quedó a medias

El cierre de v0.2 juntó los dos carriles en `system/clementina.system`.

**Qué cambió.**

| Antes | Ahora |
|---|---|
| `mercury_gate` sellaba para un slot elegido en el build (`GATE_LINK_SK_HEADER`, `GATE_SLOT_NODE_NAME`, `GATE_WITHOUT_OBSERVERS`); había dos binarios | una tabla de slots en un solo binario; un slot cuyos anillos el SDF no mapea queda ausente |
| un puerto (`:502`) | un puerto por slot: `:502` al slot 0, `:5020` al slot 1 (`layout.h`) |
| una atenuación | una por slot (`mercury attenuate slot<n> …`) |
| la nanoVM en un perfil aparte, sin pantalla | slot 1 del escritorio, con red y ventanas. El perfil sin escritorio sigue, con los mismos binarios |
| `wayland_bridge` alojado en un slot gráfico de LucAs | alojado en el VMM de sotHyper; el cliente corre en el Linux del invitado |
| el enlace de cápsulas del VMM se llamaba `gate_vmm0` y su identidad `sotos/slot/vmm0` | `gate_slot1` y `sotos/slot/1` (una semilla local `keys/gate_vmm0.seed` hay que renombrarla) |
| `sotsh`: `vmm 0 …` para la nanoVM y `slot 1 …` para el slot gráfico | `slot <n> …` para los dos; `slots`; `slot 1 console|send` |

**Qué se retiró.** `execution/lucas/lucas_gfx.c`, `guest_shm.[ch]`,
`lucas_priv.h`, `lucas_gfx_slot.elf`, el PD `lucas_slot_1` con `sotbox_1`,
`tests/check_lucas_split.py` (lo reemplaza `tests/check_lucas_syscalls.py`),
`tests/host/guest_shm_test.c` y `mercury_gate_nanovm.elf`.

**Contratos congelados que se extendieron.** Uno:
`core/ipc_contracts/include/sot/mercury_status.h` ganó al final `nslots` y
`slot_attenuation[SOT_MERC_STATUS_SLOTS]`, más las constantes
`SOT_MERC_STATUS_SLOTS` y `SOT_MERC_SLOT_ABSENT`. Los campos anteriores no se
movieron (`attenuation` sigue siendo la del slot 0). `sot/ring.h` no se tocó.

**Qué quedó a medias o sin hacer**, además de lo de la tabla de arriba:

- Shadow Twin no audita el slot 1: el gate no copia al tap nada de ese slot.
- El VMM sigue sin reloj propio.
- El transporte de píxeles es una consola virtio: correcto y lento. No se
  midió. `TODO(clementina)` en `execution/sothyper/wl_tunnel.h`.
- Una sola tabla de conexiones para los dos puertos. `TODO(clementina)` en
  `mercury/gate/gate.c`.
- GTK y SDL no corren.
- No hay una prueba de `mercury_gate` como PD con dos slots hostiles a la vez
  en QEMU: la separación entre slots se prueba en el host
  (`tests/host/gate_test.c`) y sobre el SDF.
- En el escritorio una prueba no puede leer lo que `sotsh` informa (va a una
  ventana): los contadores del VMM solo los lee la prueba del perfil sin
  escritorio.

### 7.6 v0.3.0: persistencia, deception y Shadow Twin endurecido

**Qué cambió.**

| Antes (v0.2.0) | Ahora |
|---|---|
| las bitácoras vivían en RAM y se perdían al apagar | `mercury_gate` copia cada evento a `sotfs`, que lo agrega a una bitácora con CRC64 en un disco virtio-blk; `fs log` lo relee, también después de reiniciar |
| Shadow Twin anunciaba un hallazgo y nada más | por cada hallazgo se persiste un `.mrepro`: entrada cruda, veredicto del contrato, veredicto y respuesta del gemelo, slot, secuencia, hash del contrato |
| un gemelo que no terminaba dejaba a Shadow Twin esperando para siempre | watchdog por muestra: vencimiento contado, alerta `TIMEOUT`, reinicio automático del gemelo |
| deception contestaba siempre la misma excepción | una tabla de señuelos por slot: valores estables para lecturas, eco de escrituras, excepción según el motivo del rechazo; métricas por clase y por slot |
| una tabla de cuatro conexiones para los dos puertos | un cupo por slot en `net_stack` y en el gate |
| 20 PDs | 23: `virtio_blk_drv` (sDDF), `sotfs`, `shadow_tick` |
| `check_sdf.py`: 14 invariantes y 20 defectos plantados; 8 y 8 en el perfil sin escritorio | 18 y 36; 9 y 10 |

**Contratos congelados que se extendieron.** Todo al final o en cabeceras
nuevas; ningún campo existente se movió y `sot/ring.h` no se tocó.

- Nuevas: `sot/evidence.h` (gate → sotfs), `sot/verdict.h` (shadow → gate),
  `sot/fs_ctl.h` (operaciones de control de sotfs), `sot/shadow_ctl.h` (el
  gancho de prueba del watchdog).
- `sot/mercury_status.h`: `decoy_exceptions`, `decoy_reads`, `decoy_writes` y
  `slot_decoyed[]` al final, con un `_Static_assert` de que lo de v0.2 ocupa
  los mismos 88 bytes. `decoyed` pasa a ser la suma de las tres clases.
- `sot/mercury_events.h`: `SOT_MEV_DECOY_READ` (11), `SOT_MEV_DECOY_WRITE` (12)
  y `SOT_MEV_SHADOW_TIMEOUT` (21), con sus nombres.
- `sot/stream.h`: solo una nota. `SOT_STREAM_MAX_CONNS` sigue siendo 4 y pasa a
  ser el tope de UN slot; entre `net_stack` y el gate el rango de ids es
  `L_NET_CONNS`, de `layout.h`.

**Decisiones que se apartan de lo más directo, y por qué.**

- *El `.mrepro` lo persiste el gate, no Shadow Twin.* Lo más corto era un canal
  de `mercury_shadow` a `sotfs`. Se descartó para que `sotfs` hable solo con el
  driver, el gate y el operador: Shadow Twin manda un veredicto al gate, que
  tiene la entrada cruda, y el gate arma el artefacto.
- *El reloj del watchdog no es `timer_driver`.* Lo comparte `net_stack`.
  `shadow_tick` usa el período de planificación de MCS como tick. Es menos
  preciso y depende de MCS; no agrega un PD común con el lado no confiable.
- *El cuelgue del gemelo se provoca.* El gemelo es el mismo binario que el slot
  0 y no se le agregó una puerta para colgarlo. `shadow inject stall`, solo
  desde el operador, le retiene el fin de flujo de la próxima muestra: el
  gemelo queda bloqueado de verdad y lo demás (el tiempo, el vencimiento, el
  reinicio) es el camino real.
- *"El gemelo acepta lo que el contrato rechaza" existe*: es el Tipo I
  (Protocol ID distinto de cero), el que persiste la prueba de dos arranques.
  Los demás tipos y los vencimientos reales también generan `.mrepro`, pero no
  hay una entrada conocida que los produzca; ese camino se prueba en el host.
- *El perfil sin escritorio no tiene sotFS.* El mismo `mercury_gate.elf` trata
  a `sotfs` como ausente. Por eso la prueba de persistencia corre sobre el
  escritorio y lee el serie de depuración, donde `sotfs` repite lo que le
  entrega a `sotsh` después de releerlo y verificarlo.
- *sotFS no es el sotFS de sotOs.* Es una bitácora; el grafo no se migró.

**Qué quedó a medias o sin hacer.**

- El orquestador no carga nada desde `sotfs`: las imágenes y los contratos
  siguen embebidos. `TODO(clementina)` en `core/sotfs/sotfs_pd.c`.
- Lo persistido no está firmado ni cifrado, y no tiene hora.
- sotFS no pide vaciar cachés al dispositivo, no recupera espacio y no se probó
  con un medio que deje sectores a medio escribir.
- Shadow Twin sigue sin minimizar, sin comparar respuestas y sin auditar el
  slot 1. `TODO(clementina)` en `mercury/shadow_twin/shadow.c`.
- Los señuelos no tienen estado entre pedidos (P-13).
- Los cupos aíslan lugares, no caudal: los puertos comparten `net_stack`.
- **Reiniciar la nanoVM con conexiones entrando no es confiable.** Apareció al
  escribir la prueba de reinicios repetidos; la prueba pasa sin conexiones
  durante el arranque. Detalle en `execution/sothyper/README.md`.
- Sin disco conectado, el driver de bloques no llega a iniciar; `sotfs` lo
  informa y el resto sigue. No hay conexión en caliente.

### 7.7 v0.4.0: el segundo protocolo (DNP3)

**Qué cambió.**

| Antes (v0.3.0) | Ahora |
|---|---|
| un contrato (Modbus/TCP) para todos los slots, nombrado dentro de `gate.c` | cada slot declara su protocolo en la tabla del gate, con un descriptor (`mercury/gate/proto.h`); `gate.c` no nombra ninguno |
| dos slots | tres: el 2 es otro proceso sobre LucAs, una estación remota DNP3 en `:20000` |
| un código legado, libmodbus | dos: opendnp3 2.0.1 sin modificar corre en el slot 2 y en su gemelo |
| Shadow Twin auditaba el slot 0 | audita los slots 0 y 2, cada uno con su gemelo, su contrato en comic-vm y su forma de leer al legado (`mercury/shadow_twin/audit.h`) |
| el único diferencial real era un Tipo I (Protocol ID de Modbus) | en DNP3: dos Tipo I y el primer Tipo II real |
| toda la validación de un mensaje era generada | la de DNP3 tiene una etapa escrita a mano, delante del reconocedor: CRC-16 y bloques (`mercury/dnp3/dnp3_link.c`) |
| 23 PDs | 27: `lucas_slot_2`, `sotbox_2`, `twin_slot_2`, `twinbox_2` |
| `check_sdf.py`: 18 invariantes y 36 defectos plantados; 9 y 10 en el perfil sin escritorio | 19 y 50; 9 y 12 |
| `smoke_qemu.py` 62 comprobaciones, `persist_two_boots.py` 30 | 93 y 38 |

**Qué de "validar DNP3" es generado y qué no.** Generado por `comic-rs`, de
`dnp3_request.comic` y `dnp3_response.comic`: sincronía, `LEN` contra el
tamaño real, control de enlace, direcciones, cabecera de transporte, control
de aplicación, código de función, la regla de qué funciones llevan objetos, e
IIN. Escrito a mano, en `mercury/dnp3/dnp3_link.c`: que la trama mide lo que
dice su `LEN`, el CRC-16 de la cabecera y de cada bloque, y quitarlos.
`comic`, sus dos front-ends, sus backends y comic-vm no se tocaron.

**Contratos congelados que se extendieron.**

- `sot/mercury_events.h`: `SOT_MEV_STATUS_STAGE` (64) y, en
  `sot_comic_status()`, el nombre `PREVIA` para un estado de 64 en adelante
  (antes devolvía `?`). Ningún valor existente cambió.
- `sot/evidence.h`: solo comentarios (qué significa el código de rechazo del
  gemelo en DNP3, y que una trama de más de 260 bytes no deja artefacto).
- `system/include/layout.h`: `L_SLOT_COUNT` pasa a 3, `L_SLOT2_PORT` y el
  tercer puerto de `L_SLOT_PORTS`.
- `sot/ring.h`, `sot/stream.h`, `sot/verdict.h`, `sot/mercury_status.h`,
  `sot/shadow_tap.h` y `sot/ctl.h` no se tocaron. La página de estado ya tenía
  lugar para cuatro slots.

Y fuera de `core/ipc_contracts/`, dos cotas que conviene saber que cambiaron:
`MC_CAPSULE_MAX_PAYLOAD` (`mercury/capsules/capsule.h`) pasó de 260 a 292
bytes, para que una trama DNP3 de tamaño máximo entre en una cápsula (el
formato MCP1 no cambió); y `sotfs` muestra `gemelo=rechaza` donde antes decía
`gemelo=excepcion`, que era una palabra de Modbus.

**Decisiones que se apartan de lo más directo, y por qué.**

- *Los CRC no están en el contrato.* Lo más directo para poder decir "el
  contrato valida la trama entera" era agregarle a `comic` un predicado de
  suma de control y largos calculados. Eso toca los dos front-ends, los tres
  backends y la máquina virtual, y agranda lo que hay que verificar en P-02.
  Se prefirió una etapa de cien líneas, pura y probada, y decir a la vista que
  está escrita a mano. El costo: esa etapa está en el TCB, y el oráculo
  comic-vm no le da una segunda opinión.
- *El contrato no reconoce la trama del cable sino un registro.* La etapa de
  enlace antepone un byte con el largo de los objetos, porque `comic` solo
  acepta como largo un campo ya leído. El contrato lo cruza con `LEN` y con
  el tamaño real, así que no hay que creerle a la etapa ese byte.
- *El legado es opendnp3 2.0.1, de 2014, y no una versión actual.* Se buscó
  una estación DNP3 en C con licencia: las que hay en C no tienen licencia o
  son productos cerrados, y opendnp3 3.x necesita la biblioteca estándar de
  C++, hilos y más llamadas al sistema que las que un slot LucAs atiende. La
  serie 2.0 se compila sin biblioteca estándar (trae su propio ejemplo para
  AVR). No se agrandó LucAs.
- *El programa invitado es C++.* Es la primera cosa del árbol que no es C,
  Rust o Python. Se compila con el `g++` de la misma cadena de herramientas
  cruzada, sin excepciones, sin RTTI y sin libstdc++; lo que opendnp3 pide de
  `<c...>` lo dan siete cabeceras de pocas líneas.
- *Un gemelo por slot auditado*, y no un gemelo que cambia de imagen. Son dos
  PDs más, pero `mercury_shadow` no gana ningún mecanismo: es la misma
  máquina de estados, una vez por fila de una tabla.
- *El gemelo de DNP3 se reinicia en cada muestra.* Apareció al probarlo: una
  estación no contesta un pedido idéntico al anterior, y dos muestras iguales
  seguidas daban un Tipo II falso.
- *La ventana del lanzador creció* de 320 a 380 píxeles de alto para que
  entren tres filas del slot 2, y `SCENE_MAX_WIN` pasó de 20 a 24.

**Qué quedó a medias o sin hacer.**

- Un solo fragmento por trama. El reensamblado, la secuencia seleccionar y
  operar, las respuestas no solicitadas, las tramas de gestión del enlace y la
  autenticación segura se cortan en la frontera (P-13). Un maestro que sondea
  el enlace con `REQUEST_LINK_STATUS` se queda sin conexión.
- Los objetos DNP3 son opacos para el contrato: la atenuación corta por
  función, no por punto.
- Un `.mrepro` no guarda tramas de más de 260 bytes (se cuenta).
- Los diferenciales se buscaron a mano, sin minimizar.
- El contrato DNP3 no pasó por CBMC, como tampoco el de respuestas Modbus.
- Las negativas del gate a un pedido Modbus fuera de contrato siguen sin pasar
  por el contrato de salida (las de DNP3 pasan). Es deuda de v0.3, ahora
  marcada en `mercury/gate/proto.h` (`reject_answers_unchecked`).
- No hay marcas `TODO(clementina)` nuevas: v0.4 no dejó ningún stub.

### 7.8 v0.5.0: la segunda arquitectura (RISC-V)

**Qué cambió.**

| Antes (v0.4.0) | Ahora |
|---|---|
| una placa, `qemu_virt_aarch64`, nombrada en el `Makefile`, en `layout.h`, en LucAs y en las pruebas | dos: `make` y `make ARCH=riscv64` (`qemu_virt_riscv64`, rv64gc). Cada una, un directorio en `system/board/` con sus direcciones (`board_layout.h`) y con cómo se compila y se emula (`board.mk`) |
| el `Makefile` y el arnés de las pruebas tenían la línea de QEMU, el compilador y `-mcpu=cortex-a53` | no nombran ninguna arquitectura: lo leen de `board.mk` (`tests/board.py`) |
| `lucas.c` leía y escribía `x0`..`x8` y comparaba con `svc #0` | pide número, argumentos y resultado a `arch/<arquitectura>/guest_cpu.h` (seis funciones); no nombra un registro |
| los invitados eran Linux aarch64 | Linux aarch64 o riscv64: cambian el arranque y la llamada (`guest/arch/<arquitectura>/`), no la libc mínima, ni libmodbus, ni opendnp3, ni `cxx_support.cpp` |
| un SDF del escritorio | dos, el de referencia y `system/clementina_riscv64.system`, que es el mismo sistema sin el slot 1 |
| `check_sdf.py`: 19 invariantes y 50 defectos plantados; el IRQ del disco se calculaba con tres constantes de QEMU aarch64 | 19, más B1 a B3 (cada SDF contra el device tree de su placa y la memoria del kernel) y, para RISC-V, R1 y R2. 58 defectos plantados en AArch64, 46 en RISC-V (los que no nombran al slot 1, más 4 propios), 12 en el perfil sin escritorio |
| `smoke_qemu.py` 93 comprobaciones, `persist_two_boots.py` 38 | iguales en AArch64; en RISC-V, 61 (y tres partes omitidas, con su motivo: todo lo del slot 1) y 38 |
| 27 PDs y una máquina virtual | 27 y una en AArch64; 26 en RISC-V |

**Qué se movió y qué se escribió.** No hay código migrado de sotOs ni de
MercuriOS en v0.5. Lo que había se partió:

- `system/include/layout.h` perdió las nueve constantes que dependían de la
  placa (direcciones de DMA, paso entre transportes); están en
  `system/board/qemu_virt_aarch64/board_layout.h`, con los mismos valores, y
  en su par de RISC-V. Tres constantes que nadie usaba (`L_GPU_VIRTIO_*_PADDR`,
  `L_FB_PADDR`) se borraron.
- `execution/lucas/guest/crt0.S` pasó a `guest/arch/aarch64/`, sin cambios, y
  `linux_syscall()` salió de `linux_syscall.h` a `guest/arch/aarch64/`.
- Nuevo: los pares de RISC-V de esos archivos, `guest_cpu.h` y `guest_elf.h`
  por arquitectura, `system/board/`, `system/clementina_riscv64.system`,
  `drivers/virtio_gpu_regs/regs_base.c`, `tests/board.py`.

**Terceros nuevos**, todos fijados en `third_party/pins.lock` y sin parches:

| Qué | Versión | Fijado por | Licencia | Para qué |
|---|---|---|---|---|
| xPack GNU RISC-V Embedded GCC | 14.2.0-3 (`riscv-none-elf`, linux-x64) | sha256 `f574415b…c83503`, el que publica el proyecto junto al tarball | GCC y binutils GPL-3.0-or-later; empaquetado MIT | compilar C, C++ y ensamblador para rv64. Herramienta: nada suyo se enlaza |
| `rust-std` para `riscv64gc-unknown-none-elf` | el del toolchain 1.97.0 ya fijado | versión del toolchain | MIT o Apache-2.0 | comic-vm (`libmc_cvm.a`) en `mercury_shadow` |

De lo que ya estaba fijado se usa, sin modificar, lo que trae para la placa
nueva: del SDK de Microkit 2.3.0, `board/qemu_virt_riscv64`; de sDDF 0.7.0,
el driver del RTC goldfish, la libc mínima de `riscv64`, su device tree de la
placa y los mismos drivers virtio de red, bloques y GPU. libvmm no se usa en
RISC-V.

**Desvíos y decisiones que conviene conocer.**

- **sotHyper no existe en RISC-V**, y no se inventó. libvmm 0.2.0 trae
  `src/arch/aarch64` y `src/arch/x86_64` y nada más; el kernel del SDK para
  `qemu_virt_riscv64` no habilita el modo hipervisor. El sistema de RISC-V no
  tiene slot 1: `mercury_gate`, `sotsh_orch` y el compositor son los mismos
  binarios y lo dan por ausente. No hay perfil sin escritorio en esa placa
  (`make ARCH=riscv64 nanovm` lo dice y no construye nada).
  `TODO(clementina)` en `system/board/qemu_virt_riscv64/board.mk`.
- **El driver de GPU de sDDF necesitó ayuda del build**, no un parche. Suma
  un offset fijo de `0xe00` a la dirección de sus registros, que es donde cae
  el transporte de la GPU en QEMU `virt` AArch64; en RISC-V cada transporte
  empieza al principio de su página y el SDF no puede expresar "la dirección
  del mapeo menos `0xe00`". `drivers/virtio_gpu_regs/regs_base.c` define esa
  variable con el valor corregido y se enlaza con el driver, que ahí se
  compila con `-fcommon` para que su declaración y esa definición sean la
  misma variable. El fuente del driver no cambia. Se va con P-07.
- **Un cambio en `core/sotfs/`**, que el alcance de v0.5 pedía no tocar:
  `sotfs_pd.c` ahora espera al driver de bloques al arrancar, cediendo el
  procesador, hasta un máximo de 200 períodos (`device_wait`, quince líneas).
  Era un defecto propio: `sotfs` miraba una sola vez si el disco estaba
  listo, y si arrancaba antes de que el driver terminara informaba "sin
  dispositivo" y no volvía a mirar hasta que alguien le hablara. La carrera
  ya estaba y en AArch64 no se había visto; en RISC-V apareció en al menos 1
  de 4 corridas de `persist_two_boots.py` con la máquina cargada, y en
  ninguna de las siguientes después del cambio. No cambia el formato, el WAL
  ni ningún contrato.
- **Un arreglo en `execution/lucas/lucas.c` que no es de portabilidad.** Al
  buscar por qué fallaban de a ratos comprobaciones de red, apareció una
  carrera propia, anterior a v0.5 y presente en las dos arquitecturas:
  `mercury_gate` numera las conexiones de un slot por su lugar en el cupo y
  reusa un lugar apenas la conexión se cierra del lado de la red; el
  invitado podía tener todavía abierto su descriptor de la conexión anterior,
  y cuando por fin llamaba a `close()`, LucAs le mandaba al gate un cierre
  que le llegaba a la conexión NUEVA del mismo lugar. El cliente veía su
  conexión cortada sin respuesta. Ahora cada lugar lleva la cuenta de las
  conexiones que pasaron por él (`epoch`): un descriptor viejo no lee, no
  escribe ni cierra la conexión nueva, y LucAs no le contesta con un cierre
  a un cierre que le avisó el propio gate. Los gemelos sí lo siguen
  confirmando, porque Shadow Twin espera esa confirmación para dar una
  muestra por terminada y no reusa el número hasta entonces: es una opción
  de la variante (`SLOT_PEER_WAITS_FOR_CLOSE`), como su identidad de
  cápsulas. La primera versión del arreglo no lo hacía y Shadow Twin dejó de
  emitir veredictos; lo detectaron las dos pruebas de QEMU. La tabla de 17
  llamadas no cambia. Medido con 240 conexiones seguidas al slot 0 en RISC-V: 1 cortada
  antes del arreglo, ninguna después (tampoco en AArch64). **Lo que queda
  abierto**: si el invitado cierra por su cuenta justo cuando la red cierra
  y reabre el mismo lugar, el cierre del slot todavía puede llegarle a la
  conexión nueva. Cerrarlo del todo pide un número de época en
  `sot/stream.h`, que es un contrato congelado; no se tocó. El VMM de
  sotHyper habla el mismo contrato y no se revisó. *(Cerrado en v0.7, en los
  dos: sección 7.10.)*
- **Un cambio en `drivers/virtio_input/`**: la barrera antes del aviso al
  dispositivo era la instrucción `dmb sy`; ahora es la barrera completa del
  compilador (`__atomic_thread_fence`), que en AArch64 genera `dmb ish` y en
  RISC-V `fence iorw,iorw`.
- **Los guiones de enlace de los invitados** nombran las secciones de datos
  chicos de RISC-V (`.srodata`, `.sdata`, `.sbss`); en AArch64 no existen y el
  binario no cambia.
- **Las pruebas** reciben la arquitectura por el entorno (`SOTOS_ARCH`). La
  lista de `run_all.sh` es una sola. Lo que una placa no tiene sale como
  omitido, con el motivo, y se cuenta aparte al final. Una prueba cambió por
  la placa nueva y no por la arquitectura: `persist_two_boots.py` espera a
  que `sotfs` termine de decir que montó, y rearma las líneas de `sotfs` que
  otro PD partió en el serie (`qemu_harness.lines_of`) en lugar de fallar;
  `loader_test.c` busca el primer segmento `PT_LOAD` en vez de suponer que es
  el primero de la tabla.
- **`make run` no le pasaba el disco a QEMU** (la variable se usaba antes de
  definirse; ya era así en v0.4 y las pruebas no lo veían, porque el arnés
  arma su propia línea). Arreglado para las dos placas.
- **Contratos.** `core/ipc_contracts/include/sot/` no cambió: ni una línea.
  `mercury/`, `core/orch/` y `userland/` tampoco.

**Qué no se hizo.**

- Ningún hardware. Ni una placa RISC-V ni otra versión de QEMU.
- El kernel de RISC-V no hereda la prueba de seL4, y no se averiguó si alguna
  placa RISC-V del SDK puede (`ARCHITECTURE.md`, sección 6: qué se afirma y
  qué no se pudo confirmar).
- El reloj de la red en RISC-V es un dispositivo que solo existe en QEMU.
- Las mediciones son de una emulación (`ARCHITECTURE.md`, sección 9).
- El CI ganó un trabajo para RISC-V que, como el resto de ese archivo, no
  corrió nunca en GitHub.

### 7.9 v0.6.0: sotDB dentro de `sotfs`

**Qué cambió.**

| Antes (v0.5.1) | Ahora |
|---|---|
| sotDB era una biblioteca probada en el host, fuera del sistema que arranca y de `make test` | el PD `sotfs` la enlaza (`libsotdb_ffi.a`, Rust `no_std` sin `alloc`), y su batería corta corre en `make test` |
| el disco entero era una bitácora (formato 1 de sotFS) | dos zonas fijas (formato 2): bitácora en `1..N`, sotDB en `N+1..fin`, la mitad del disco cada una. Un disco con el formato 1 **no se monta ni se toca** |
| eventos, `.mrepro` y blobs eran registros de la bitácora, con CRC64 | los eventos siguen en la bitácora; los `.mrepro` y los blobs (manifiesto y trozos de 1 KiB, hasta 64 KiB) están en sotDB, cada página con el SHA-256 en quien la apunta |
| `sotfs` hacía un pedido de disco por vez y atendía la respuesta cuando llegaba | además hace pedidos síncronos para sotDB: manda, mira la cola y cede el procesador hasta que llega la respuesta, con tope |
| `fs status`, `log`, `mrepro`, `blobs`, `put`, `get` | los mismos, más `fs snapshot [release]` y `fs verify` |
| `check_sdf.py`: 19 invariantes; 58, 46 y 12 defectos plantados | 20 (I20: cómo se planifica `sotfs`); 62, 50 y 12. **El SDF no cambió** |
| `smoke_qemu.py` 93 comprobaciones (61 en RISC-V), `persist_two_boots.py` 38 | 94 (62), 51; y `sotdb_faults_qemu.py`, nueva, 44, en las dos arquitecturas |
| 27 PDs | 27: no hay PD, región ni canal nuevos |

**Qué se movió y qué se escribió.** No hay código migrado de sotOs ni de
MercuriOS en v0.6.

- `core/sotdb/src/` (el motor, de la rama `sotdb-fase1`) ganó cuatro cosas y
  no perdió ninguna: `Db::unopened` (constructor `const`), `open_in_place` y
  `format_in_place`, `verify`/`verify_at`, y `needs_reopen`. `format` y `open`
  pasan ahora por las variantes en el lugar. Sigue sin `unsafe`, sin `alloc` y
  sin dependencias. Después del cambio se volvieron a correr su batería, los
  15 defectos plantados y la batería larga (esta, con una salvedad que está en
  `core/sotdb/README.md`).
- Nuevo: `core/sotdb/ffi/` (la interfaz para C y la frontera, con todo el
  `unsafe` de sotDB: ocho bloques en `raw.rs`), `core/sotfs/store.c` y
  `store.h` (las claves y el troceo), `tests/host/store_test.c`,
  `tests/sotdb_image_check.py`, `tests/sotdb_faults_qemu.py`,
  `tests/sotfs_serial.py`, `core/sotdb/tests/check_unsafe.py`.
- `core/sotfs/sotfs.c` perdió los blobs y el tipo de registro de `.mrepro`
  (más de 200 líneas) y ganó el reparto del disco. `core/sotfs/sotfs_pd.c` se
  reescribió en buena parte. `tests/sotfs_image.py` se reescribió: lee los dos
  formatos nuevos, con una implementación propia de sotDB.

**Terceros nuevos: ninguno.** El motor no tiene dependencias y el `rust-std`
de los dos destinos sin sistema operativo ya estaba fijado desde v0.5. De lo
que ya estaba, en los binarios del sistema entra por primera vez en `sotfs` lo
que `rustc` 1.97.0 enlaza de `core` y `compiler_builtins` (MIT o Apache-2.0),
como ya pasaba en `mercury_shadow`. Nada GPL.

**Contratos congelados que se extendieron.** Solo `sot/fs_ctl.h`, y solo al
final: `SOT_CTL_FS_SNAPSHOT` (36), `SOT_CTL_FS_VERIFY` (37) y los dos valores
de `arg[0]` de la primera. Las operaciones 32 a 35 conservan número,
argumentos y forma de respuesta. `sot/evidence.h`, `sot/ctl.h` y `sot/ring.h`
no se tocaron.

**Lo que cambia a la vista de quien ya usaba `fs`.** Un `.mrepro` se nombra
por su secuencia propia (`#3`) y no por su lugar en la bitácora (`fs17`); en el
serie de depuración su línea dice `merkle=ok` donde decía `crc64=ok`; `fs
status` tiene una mitad nueva; y la línea de montaje son dos (bitácora y
base). Las pruebas que leían esas líneas se actualizaron.

**Decisiones que se apartan de lo más directo, y por qué.**

- *sotDB no es un PD.* El plan (ROADMAP, "fase 2") era un PD `sotdb` con su
  perfil SDF. Hubiera sido un segundo cliente del driver de bloques o un
  segundo disco, y I15 e I16 habrían cambiado. Adentro de `sotfs` el grafo
  queda igual. El costo: `sotfs` es más grande y se bloquea mientras escribe.
- *E/S síncrona con espera.* El motor llama a su dispositivo y espera. En vez
  de reescribirlo como máquina de estados, el PD espera la respuesta del
  driver mirando la cola y cediendo el procesador (`disk_sync`), hasta 500
  períodos. Es simple y lento (10 ms por operación en QEMU), y por eso existe
  I20.
- *`barrier` manda un pedido de vaciado cuyo efecto en el medio no se comprobó.* Se
  manda igual, se cuenta, y no se depende de él: cada página se relee y se
  compara. Está dicho en `core/sotfs/README.md` y en ARCHITECTURE, sección 6.
- *El formato viejo se rechaza, no se migra.* La zona que hoy es de sotDB
  podía tener registros de la bitácora vieja; convertir en el lugar sería
  reescribir evidencia.
- *En un disco en blanco se formatea primero sotDB y después el superbloque.*
  Así un superbloque válido implica una base formateada, y un corte en el
  medio deja el bloque 0 en blanco: el próximo arranque empieza de nuevo.
- *Una base por programa, con estado en la biblioteca.* CODE_STYLE pide
  bibliotecas sin estado global. El motor no lo tiene; lo tiene su frontera
  con C, a propósito: es la forma de que el `Db` (33 KiB) esté armado por el
  compilador en memoria estática y no pase nunca por la pila del PD.
- *Una imagen de prueba para el pánico.* `build/probe/loader.img` es el mismo
  sistema con un `sotfs` donde `fs verify` provoca un pánico del motor. La
  biblioteca y el PD del sistema no tienen ese símbolo. Era eso o no probar
  qué hace el sistema cuando el motor entra en pánico.
- *El motor se compila con comprobación de desbordes también en el PD.* Un
  desborde aritmético es un pánico (y el PD se detiene), no un valor que da la
  vuelta. Es la configuración que prueba la batería.

**Las marcas `TODO(clementina)` de sotDB** (todas en `core/sotdb/README.md`,
sección "Fuera de alcance"; ninguna es un stub que simule algo):

| Marca | Estado |
|---|---|
| capabilities por prefijo de clave, de la identidad que seL4 da a cada cliente | pendiente (fase 3; hoy hay un solo cliente, `sotfs`) |
| bytecode de operaciones tipado entre clientes y núcleo | pendiente, sin plan |
| escritores concurrentes y SSI | pendiente, sin plan |
| lectores concurrentes de verdad | pendiente |
| firma Ed25519 de la raíz y ancla contra el retroceso del disco | pendiente (v0.9) |
| BLAKE3 como hash 2 | pendiente, sin plan |
| valores largos (páginas de desborde) y compactación | pendiente; hoy un blob se trocea en `store.c` |
| caché de páginas sucias; medir | pendiente |
| `io_uring` / `O_DIRECT` en el adaptador de host | pendiente, sin plan |
| replicación | fuera del plan |
| parser y optimizador de consultas | fuera del plan |
| verificación acotada (Kani) del deserializado y de la partición | hecha en v0.7 (7.10) |
| un `verify` que recorra la cadena de libres y no baje por cada clave | **nueva en v0.6** |

Dos marcas de la fase 1 se cerraron y ya no están: enganchar la batería a
`make test` y listar estas marcas acá; y "el PD `sotdb` y su cliente de
bloques", que se resolvió sin PD.

**Qué quedó a medias o sin hacer.**

- **Nada está verificado formalmente ni con verificación acotada.** Ni Kani ni
  Miri ni CBMC están instalados, y no se instalaron.
- **Volver atrás el disco o un superbloque no se detecta.** Sin firma ni
  contador fuera del disco, no hay con qué. Dos pruebas lo dejan asentado.
- **No hay durabilidad ante un corte de energía que se pueda afirmar.** Se
  probó la muerte del emulador (SIGKILL), no la del anfitrión.
- **`sotfs` se bloquea mientras escribe en sotDB**, y tarda unos 5 segundos en
  dar por perdido un disco que no contesta.
- **El orquestador sigue sin cargar nada desde el disco.** `TODO(clementina)`
  en `core/sotfs/sotfs_pd.c`, el mismo de v0.3.
- **Por control siguen entrando blobs de hasta 1 KiB**, aunque el almacén
  admite 64 KiB.
- **Una base dañada no se repara** y, si el daño cae en las páginas que el
  almacén lee al abrir, deja de aceptar escrituras.
- **Las mediciones son de QEMU**, y la de la pila, del host.
- `clang-format` sigue sin correrse; el estilo de lo nuevo se revisó a mano
  contra `docs/CODE_STYLE.md`.

### 7.10 v0.7.0: verificación acotada y endurecimiento de la frontera

**Qué cambió.**

| Antes (v0.6.0) | Ahora |
|---|---|
| nada de lo escrito a mano en la frontera pasaba por una herramienta de verificación | CBMC sobre `dnp3_link.c`, `sot/ring.h` y las cápsulas (592 casos, 25 defectos plantados) y Kani sobre el motor de sotDB (26 arneses, 16 defectos plantados). `make verify` y `make verify-mutants`, aparte de `make test` |
| el encabezado de `sot/stream.h` tenía 8 bytes: un lugar, un tipo y un largo | 12: se le agregó al final la época de la conexión. La carrera de 7.8 está cerrada |
| LucAs tenía una variante según si su par esperaba la confirmación de un cierre (`SLOT_PEER_WAITS_FOR_CLOSE`) | no hace falta: confirma siempre, y el gate descarta lo tardío por su época |
| un slot hostil contra el gate se probaba solo en el host | además en QEMU, con un PD entero comprometido (`tests/hostile/`, `tests/hostile_slot_qemu.py`: 29 comprobaciones, 28 en RISC-V) |
| `mercury status` | gana un contador, "de conexiones anteriores" |

**Qué se escribió.** Todo es nuevo; no hay código migrado. `tests/cbmc/` (tres
arneses y el programa que los corre), `core/sotdb/tests/kani/`,
`tests/hostile/`, `third_party/verify.lock` y `fetch_verify.sh`. En el código
que va al sistema cambiaron los cinco PDs que hablan `sot/stream.h`
(`net_stack`, `mercury_gate`, `lucas`, `sothyper_vmm`, `mercury_shadow`), en
pocas líneas cada uno. A `core/sotdb/src/` se le agregaron los enganches de
los arneses, bajo `#[cfg(kani)]`, y un arreglo de unas quince líneas en
`freelist.rs`: el defecto que encontró Kani.

**El contrato congelado que se cambió.** `sot/stream.h` es el primero cuyo
formato en uso cambia desde v0.1.1. Se agregó al final, sin mover nada, en los
cinco PDs a la vez. No hubo otra forma: 7.8 explica por qué sin ese dato la
carrera no tenía solución.

**Terceros nuevos**, solo como herramientas (nada suyo se enlaza ni hace falta
para construir), fijados por sha256 en `third_party/verify.lock`: CBMC 6.11.0
(BSD-4-Clause) y Kani 0.69.0 (MIT o Apache-2.0), con el compilador de Rust que
ese Kani pide. Pesan unos 900 MiB y se bajan aparte.

**Decisiones que conviene conocer.**

- *Los casos se reparten por largo.* Con el largo simbólico, la etapa de enlace
  de DNP3 no entra en la memoria de una máquina de escritorio. Se la verifica
  una vez por cada largo posible, que entre todos son todas las tramas. Por eso
  son tantos casos y `make verify` tarda unos minutos.
- *El CRC se verifica de verdad y la criptografía no.* El CRC es barato para la
  herramienta; Ed25519 y SHA-256 se reemplazan por modelos que devuelven
  cualquier cosa. Lo que se afirma de las cápsulas vale para todo resultado de
  esas funciones, y de esas funciones no se afirma nada.
- *Los arneses de Kani ven lo privado sin que el motor cambie.* Son módulos
  hijos de cada fuente, que solo existen con `cfg(kani)`. El tamaño de página
  no se achicó para que entraran: donde recorrer 4096 bytes no entra, se
  reemplaza la función por una que permite lo mismo o más.
- *El defecto que encontró Kani se arregló en el motor*, no en la suposición
  del arnés. Pedir una página ahora también vuelca las liberadas cuando hace
  falta (`make_room` en `freelist.rs`). Después se volvieron a correr la
  batería del motor, sus defectos plantados y la batería larga.

**Qué quedó a medias o sin hacer.**

- **El reconocedor generado** (P-02) se verificó solo en `mcp1_envelope` y solo
  en seguridad de memoria y en lo que `capsule_open.c` hace con él. Que acepte
  exactamente el lenguaje de la gramática sigue siendo un problema abierto.
- **Las invariantes del SDF** (P-12) siguen siendo un chequeo.
- **El orden de la memoria** en los anillos no lo mira ninguna herramienta.
- **`db.rs`, SHA-256, `ffi/` y `store.c`** no pasaron por ninguna herramienta.
  La página interna completa de sotDB no entra en la memoria que se le dio a
  Kani (2 GB), y un caso de `free` da un resultado vacío que no se cuenta: los
  dos están anotados en `core/sotdb/README.md`.
- No hay marcas `TODO(clementina)` nuevas. La de Kani en sotDB se cerró.

### 7.11 v0.8.0: contratos con estado y un tercer protocolo

**Qué cambió.**

| Antes (v0.7.0) | Ahora |
|---|---|
| lo único que el gate recordaba de una conexión eran los pedidos sin contestar | además, el estado de una máquina de sesión acotada que declara cada protocolo como una tabla (`mercury/gate/session.h`). `gate.c` no sabe qué significa |
| en DNP3 un `OPERATE` pasaba sin su `SELECT` | se corta: tiene que seguir a su `SELECT` confirmado, con los mismos objetos y la secuencia siguiente |
| un maestro que sondeaba el enlace se quedaba sin conexión en hardening | `REQUEST_LINK_STATUS` y `LINK_STATUS` pertenecen a los contratos, que pasan a `dnp3.request v2` y `dnp3.response v2`. Aceptan todo lo que aceptaban las v1 |
| dos protocolos, los dos industriales | tres: RESP (el de Redis), en un slot nuevo, con su contrato, su sesión, sus señuelos y su gemelo |
| 3 slots, 27 PDs | 4 slots, 31 PDs (30 en RISC-V, sin el slot 1). El slot 3 es el primero sin ventana |
| `mercury status` decía todo de todos los slots | un resumen con un renglón por slot; `mercury status slot<n>` da el detalle. Con cuatro slots el texto ya no entraba en su mensaje |
| `check_sdf.py`: 62, 50 y 12 defectos plantados | 68, 56 y 12. I10 distingue los slots con ventana de los que no tienen |
| `smoke_qemu.py`: 94 comprobaciones (62 en RISC-V) | 113 (81) |

**Qué se escribió.** Todo es nuevo. `mercury/gate/session.[ch]`,
`mercury/gate/proto_resp.c` y `resp_decoy.[ch]`, `mercury/resp/`,
`mercury/shadow_twin/audit_resp.c`, dos gramáticas, el invitado
`execution/lucas/guest/resp/` y sus pruebas. **LucAs no cambió**: `lucas.c` es
el mismo archivo, con dos variantes más, y sigue en 17 llamadas.

**Terceros nuevos.** hiredis 0.14.1 (BSD-3-Clause), fijado por commit y sin
modificar: se compilan `read.c` y `sds.c` dentro del programa invitado del slot
3 y en ningún otro binario. Se eligió la serie 0.14 porque es la última que lee
solo RESP2.

**Contratos congelados que se extendieron.** `sot/mercury_events.h` ganó al
final `SOT_MEV_STATUS_SESSION`. Los contratos de DNP3 cambiaron de versión, y
con ella de identidad: las cápsulas y los `.mrepro` nuevos llevan la de la v2.

**Decisiones que conviene conocer.**

- *La sesión va en una tabla aparte y no en `comic`.* P-13 dejaba planteada la
  pregunta. Meterla en el lenguaje agrandaba lo que hay que verificar en P-02;
  una tabla que solo compara por igualdad se puede verificar entera, y se hizo.
- *La confirmación de un `SELECT` es el eco exacto.* Los objetos son opacos para
  el contrato, así que el gate no lee el estado de cada control: si la respuesta
  no es idéntica al pedido, algo no quedó seleccionado.
- *RESP va de a un pedido.* Fue lo que permitió exigir que cada respuesta sea de
  la clase de su comando. La alternativa era una cola de clases pendientes, que
  es más estado; si hace falta encadenar, es por ahí.
- *Lo que la sesión corta no va al gemelo.* Lo contrario daba un hallazgo falso
  en cada `OPERATE` suelto.

**Qué quedó a medias o sin hacer.**

- **P-13 no está cerrado.** Falta lo que pide más memoria o tiempo: reensamblar
  fragmentos, respuestas no solicitadas, el modo confirmado del enlace y los
  plazos.
- **Los señuelos siguen sin estado.** Quien escribe y relee en deception ve la
  tabla.
- **Las secuencias no se auditan.** Cada muestra va a un gemelo recién
  arrancado.
- No hay marcas `TODO(clementina)` nuevas.

### 7.12 v0.9.0: compatibilidad, escritorio y evidencia

**Qué cambió.**

| Antes (v0.8.0) | Ahora |
|---|---|
| solo programas de Linux | además, uno de Windows: el slot 4 corre un PE32+ ARM64 de consola sobre dAVE, con 20 funciones congeladas |
| un cliente Wayland por nanoVM, y era nuestro | tres, y dos de ellos son programas de verdad: `havoc` y `swayimg`, de Alpine, sin modificar |
| el programa de cada slot venía en la imagen del sistema | los slots 3 y 4 pueden cargar otro desde sotDB, firmado: `slot 3 load <blob>` |
| la evidencia quedaba en el disco | `fs export` la saca en paquetes numerados, encadenados y firmados, y `tools/verify_evidence.py` los comprueba afuera |
| 4 slots, 31 PDs | 5 slots, 33 PDs. En RISC-V siguen siendo 4 y 30, sin los slots 1 y 4 |
| `check_sdf.py`: 68, 56 y 12 defectos plantados | 78, 57 y 12 |

**Qué se escribió.** `execution/dave/`, `core/image/`, `core/orch/image_load.[ch]`,
`sot/image.h`, `sot/export.h`, tres herramientas del host (`tools/sotimg.c`,
`tools/sotfs_put.c`, `tools/verify_evidence.py`), `tools/guest_apps.py`, y sus
pruebas. **LucAs sigue en 17 llamadas**: lo que ganó `lucas.c` es un pedido de
control más, y solo en el slot 3.

**Terceros nuevos.** 22 paquetes binarios de Alpine Linux 3.23 (aarch64), fijados
por SHA-256 en `third_party/pins.lock`. Corren adentro de la nanoVM; ningún PD
enlaza nada de ellos. El programa de Windows se compila con el rustc que ya
estaba fijado.

**Defectos propios que aparecieron.**

- El compositor le mandaba a un cliente eventos más nuevos que la versión del
  protocolo que había pedido. Con `wl_demo` no se veía; la libwayland de verdad
  aborta. Lo encontró `swayimg` la primera vez que se conectó. Ahora cada objeto
  recuerda su versión, y hay una prueba por versión.
- `mkinitrd_overlay.py` no creaba directorios: los archivos nuevos del invitado
  tenían que ir a uno que ya existiera.

**Contratos que se extendieron**, siempre al final: `sot/ctl.h` (el pedido 10,
en `sot/image.h`), `sot/fs_ctl.h` (38 y 39) y `sot/mercury_status.h` (los slots
que no entran en los arreglos de v0.2 van en unos nuevos).

**Decisiones que conviene conocer.**

- *Un túnel por cliente, y no un multiplexor.* Repite cinco regiones por cliente
  en el SDF. A cambio, el compositor no tuvo que aprender nada: cada cliente es un
  canal, como siempre.
- *La imagen viaja por el operador.* Unir `sotfs` con los slots habría sido más
  directo y habría puesto al almacén de evidencia a una región de distancia de lo
  que se confina.
- *El paquete lleva la generación anterior a su propio registro.* La posterior
  incluiría el hash del paquete, que incluye la generación.

**Qué quedó a medias o sin hacer.** Lo que dice la sección 6 de
[ARCHITECTURE.md](ARCHITECTURE.md): sin GTK, sin ancla de hardware, sin cargar
contratos desde el disco, y dAVE con un solo programa probado.

### 7.13 v1.0.0: el cierre

**Qué cambió.** El sistema es el de v0.9: los mismos PDs y la misma topología. En
el código solo cambió `sotsh`, que ahora nombra en su ayuda los comandos de v0.9.
Lo demás es lo que hace falta para prometer algo sobre él.

| Qué | Dónde |
|---|---|
| Contratos congelados, con la prueba que lo comprueba | `docs/COMPATIBILITY.md`, `tests/check_frozen_contracts.py`, `core/ipc_contracts/contracts-1.0.txt`, `core/sotdb/format-1.0.txt` |
| Fuzzing de la etapa de enlace de DNP3 en las dos arquitecturas | `tests/fuzz/dnp3_fuzz.c`, `tests/dnp3_fuzz.py` |
| Estrés de reinicios de sotHyper | `tests/stress_restarts_qemu.py`, `make stress` |
| La tabla de qué está probado, verificado o solo probado | `docs/ARCHITECTURE.md`, sección 6 |

**Lo que v1.0 no es.** No es un sistema para producción: usa la variante debug
del kernel, corre solo en QEMU, no tiene ancla de hardware y sus claves por
defecto son públicas. Es un prototipo cuyos contratos dejan de moverse.

### 7.14 v1.1.0: Z Server

**Qué cambió.**

| Antes (v1.0.0) | Ahora |
|---|---|
| un PD, `compositor`, hacía todo lo gráfico | dos: `z_core` (compone, valida, entrega la entrada) y `z_wm` (decide dónde va cada ventana y quién tiene el foco, sin ver un píxel), más `z_tick` |
| el compositor leía la geometría de un buffer de los mensajes del cliente | además la lee, y es la que usa para leer píxeles, de una página que el cliente escribe y que se copia y se valida entera (`sot/zsurface.h`) |
| si el compositor decidía mal una ventana, no había a quién reiniciar | `z_wm` puede fallar o colgarse: `z_core` sigue componiendo y lo reinicia sin perder ventanas, sesión ni foco |
| no había captura de pantalla ni portapapeles | los dos, en `z_core`, con política: captura señuelo para quien no es el operador, y portapapeles que no cruza de dominio sin el operador |
| 33 PDs (30 en RISC-V) | 35 (32) |
| `check_sdf.py`: 20 invariantes; 78, 57 y 12 defectos plantados | 22; 95, 73 y 12 |
| CBMC: 655 casos, 35 defectos plantados | 663 y 51 |

**Qué se movió.** `userland/compositor/` es `userland/zserver/`. `main.c` es
`core_main.c`. La política que estaba en ese archivo (`scene_press`, el mosaico,
el overlay) la usa ahora `wm.c`, en otro PD; `scene.c` es la misma geometría
para los dos.

**Qué no cambió.** El protocolo de los clientes por sus anillos (`sot/wl.h`),
que está congelado: siguen creando su ventana y recibiendo teclas igual. Lo
nuevo es aditivo: una página más por cliente y por sentido. LucAs sigue en 17
llamadas (su servidor describe su consola en la página, como los demás), y dAVE
en 20 funciones. El escritorio se ve igual: `tests/smoke_qemu.py` no cambió sus
124 comprobaciones.

**Contratos nuevos**, anotados en `contracts-1.0.txt` como agregados:
`sot/zsurface.h`, `sot/zwm.h`, y seis teclas más en `sot/input.h`.

**Decisiones que conviene conocer.**

- *Se conservó el protocolo Wayland por anillos y se le agregó la página.* Sacar
  el protocolo de `z_core` habría sido reescribir cada cliente y romper un
  contrato congelado. El costo: `z_core` sigue teniendo `wl_server.c` adentro.
- *`z_wm` es hijo de `z_core`.* Es lo que Microkit da para que un PD reciba las
  faltas de otro y lo reinicie. No hay llamada entre ellos.
- *El identificador que ve `z_wm` no dice de quién es la ventana, pero su orden
  sí es fijo*: el mosaico necesita un orden estable y se le da aparte.
- *La captura deja afuera también a los otros slots*, no solo al operador: un
  slot no ve los píxeles de otro por ningún camino.
- *El foco lo decide `z_wm`.* Se pensó dejarlo en `z_core`; es política, y lo que
  hace falta de él para la seguridad (`Super+Esc`) sí quedó en `z_core`.

**Defecto propio que apareció.** Ninguno en lo que ya había. En lo nuevo, una
cuenta mal escrita al informar buffers rechazados, que el compilador marcó.

### 7.15 v1.2.0: dos clases de slot

**Qué cambió.**

| Antes (v1.1.0) | Ahora |
|---|---|
| todos los puertos contestaban con la huella de la pila de red, la misma | los de producción, igual, byte a byte; los dos marcados como señuelo (3 y 4), con el TTL, la ventana, el MSS y las opciones TCP de su perfil |
| toda respuesta salía apenas llegaba a `net_stack` | las de un slot señuelo se demoran un tiempo acotado que depende de su contenido |
| un señuelo Modbus contestaba cualquier lectura con valores y cualquier escritura con su eco | la tabla puede decir qué funciones tiene el equipo y si su mapa es fijo: el slot 4 contesta las excepciones 01 y 02 donde las daría ese equipo |
| deception estaba fuera de la hoja de versiones | la regla de qué paga cada clase de slot está escrita (`ARCHITECTURE.md`, sección 3.16) |
| `check_sdf.py`: 95, 73 y 12 defectos plantados | 96, 74 y 12 |

**Qué no cambió.** Ningún contrato: no hay regiones, canales ni PDs nuevos, y
`contracts-1.0.txt` es el mismo. `mercury_gate` ganó trece líneas de código, en su
módulo de señuelos, que con las tablas de los slots de producción no hacen nada. LucAs
sigue en 17 llamadas y dAVE en 20 funciones.

**Decisiones que conviene conocer.**

- *La demora está en `net_stack`, no en el gate.* El pedido original la ponía
  en el gate. El gate no tiene reloj, y dárselo agranda la frontera de todos los
  slots por algo que usan dos; `net_stack` ya tenía temporizador y está del lado
  no confiable. `check_sdf.py` tiene un defecto plantado para eso (el 96).
- *Sin respuestas retenidas, `net_stack` no mira el reloj.* El temporizador de
  siempre sigue igual. Solo desde que retiene una y hasta el tick siguiente pide
  la hora.
- *Los slots 3 y 4 son los señuelos de la imagen de referencia* para que las
  pruebas tengan de las dos clases. Es una línea de `layout.h`. Sus servicios
  siguen siendo los de antes: toda la batería anterior pasa sin cambios.
- *El perfil del gate sigue siendo uno para toda la frontera.* Hacerlo por slot
  cambia lo que hacen hoy los slots 3 y 4 en hardening. Quedó escrito como
  pendiente de decidir.
- *Acordar la escala de ventanas obliga a cumplirla.* La pila se compila sin
  escala (así salen los slots de producción). La
  ventana propia se escala al salir y la del par se desescala al entrar; sin lo
  segundo, a un cliente Linux la pila le creería una ventana de 500 bytes.

**Lo que apareció al medir.** Con el programa de un slot atrás, un pedido tarda
entre 70 y 130 ms en ir y volver en QEMU, igual en v1.1 y en v1.2 para los slots
de producción. Cuando contesta el gate (un señuelo), menos de un milisegundo:
ahí la demora de un slot señuelo es todo lo que se ve, y sale con medio
milisegundo de error. Por eso la prueba la mide así.

**Defecto propio que apareció.** En la prueba, no en el sistema: la primera
versión medía la demora con el programa del slot atrás y reintentaba hasta que
diera bien. Un defecto plantado (respuestas sin demora) pasó sin que lo viera.

### 7.16 v1.3.0: sotTrace, una dirección por señuelo y HTTP/1.1

**Qué cambió.**

| Antes (v1.2.0) | Ahora |
|---|---|
| cada PD contaba lo suyo en su página de eventos; lo del escritorio y lo del operador no quedaba en ninguna | `sot_trace` junta las cuatro en un registro numerado y encadenado, que `sotfs` guarda en sotDB y exporta firmado |
| todos los slots en `10.0.2.15` | los señuelos, cada uno en la suya: el slot 3 en `10.0.2.16` y el 4 en `10.0.2.17` |
| tres protocolos | cuatro: HTTP/1.1 estricto, en el slot 5 (`:8080`), en las dos arquitecturas |
| de un señuelo quedaban los primeros 32 bytes del pedido | queda el pedido entero, en sotDB y en el paquete firmado |
| los defectos de `net_stack.c` se plantaron a mano | `make test-mutants` |
| 35 PDs (32 en RISC-V), 5 slots | 39 (36), 6 slots |
| `check_sdf.py`: 22 invariantes; 96, 74 y 12 defectos plantados | 23; 112, 90 y 12 |

**Qué no cambió.** Ningún valor congelado de los contratos de 1.0: `contracts-1.0.txt`
solo ganó renglones (los de `sot/trace.h`, la carga de un señuelo y un código
de control). El formato en disco de sotDB es el mismo; hay claves nuevas
(`trace/`, `payload/` y sus dos contadores). LucAs sigue en 17 llamadas y dAVE
en 20 funciones. El código de la frontera no cambió por sotTrace: sí por HTTP,
y está dicho abajo.

**Decisiones que conviene conocer.**

- *sotTrace lee, no recibe.* El pedido hablaba de anillos desde cada fuente.
  Las fuentes ya tenían su página de eventos, con un solo escritor. `sot_trace`
  las mapea en solo lectura y lo despierta un tic: así la frontera no tiene un
  canal más, no espera a nadie y no cambió una línea. El costo es que entre dos
  lecturas una fuente puede pisar eventos; cuando pasa, queda dicho.
- *El número vuelve a 1 en cada arranque.* `sot_trace` no tiene disco ni
  memoria entre arranques. Lo que ordena entre arranques es el número de montaje
  que pone `sotfs` y la posición en sotDB. El montaje no entra en la cadena: lo
  pone otro PD, después.
- *El slot HTTP es nuevo (el 5), y de producción.* No se cambió el protocolo de
  ningún slot que ya existía: toda la batería anterior sigue igual.
- *El límite de 292 bytes se quedó.* Es lo que entra en una cápsula. Agrandarlo
  toca el formato de las cápsulas, que está congelado. HTTP con ese límite
  sirve para clientes de máquina, no para un navegador, y está dicho.
- *La respuesta a un `HEAD` va sin `Content-Length`.* Más estricto que la
  norma. Así "qué forma tiene la respuesta" depende del pedido y lo puede decir
  una tabla de sesión de cuatro renglones.
- *Tres cambios en `gate.c`, los tres para cualquier protocolo.* (1) Si el
  protocolo no numera sus respuestas y el slot debe una, el gate no contesta
  nada por su cuenta: corta. Vale para HTTP y para RESP. (2) Un señuelo puede
  ser "lo último": el gate lo manda y cierra. (3) Un protocolo puede contestar
  algo antes de cortar lo que no se pudo delimitar. Ninguno es un
  `if (protocolo == ...)`: son dos campos y un valor del descriptor.
- *La carga de un señuelo se guarda para los cuatro protocolos*, no solo para
  HTTP. Va por el anillo de evidencia que ya existía, como una tercera clase.
- *Cada señuelo es una interfaz más de lwIP sobre la misma placa.* El TTL del
  perfil se pone a la salida, a todo lo que sale con esa dirección, y ya no
  conexión por conexión.

**Defectos propios que aparecieron.**

- *Nadie limitaba quién lee la página de eventos de la frontera.* Un defecto
  plantado nuevo (un slot que la mapea en solo lectura) no lo detectó ninguna de
  las 22 invariantes: como la página es del gate, el camino "pasaba por el
  gate". Ahí están los primeros bytes de lo que manda cada cliente de cada
  slot. En el SDF real nadie de más la mapeaba; lo que faltaba era la
  comprobación. La invariante I23 ahora fija la lista de lectores de cada
  página de eventos.
- *En RESP, el gate podía contestar fuera de orden.* Con un pedido sin
  contestar, una negativa o un señuelo a un segundo pedido salía enseguida, y
  el cliente se lo asignaba al primero. Apareció al pensar HTTP. Es el cambio
  (1) de arriba.
- *`trace tail` cortaba por el lado equivocado.* Si los renglones pedidos no
  entraban en la respuesta, quedaban afuera los más nuevos. Ahora, los más
  viejos.
- *El cambio de perfil figuraba como del slot 0.* Su evento trae un número en
  el campo del slot; no es de ningún slot.
- *El verificador no sabía que el kernel también escribe en el serie.* En
  RISC-V el kernel de depuración deja avisos en medio de un renglón. Con eso, 9
  de 263 renglones de un paquete llegaban rotos y el paquete se daba por malo.
- *En las pruebas:* el puerto 8080 era "el puerto que no tiene slot" en dos
  casos de `gate_test`, y el servidor de notas atiende de a un cliente, así que
  preguntarle por otra conexión con una abierta no contesta.
- *Una carrera en `desktop_apps_qemu.py`, que apareció en el cierre.* La prueba
  abría la terminal del invitado apenas contestaba su servidor, sin esperar a
  que el cliente de demostración abriera sus dos ventanas. Las flotantes se
  ubican por orden de llegada: con la máquina cargada la terminal llegaba
  primero, quedaba en otro lugar y diez comprobaciones miraban píxeles
  equivocados. Falló en la corrida de cierre (las dos arquitecturas a la vez,
  recién compiladas) y pasaba sola. Ahora espera a que esa ventana esté.

### 7.17 v1.4.0: programas de verdad

**Qué cambió.**

| Antes (v1.3.0) | Ahora |
|---|---|
| en la nanoVM, una terminal y un visor de imágenes | además `nano`, `htop`, `lsof`, `ip` y `ss`, de Alpine, sin modificar. Su ramdisk pasó de una ventana de 16 MiB a una de 32 |
| `slot 1 reset` existía como otro nombre de `start` | es lo mismo, y ahora está probado como "puesto desechable": lo escrito adentro no sobrevive |
| un solo reparto del mosaico; las ventanas no cambiaban de tamaño | tres repartos, división móvil, promover, y tamaño con el teclado o el puntero |
| dAVE: 20 funciones, un programa (un medidor Modbus) | 27 funciones, dos programas: se sumó un micro-servicio HTTP con datos, reubicaciones, argumentos y entorno |
| Shadow Twin auditaba tres slots, todos LucAs | cuatro: el gemelo del slot 6 es otro dAVE |
| 39 PDs (36 en RISC-V), 6 slots | 43 (36), 7 slots. En RISC-V no cambia la cantidad: el slot 6 es de Windows |
| `check_sdf.py`: 112, 90 y 12 defectos plantados | 120, 91 y 12 |
| CBMC: 663 casos y 51 defectos plantados; la etapa de HTTP y sotTrace, sin verificación acotada | 900 y 74: se sumaron HTTP, su sesión y sotTrace, y la escena de Z Server con 12 ventanas |

**Qué no cambió.** Ningún valor congelado: `contracts-1.0.txt` ganó los
renglones de las teclas y los atajos nuevos. LucAs sigue en 17 llamadas. Las 20
funciones de dAVE de v0.9 conservan su número. `z_wm` no mapea nada nuevo, y el
plano de Z Server es el mismo.

**Decisiones que conviene conocer.**

- *Z Server v2 es solo política.* El pedido era mosaico, tamaño y atajos con
  `z_wm` ciego a píxeles. No hizo falta darle nada: un atajo le llega como el
  número de una tecla y un arrastre como las coordenadas que ya recibía. En
  `z_core` cambió el pase de seis teclas.
- *Lo que `z_wm` tiene que recordar viaja con cada ventana.* El reparto, la
  división y el orden se guardan en las marcas que `z_core` ya le devolvía a un
  `z_wm` reiniciado. No se tocó ningún campo de los contratos.
- *El servicio de Windows va en un slot nuevo.* El slot 4 sigue siendo el
  medidor Modbus con su perfil de señuelo: toda la batería anterior pasa igual.
- *La superficie de dAVE creció, y está auditada.* Siete funciones, al final
  de la lista. Tres son stubs que contestan algo fijo. Ninguna le da al
  programa un canal, una región ni un reloj.
- *Los argumentos y el entorno son constantes del armado.* No hay quien los
  cambie en ejecución.
- *`wev` no entró.* La consigna era sumar un tercer programa con ventana si
  entraba limpio. Crea su ventana y falla contra el puente. Hacerlo andar era
  agrandar `wayland_bridge`.
- *El slot 5 sigue sin gemelo.* Se podía sumar con el mismo `audit_http.c`; se
  dejó para no sumar dos PDs más en las dos arquitecturas en este hito.

**Defectos propios que aparecieron.**

- *Una suma que desbordaba en la división del mosaico*, con un corrimiento
  enorme. La encontró la prueba de host antes del primer commit.
- *Dos defectos plantados que ninguna prueba veía* (un puntero absurdo en el
  arrastre, y que un `z_wm` reiniciado olvidara el reparto). Se agregaron los
  casos.
- *El oráculo de Shadow Twin tenía lugar para tres contratos.* Con el cuarto
  arrancaba diciendo "oráculo AUSENTE". Lo mostró el primer arranque.
- *`sotsh` pierde lo que se tipea mientras espera a un slot.* Toma de a un
  pedido; durante los dos segundos que el VMM tarda en contestar un reinicio,
  las teclas no se guardan. No se cambió: quedó anotado.
- *La sesión de trabajo se cayó una vez* porque un `cbmc` sin tope de memoria
  llegó a 9,8 GB. `tests/cbmc/run.py` ya limitaba cada caso a 2 GB; lo que
  faltaba era no correrlo nunca por fuera de él.

### 7.18 v1.5.0: sotWeb

**Qué cambió.**

| Antes (v1.4.0) | Ahora |
|---|---|
| el operador tenía `sotsh` y `mercury-ui`, en la pantalla de la máquina | además un panel web, en el puerto 9090 de la dirección de producción (`127.0.0.1:59090` en QEMU) |
| de la red solo se llegaba a `mercury_gate` | también a `sot_web`, que le puede pedir cinco cosas a `sotsh_orch`. Está cerrado hasta `web token` |
| `check_sdf.py`: 23 invariantes; 120, 91 y 12 defectos plantados | 24; 136, 107 y 12. I2, I7, I16 e I23 nombran a `sot_web` |
| 43 PDs (36 en RISC-V) | 44 (37) |
| `sotsh` no podía reiniciar `z_wm` | `zwm restart`; y `web token`, `web off`, `web status` |
| sotTrace: sus últimos registros estaban solo en la memoria de `sot_trace` | además los publica en una página de solo lectura (`mr_trace_tail`), que lee `sot_web` |
| `trace export` salía por el serie | también hacia el panel (`trace export web`), con los mismos renglones y la misma firma |
| 3 clases de evento de `sotsh_orch` en sotTrace | 6: se suman `WEB-ACCION`, `WEB-RECHAZADA` y `WEB-SIN-TOKEN`; y `WM-REINICIO`, de `z_core` |
| lwIP: un puerto de escucha por slot | uno más, con su parte de cada fondo de memoria sumada a la de los slots |

**Qué no cambió.** Los formatos congelados (`tests/check_frozen_contracts.py`):
los cuatro tipos de evento son números nuevos al final, y el paquete forense es
el mismo. LucAs sigue en 17 llamadas y dAVE en 27 funciones. El camino de un
mensaje a un slot no toca nada de esto. El perfil sin escritorio no tiene
panel.

**Decisiones que conviene conocer.**

- *El que lee la red no tiene autoridad, y el que tiene autoridad no lee la
  red.* `sot_web` manda doce bytes con un número de acción; la orden la arma
  `sotsh_orch` con una tabla. No viaja texto: no hay comando que inyectar.
- *El token no está en `sot_web`.* Le llega su hash. Igual lo ve pasar en cada
  pedido, y lo dice la sección 6: un `sot_web` comprometido no necesita token.
- *El panel arranca cerrado.* La consigna pedía un token generado en el
  arranque y visible solo en `sotsh`. Se fue un paso más: hasta que el operador
  no lo pide, `sot_web` no tiene contra qué comparar y no atiende.
- *Sin TLS.* Un panel de administración por HTTP en claro es un límite serio, y
  está dicho primero en la sección 6. La alternativa era sumar una biblioteca
  de criptografía de terceros, entera, al único PD del operador que lee bytes
  de la red.
- *El mapa de capacidades se genera del SDF en el armado* y viaja en el ELF. No
  se mide en ejecución: en Microkit no hay a quién preguntarle.
- *Cada acción se comprueba por la red.* La prueba no le cree al panel que el
  slot quedó en solo lectura: le escribe al slot y mira que no pase.
- *El paquete forense usa el mismo formato, byte por byte*, para que lo lea la
  herramienta que ya existía.

**Defectos propios que aparecieron.**

- *`check_sdf.py` falló apenas se agregó el PD*, como tenía que fallar: "hay un
  camino de la red a un slot que no pasa por `mercury_gate`". No se relajó la
  invariante para que pasara: se la reescribió diciendo cuál es el segundo
  camino, y se agregó la I24 para acotarlo.
- *El primer arranque no abría el puerto*: lwIP tenía lugar para un puerto de
  escucha por slot, exacto. De ahí salió darle al panel su parte de cada fondo,
  para que una descarga larga no le saque memoria a la respuesta de un slot.
- *Tres defectos plantados que la prueba del parser no veía.* Dos eran cambios
  que otra regla tapaba (se quitó una comprobación redundante); el tercero, el
  largo máximo de una ruta, no tenía un caso justo en el límite.
- *`net_stack` le devolvía "todo bien" a lwIP después de abortar una conexión
  que no se había podido cerrar.* Es un camino raro (hace falta que falte
  memoria justo al cerrar), y estaba desde v0.2 en el camino de los slots. Se
  vio al repasar a mano el código nuevo del puerto de gestión, que repetía el
  patrón. Los dos devuelven ahora lo que lwIP pide. Ninguna prueba lo ejercita.
- *Dos cosas que solo un navegador de verdad mostró.* La página pedía un ícono
  que no existe (un 404 en cada carga), y cuando el operador cerraba el panel
  con `web off` seguía mostrando el último estado en vez de volver al aviso.
  La prueba por HTTP a mano no podía ver ninguna de las dos; salieron la
  primera vez que corrió la del navegador.
- *Dos esperas fijas en pruebas viejas* (`sotdb_faults_qemu.py` y
  `nanovm_apps_qemu.py`) fallaron con la máquina ocupada al cerrar v1.4. Ahora
  esperan lo que tienen que ver.

### 7.5 Cosas que conviene saber antes de confiar en esto

- **Se probó en una sola máquina** (Fedora, QEMU 11.1.4, emulación TCG) el
  2026-12-30, v0.4.0 incluida; v0.5.0 (las dos arquitecturas) entre el
  2026-12-30 y el 2026-12-31; y v0.6.0 a v1.3.0 (las dos) el 2026-12-31; y v1.4.0 el 2027-01-01. No hay
  hardware real ni otra versión de QEMU.
  Las pruebas en QEMU dependen del tiempo: con la máquina cargada por otros
  procesos algunas comprobaciones fallan y al repetirlas pasan
  (`tests/README.md`).
- **Nada tiene verificación formal** y la configuración del kernel no hereda la
  de seL4 (`ARCHITECTURE.md`, sección 6).
- **Titular y licencia**: BASE4 Security, MIT, para el código nuevo y para lo
  heredado de sotOs y MercuriOS. Confirmado por el propietario el 2026-12-30.
- **Historia de git**: la rama `clementina-v0.1` parte del último commit del
  sotOs anterior y reemplaza su árbol entero. Ese commit lleva el tag anotado
  `archive/pre-clementina`; ahí siguen sotKernel, daVE, el orch anterior y `formal/`.
- **El invitado de sotHyper** (kernel e initrd) es un binario de terceros
  bajado de trustworthy.systems; se fijó el hash con el que llegó.
- **Dos hallazgos en sDDF**, presentes en 0.7.0 y en `main` al 2026-12-09: el
  driver virtio-gpu no compila (cabecera borrada) y el driver virtio-net escribe
  números de bit como si fueran máscaras al negociar features. Los borradores de
  los reportes están en `docs/upstream/`. **No se enviaron.**
- **`clang-format` no se corrió**: no está instalado en la máquina donde se hizo
  la migración. `.clang-format` está escrito pero sin probar contra el árbol.

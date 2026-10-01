---
tipo: componente
area: nucleo
tags: [componente, nucleo, sotkernel, libsot, migracion]
estado: completo
---

# sotKernel y libsot

**sotKernel** (`sotkernel/core`, ≤10 000 líneas en el núcleo de confianza) es el kernel propio de sotOs: reemplaza a seL4. Los programas lo usan a través de **libsot** (`sotkernel/include/sot/`, cabeceras sin dependencias) y del runtime **sotrt** (`sotkernel/rt`).

> **Sobre "verificado":** no se afirma verificación sin nivel. Cada módulo declara el suyo: **L0** tests y fuzz (con mutantes), **L1** CBMC, **L2** Frama-C.

## El modelo

- **Capacidades, arenas y BKL.** Los planificadores y el IPC corren hoy en **una sola CPU** (las demás CPU se levantan, atienden IPI y se detienen en `hlt`); el BKL y su protocolo de IPI/ack existen y se prueban con el estrés SMP (`smp_stress.c`) y el modelo TLA+, pero **todavía no envuelven las rutas reales del kernel** (ver `sotkernel/docs/tcb-budget.md`). Las operaciones van por una sola entrada (`SOT_SYS_OBJ`): `RETYPE2`, `COPY` (con badge), `CNODE_COPY`, `MAP`/`UNMAP`, `DEVFRAME`, `UT_SPLIT`/`UT_RESET`, `TCB_CONFIGURE`/`RESUME`/`SUSPEND`/`FLAGS`, `REGS_READ`/`WRITE`, `SAVE_CALLER`, `ISSUE` (puertos e IRQ).
- **Presupuestos que no vuelven.** `UT_SPLIT` es permanente; lo que se libera es lo construido (`UT_RESET`).
- **IPC nativo.** Un mensaje es un valor (`sot_msg_t`): palabras 0-2 por registros, el resto y las capacidades por el buffer IPC de cada hilo. Una entrada al kernel por llamada.

## libsot (cabeceras)

| Cabecera | Qué da |
|---|---|
| `slots.h`, `vareserve.h` | slots libres y rangos de direcciones |
| `mem.h` | frames, devframes, `sot_obj_new`, ventanas de lectura (`sot_peek_frame_r`) |
| `proc.h`, `spawn.h`, `cspace.h`, `stack.h`, `elf.h`, `load.h` | crear y lanzar procesos (dos fases: configurar, lanzar) |
| `space.h`, `guest.h` | páginas de un invitado: tabla, memoria, reciclaje con puesta a cero |
| `ipc.h` | mensajes (`sot_msg_*`) |
| `io.h` | puertos, IRQ, consola de depuración |
| `cpio.h` | lector de archivos `newc` |
| `types.h` | tipos, derechos, atributos de mapeo, registros, constantes del marco de fallo |

Todo con pruebas de host bajo ASan/UBSan (`tests/host/libsot`).

## sotrt y sotsys

- **sotrt**: arranque de un programa (pila de arranque, TLS estático del primer hilo, buffer IPC por hilo, constructores, salida).
- **sotsys**: la capa de llamadas de sistema que musl pide (`__sysinfo`): heap estático (brk y mmap anónimo), escritura a consola en trozos de 128 bytes (el kernel descarta lo que pase de eso), salida por el kernel.

## Cómo se construye

Build propio en `cmake/` (`environment.cmake`, `musl.cmake`, `cpio.cmake`). musl y lwIP se compilan desde sus fuentes; el único cambio a musl es el gancho de llamadas (`sotkernel/rt/musl/syscall_arch.h`).

## Estado de la migración (2026-10-01)

| Hito | Estado |
|---|---|
| M1 tipos · M2 IPC | hechos |
| M3 memoria (root, orch, drivers y invitados sobre libsot) | hecho |
| M4 root (partición de memoria y untypeds por su cuenta) | hecho |
| M5 fallos | **hecho:** IPC nativo y bucles de fallos con `sot_msg_t`; la respuesta completa la syscall en **una** entrada (`SOT_REPLY_SYSRET`) y el marco de registros llega en una **página compartida** (`SOT_OBJ_SET_FAULTFRAME`), ver abajo |
| M6 E/S (`sot/io.h`) | hecho |
| M7 limpieza | hecho: borrados `vendor`, `compat`, `kernel/`, `patches/{kernel,seL4,seL4_libs}` y el cmake-tool; build desde cero |

**Verificado en esta rama (`sotkernel/native-api`, publicada en `sotomayorlucas/sotOs`):** barrido de 30 gates con rc=0 sobre el árbol final; `musllibc` (musl v1.2.5) y `lwip` (savannah, mismo SHA) fijados a upstream en `deps.lock`; comentarios de `src/`, `dave/`, build y CI sin seL4 (los ADR, la evidencia y el paper lo conservan como historia).

**No hecho:** ninguna medición en una máquina física (las cifras de abajo son de un invitado KVM sobre un Linux real; el camino de arranque en metal está listo y ensayado en QEMU/UEFI, ver «Hardware real»).

## SOT_REPLY_SYSRET (M5)

Un `Reply` con etiqueta `SOT_REPLY_SYSRET` (0x53) y al menos una palabra, a un hilo que espera una falta de syscall en el formato de marco de falta, hace en el kernel: `rax` = palabra 0, `rip` += 2, `rcx`/`r11` reflejan `rip`/`rflags` como SYSRET, y el resto de registros queda como estaba. Sustituye a `WriteRegisters` + `Reply` en el camino rápido de LucAs (`sot_msg_reply_sysret` en `sot/ipc.h`). Cualquier otra etiqueta reanuda al hilo como lo dejó el manejador.

- **Pruebas (L0):** `sotkernel/root/root_main.c` con dos mutantes que deben fallar: `MUT_SYSRET_NO_ADVANCE` y `MUT_SYSRET_ANY_LABEL`; suite `qemu_test.sh` con 40 OK.
- **Medición** (`fastpath-gate`, invitado KVM sobre un Linux real): `getpid` 13 240 → 12 292 ciclos (−7 %), `sched_yield` 12 574 → 11 544 (−8 %).

## Página compartida del marco de falta (M5)

El manejador registra un frame escribible con `SOT_OBJ_SET_FAULTFRAME` (orch lo hace al entrar a `orch_fault_loop`, en `0x6e0000000000`). Cuando le llega una falta de syscall, el kernel escribe las 19 palabras del marco en ese frame (sin copia a espacio de usuario ni buffer IPC) y entrega un mensaje con la etiqueta marcada `SOT_FAULT_FRAME` y longitud 3; `sot__xfer` lo reconstruye como el mensaje de siempre. El kernel guarda solo el id de la capability y la resuelve con su época en cada uso (I5): si la arena del frame muere, o se borra la capability, o pierde el derecho de escritura, el mensaje llega por el buffer IPC. Registrar exige un frame con derecho de escritura.

- **Pruebas (L0):** `root_main.c` (rechazo de frame de solo lectura y de un endpoint, entrega por el frame, muerte de la arena del frame con el guest en espera) con `MUT_FF_NO_WRITE_CHECK` y `MUT_FF_STALE_USE`; suite `qemu_test.sh` con 42 OK; 30 gates en rc=0.
- **Medición con `fastpath-gate`** (ruta completa de LucAs): `sched_yield` 11 544 → ~11 370 ciclos (−1,5 %); `getpid` dentro del ruido.
- **Medición aislada** (`root/root_bench.c`, tres respuestas en un mismo arranque, KVM sobre bare metal, 12 corridas fijadas a una CPU; governor `powersave`, turbo activo, SMT sin desactivar): A original 1 713 ticks TSC · B `SOT_REPLY_SYSRET` 1 471 (−14,1 %) · C con página compartida 1 398 (−18,4 %); dispersión ≈ 4 %.

## Defectos corregidos al documentar

Al escribir la [[Indice|referencia de código]] aparecieron defectos reales, ya corregidos con una prueba cada uno (estado completo en [[Hallazgos de la documentación]]): la cola de espera de un endpoint que se agotaba con hilos muertos y paraba el kernel, `thread_set_prio` que duplicaba al hilo en dos colas, `SYS_YIELD`/`SYS_SLEEP` sin planificador (falta de página en anillo 0), `ut_reset` que olvidaba arenas, `TCB_START` que usaba registros viejos, un llamador de `Call` que quedaba colgado si el servidor tomaba otra, y varios en `libsot` y `sotrt`. Cada uno tiene un mutante (el kernel roto a propósito) que `qemu_test.sh` exige detectar; la suite da 60 comprobaciones. Quedan sin arreglar dos del modelo verificado con CBMC (buzón de shootdown lleno, `k_wake_all`) y la fuga de slots de pila en `sot_spawn_configure`.

## Hardware real

El kernel arranca también por **Multiboot2 + UEFI** (GRUB) y escribe en el **framebuffer** de la máquina, sin necesitar puerto serie. `tools/make_baremetal_iso.sh` genera una ISO para un pendrive con el benchmark; los resultados quedan en pantalla. Ensayado en QEMU con OVMF (1 y 4 CPU) leyendo el resultado de una captura de pantalla (`tools/baremetal_boot_test.sh`, parte de `qemu_test.sh`); **no probado en una máquina física**. Procedimiento y límites en [[Hardware real]] (`sotkernel/docs/baremetal.md`).

## CBMC de `k_delete` (L1, dirigido)

El paso inductivo no alcanza el defecto `MUT_DELETE_ORPHANS`: necesita tres capacidades (padre, víctima, hijo) y `MAX_CAPS` debe ser potencia de 2, así que 4, que no terminó en 25 min. `sotkernel/core/cbmc_delete.c` construye la cadena A > B > C con las operaciones reales y borra cualquiera de las tres; el kernel correcto verifica y el mutante se rechaza en segundos (`tools/check_cbmc_delete.sh`, integrado en `check_cbmc.sh`). Cota: esa forma de árbol, no una prueba general. CBMC está en `~/.local/opt/cbmc/usr/bin/cbmc`.

## Segunda placa de red (lwIP)

Con `tools/lwip-egress-apk-demux.sh` (dos virtio-net, egress `on` por `fw_cfg`) el guest hace `apk update` por la segunda placa contra un espejo local de Alpine: `OK: 5525 distinct packages`, `RC=0`, el servidor recibió el `GET`. El tráfico no sale a internet. Los gates `apk-net-*` solo arrancan una placa y con egress apagado, así que no ejercitan este driver. `just sensor` tampoco: usa una sola placa.


Para el detalle función por función de todo `sotkernel/` ver la [[Indice|referencia de código]] (y [[Hallazgos de la documentación]]).

Ver [[root]], [[orch]], [[Modelo de capacidades]], [[Gates]].

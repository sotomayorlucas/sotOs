# 3b · la API nativa de sotKernel y la migración de sotOs: diseño

Estado de partida (2026-09-30): sotKernel es el kernel por defecto, los gates corren sobre él, y la marca seL4 ya salió de los
**nombres** (3a: `seL4_*` → `sot_*`, `libsel4` → `libsotapi`, …). Pero sotOs sigue escrito contra el **modelo** de seL4: untypeds,
CNodes, slots, `vka`, `vspace`, `sotutils_configure_process`, registros de mensaje. `sotkernel/compat` (1014 líneas) traduce eso a
las syscalls de sotKernel, y `sotkernel/vendor/` (26 MB) existe solo para que ese modelo compile.

**3b es cambiar el modelo**: que sotOs hable el modelo de sotKernel (arenas, handles con época, IPC, portales) y que `compat/`,
`vendor/sot_libs`, `vendor/kernel/libsotapi` y `patches/` se puedan borrar. Este documento fija a dónde vamos, el orden, cómo se
verifica cada paso y las decisiones que hay que tomar antes de empezar. Las cifras salen de `grep` sobre `src/` (2026-09-30).

## 1. Qué pide sotOs hoy (medido)

Referencias a la API heredada por módulo (`sot_*`, `sotutils_*`, `vka_*`, `vspace_*`, `allocman_*`, `cspacepath_t`):

| Módulo | Refs | Símbolos distintos | Qué es |
|---|---:|---:|---|
| `src/orch` | 2170 | 151 | orquestador: procesos, cajas, red, disco, fallos |
| `src/lucas` | 1195 | 130 | LucAs: guests Linux/NT por fallos de syscall |
| `src/sotshell` | 663 | 14 | consola del operador (casi solo IPC) |
| `src/root` | 609 | 71 | tarea raíz: arranque, untypeds, spawn de servicios |
| `src/wayland-compositor` | 292 | 34 | |
| resto (16 módulos) | ~900 | | servicios chicos: sotfs, sto, procd, sotinit… |

Por tipo de uso (categoría por símbolo): **IPC 2060** (`SetMR/GetMR/MessageInfo/Call/Reply/Recv/Yield`), **tipos 1644**
(`CPtr`, `Word`, `UserContext`), **memoria 629** (`Page_Map`, `vspace_*`, `sotutils_map_page`, `vka_alloc_frame/untyped`),
**cspace 377** (`CNode_*`, `cspacepath_t`, `vka_cspace_*`), **hilos/procesos 266** (`TCB_*`, `sotutils_*process*`),
endpoints 94, IRQ/E-S 77, debug 23. Los 20 símbolos más usados son **el 60 %** de todo.

Consecuencia: el trabajo no es uniforme. IPC y tipos (≈60 %) se migran por **sustitución mecánica** a un vocabulario nativo de
forma casi idéntica; memoria, cspace y procesos (≈25 %) son **rediseño real** porque el modelo cambia; el resto es cola.

## 2. A dónde vamos: el modelo nativo

Lo que sotKernel ya tiene (kernel + `libsot`, 45 operaciones de `SOT_SYS_OBJ`, `sotkernel/include/sotk/abi.h`):

- **Arena** = unidad de memoria y de vida. Todo objeto (frame, TCB, endpoint, notificación, CNode, VSpace) vive en una arena;
  matar la arena mata todo lo que contiene. **Un proceso = una arena** (más presupuestos, `SOT_OBJ_ARENA`/`UT_SPLIT`).
- **Capability = handle con época** (no puntero): una cap a una arena muerta deja de resolver sola (invariante I5, verificado L0/L1).
- **IPC** con `info` (longitud | ncaps | label), 3 palabras en registros y buffer de 1 KiB; `sot_call/send/recv/reply/signal/wait`
  ya existen en `libsot/sot.h` (minúsculas: son las nativas; las `sot_Call`… con mayúscula son las heredadas renombradas).
- **Faltas como IPC** al manejador del hilo, con mensaje propio (hoy en el formato de seL4 por compatibilidad).
- **Portales** (F5) para el camino rápido servidor↔cliente.

### 2.1 La API propuesta (`libsot`, cabeceras en `sotkernel/libsot/`)

Cuatro cabeceras, C puro, sin asignación dinámica en la capa de syscalls:

1. **`sot/types.h`** — `sot_cap_t` (un `uint64_t` opaco: índice de slot), `sot_err_t`, `sot_rights_t`; fuera `seL4_Word`/`CPtr`
   (se usa `uint64_t`/`sot_cap_t`).
2. **`sot/ipc.h`** — `struct sot_msg { label; len; ncaps; w[]; caps[]; }` **por valor en la pila**, no registros virtuales globales
   (`SetMR/GetMR`): `sot_msg_init(label)`, `sot_msg_put(&m, v)`, `sot_msg_get(&m, i)`, `sot_call(ep, &m)`, `sot_recv(ep, &m)`,
   `sot_reply(&m)`, `sot_reply_recv(ep, &m)` (una sola entrada al kernel para el bucle de servidor), `sot_poll`, `sot_yield`.
3. **`sot/mem.h`** — el reemplazo de `vka`+`vspace`+`sotutils`: `sot_arena_create(budget, pages)`, `sot_obj_new(arena, type, n)`,
   `sot_map(space, va, frame, rights)`, `sot_unmap`, `sot_space_new(arena)`, `sot_frame_addr(frame)` (DMA). Un **asignador de
   direcciones virtuales** por espacio (`sot_vm_reserve/alloc/free`) en `libsotos`, no en el kernel.
4. **`sot/proc.h`** — `sot_proc_spawn(const sot_proc_cfg *)`: una llamada que crea arena, espacio, cspace con las caps pedidas, carga
   el ELF, arma pila/auxv, configura el hilo y lo lanza. Reemplaza `sotutils_configure_process_custom` + `elf_load` +
   `stack_write` + `spawn_process`. `sot_thread_*` para hilos dentro de un proceso.

Y `libsotos` (user space, sobre las anteriores): asignador de VA, `sot_proc`, reserva de cslots.

### 2.2 Dos decisiones de fondo que cambian el rendimiento (no son renombrados)

- **LucAs sin `ReadRegisters/WriteRegisters` por syscall.** Hoy cada syscall de un guest cuesta: falta → `ReadRegisters` →
  despachar → `WriteRegisters` → `Reply` (3 invocaciones al kernel, cada una decodificada en user space por `compat`).
  Nativo: el kernel deja el **marco de registros del guest en una página compartida** con el manejador y la respuesta es
  `sot_reply` con el valor de retorno en un campo: **una** entrada por syscall. Toca `src/lucas/fault_loop.c` (y `dave`).
- **Bucle de servidor con `sot_reply_recv`.** Las 308 `Reply` + 40 `Recv` de los servidores pasan a una sola llamada.

**Estado de M5 (hecho, medido L0).** El marco de registros ya llega al manejador en los mensajes de la falta (el camino rápido no pasa por `ReadRegisters`), y la respuesta completa la syscall en **una** entrada: un `Reply` con etiqueta `SOT_REPLY_SYSRET` y la palabra 0 como resultado pone `rax`, adelanta `rip`, refleja `rcx`/`r11` y deja el resto (`sot_msg_reply_sysret`). Sustituye a `WriteRegisters` + `Reply` en el camino rápido de LucAs. Prueba en `sotkernel/root/root_main.c` con dos mutantes (`MUT_SYSRET_NO_ADVANCE`, `MUT_SYSRET_ANY_LABEL`). Medido con `fastpath-gate` (ruta completa de LucAs, incluido el despacho) como invitado KVM sobre un Linux real: `getpid` 13 240 → 12 292 ciclos (−7 %), `sched_yield` 12 574 → 11 544 (−8 %). **Página compartida (hecha).** `SOT_OBJ_SET_FAULTFRAME` (46): el manejador registra un frame escribible y el kernel escribe ahí las 19 palabras del marco de una falta de syscall (etiqueta con `SOT_FAULT_FRAME`, longitud 3 en el mensaje) en vez de copiarlas al buffer IPC; `sot__xfer` las devuelve como el mismo mensaje, así que LucAs no cambió. El kernel guarda solo el id de la capability y lo resuelve con su época en cada uso: si la arena del frame muere, o la capability se borra o pierde el derecho de escritura, el mensaje llega por el camino anterior. Pruebas (L0) en `root_main.c` con dos mutantes (`MUT_FF_NO_WRITE_CHECK`, `MUT_FF_STALE_USE`). Medida con `fastpath-gate`: `sched_yield` 11 544 → ~11 370 ciclos (−1,5 %), `getpid` dentro del ruido. Aislando solo el mecanismo (sin el despacho de LucAs) con `root/root_bench.c`, las tres respuestas en un mismo arranque:

| Respuesta | KVM sin aislar | KVM aislado | Laptop física (UEFI) |
|---|---|---|---|
| A. original (`REGS_WRITE` + `Reply`) | 1 713 | 4 110 | 3 822 |
| B. `SOT_REPLY_SYSRET` | 1 471 (−14,1 %) | 3 527 (−14,2 %) | 3 236 (−15,3 %) |
| C. + página compartida | 1 398 (−18,4 %) | 3 365 (−18,1 %) | 3 042 (−20,4 %) |

Mediana de ticks de TSC por syscall de guest (falta + `Recv` + respuesta + reanudación), `root/root_bench.c`. «KVM sin aislar»: 12 corridas fijadas a una CPU, governor `powersave`, turbo activo. «KVM aislado» (`tools/bench_isolated.sh`): 20 corridas, governor `performance`, turbo apagado, rango de medianas entre corridas 4 096..4 254 (≈4 %). «Laptop física»: Core Ultra 7 155H arrancada desde un pendrive (`build/sotk-bench.iso`), una sola corrida, foto de la pantalla. **La mejora relativa es estable en las tres (−14 a −15 % para B, −18 a −20 % para C); las cifras absolutas dependen de la frecuencia del núcleo** (TSC a frecuencia fija: el turbo apagado o un arranque sin gestor de frecuencia cuestan más ticks). Que la física (3 822) quede cerca de la aislada (4 110) es coherente con que arranque sin turbo, pero no está comprobado: faltan las líneas `timer overhead` y `null syscall` de esa máquina. La meta de diseño (<2000) se refería a esta ida y vuelta, que ya queda en ~1 400 ticks.

Ambas son medibles con `micro_baseline`/`fastpath-gate` (en seL4 el gate de fastpath midió ≈15 900 ciclos para un `sched_yield` de guest; en sotKernel aún no está medido; meta de diseño <2000).

## 3. Orden de migración (cada hito termina en gates verdes)

Regla: **un hito se cierra cuando el barrido de gates no pierde ninguno que pasara antes** (línea base: `sotkernel/tools/run_gates_parallel.sh`,
comparación contra la corrida anterior) y `just build` sale limpio sin warnings nuevos. Cada hito es un commit (o serie) reversible.

| Hito | Qué | Tamaño | Riesgo |
|---|---|---|---|
| **M1** · tipos | `sot_word_t`→`uint64_t`, `sot_cap_t`→`sot_cap_t`, `sot_err_t`→`sot_err_t`, rights; cabecera `sot/types.h`; script de sustitución como `rename_namespace.py` | mecánico, ≈1600 refs | bajo |
| **M2** · IPC | `MessageInfo_new`/`SetMR`/`GetMR` → `sot_msg_*` por valor; `Call/Send/Recv/Reply/Yield` → `sot_*` nativas; `sot_reply_recv` en los bucles de servidor. `compat` deja de decodificar IPC | ≈2000 refs, semimecánico (el buffer de MRs implícito se vuelve explícito: hay que tocar cada función que lee MRs tras un `Recv`) | **medio**: es donde se pierden bugs de orden de lectura |
| **M3** · memoria | `vka_alloc_*`/`vspace_*`/`sotutils_map_page`/`dup_and_map` → `sot_obj_new`/`sot_map` + `libsotos` (VA). **Se borran** `allocman`, `vka`, `vspace`, `utspace_sotk` | 629 refs, rediseño | **alto**: orch usa el asignador en todas partes; aquí se ve el costo de las arenas bump (sin reciclaje por objeto) |
| **M4** · procesos | `sotutils_configure_process_custom`/`spawn`/`elf_load` → `sot_proc_spawn`; `root` deja de manejar untypeds (recibe presupuestos) | 266 refs + `src/root` casi reescrito | alto |
| **M5** · guests | protocolo de fallos nativo con marco compartido (2.2); `dave`/LucAs/`fault_loop` | `src/lucas` 1195 + `dave` | **alto**, pero es la ganancia de rendimiento |
| **M6** · E/S | IOPort/IRQ/DMA/DebugPutChar → `sot/io.h` | 100 refs | bajo |
| **M7** · limpieza | borrar `sotkernel/compat`, `vendor/sot_libs`, `vendor/sotruntime`, `vendor/kernel`, `patches/kernel`, `patches/seL4_libs`; build propio sin `sot_tools/cmake-tool` heredado | — | medio: el sistema de build aún viene del cmake-tool |

Orden y dependencias: M1 → M2 → (M3 ∥ M6) → M4 → M5 → M7. M1 y M2 se pueden hacer **módulo por módulo** (primero `sotshell`, `sto`,
`sotfs`, `sotcron`: servicios chicos que solo hacen IPC) para fijar el patrón antes de tocar `orch`/`lucas`.

## 4. Cómo se verifica

- **Barrido de gates por hito** (paralelo en `bwrap`, 2 VMs a la vez en esta máquina de 14 GB; ver `feedback` sobre OOM: los trabajos pesados
  se lanzan con `~/.local/bin/sotk-detach`, fuera del scope del terminal).
- **Línea base de seL4** ya no hace falta para comparar (todos los gates que fallan acá fallaban allá y se documentaron); queda
  `build-sel4-archive/` solo como referencia.
- **Por hito, una prueba de que lo borrado ya no se usa**: `grep` de los símbolos retirados = 0 en `src/`, `dave/`, `include/`.
- **M5 además**: `fastpath-gate` y `micro_baseline` con el costo por syscall de guest antes/después (es la razón de ser del hito).
- El kernel sigue con su batería (`qemu_test.sh`, CBMC, difftest): M3/M4 **no cambian el kernel**, salvo añadir `sot_reply_recv`
  (M2) y el marco compartido (M5), cada una con su prueba y su mutante.

## 5. Decisiones que necesito de Lucas antes de M2

1. **¿`sot_cap_t` como slot (índice en un cspace por proceso) o como handle con época visible al usuario?** El kernel ya es
   handle+época por dentro; exponerlo quita la clase de bug "slot reutilizado" en user space, pero cambia el tamaño y la comparación
   de caps en ~1600 sitios. Recomiendo **slot opaco** (mismo tamaño que hoy) y dejar la época dentro del kernel.
2. **¿Se mantiene "un proceso = una arena" con asignación bump sin reciclaje por objeto?** orch libera y reasigna miles de frames
   (`vka_free_object` hoy es un no-op). Si M3 necesita reciclaje, el kernel debe ganar **liberación de objeto** (hoy solo revoke de
   toda la arena); eso sí toca la spec y CBMC. Recomiendo **medir primero** en M3 cuánta memoria filtra un boot largo antes de decidir.
3. **Sistema de build.** `sot_tools/cmake-tool` (1.3 MB) es maquinaria heredada (init-build, `projects/*` por symlink, generación
   de config del kernel). Reemplazarlo por un CMake propio es M7; ¿lo querés dentro de este proyecto o como paso separado?
4. **musl.** `libsotmuslcsys` (syscalls de musl → `sot_*`) es el otro consumidor del modelo heredado; hay que reescribirlo sobre
   `sot/*` dentro de M3/M4 (los binarios de sotOs enlazan musl). ¿Se acepta mantener musl como libc, o el plan de F4 prevé otra?
5. **Ritmo.** M1+M2 sobre los servicios chicos es seguro de hacer ya. M3–M5 son semanas de trabajo con los gates como única red; ¿se
   hacen en rama aparte con el barrido completo por hito, o directo en `sotkernel/f0`?

## 6. Lo que este diseño NO resuelve (para no prometerlo)

- No reemplaza seL4 **como kernel** otra vez (eso ya está): reemplaza el **modelo de programación** de user space.
- No da verificación formal de user space; el alcance sigue siendo el de `tcb-budget.md` (L0/L1/L2 por módulo del kernel).
- No elimina la dependencia de **musl, lwIP, BearSSL, Python**: son terceros y se quedan en `external/`.
- Las cifras de rendimiento objetivo (2.2) son metas de diseño, no medidas; se verifican en M2 y M5.

## Medición para M3 (pool de objetos)

Traza `-DSOTK_TRACE_POOL=N` (cada N s: marca de agua `ks_nextfree` y arenas). Boot completo con el demo por defecto hasta
`POWEROFF` (~20 s): **440 MiB de 2048 MiB usados, 56 arenas**, sin reciclaje por objeto. Para una sesión de demo el consumo cabe
con holgura; lo que falta medir es una sesión larga (apt/pip) para decidir si el kernel necesita liberar objetos sueltos.

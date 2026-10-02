---
tipo: referencia-codigo
area: referencia-codigo
tags: [referencia, codigo, hallazgos, defectos]
estado: completo
---

# Hallazgos de la documentación

Qué apareció al documentar cada función y al revisarla contra el código (ocho agentes escribieron las notas y cuatro revisaron una muestra amplia de ellas; ver [[Indice]]). Los defectos salieron de leer el código; luego se corrigieron los que eran reales, cada uno con una prueba (ver el estado en la tabla). Los demás son comentarios o scripts que no dicen lo que hacen.

## Defectos del código: estado

Los hallazgos salieron de leer el código. Los marcados «arreglado» se corrigieron después, cada uno con una prueba que falla si se reintroduce el defecto (un **mutante**: el kernel roto a propósito con `-DMUT_*`, que `sotkernel/tools/qemu_test.sh` exige detectar) o una prueba de host.

| # | Dónde | Qué pasaba | Estado |
|---|---|---|---|
| 1 | `ipc.c` (`wq_push`) | la cola de espera de un endpoint se llenaba de nombres de hilos muertos o duplicados y el `KASSERT` paraba el kernel (reproducido: 80 receptores encolados y matados) | **arreglado**: se encola una sola vez y una cola llena descarta los nombres no vivos. Mutante `MUT_WQ_NO_COMPACT` (termina en `PANIC`) |
| 2 | `sched.c` (`thread_set_prio`) | dejaba al hilo duplicado en dos colas de prioridad; `TCB_CONFIGURE` repetido llenaba la cola y paraba el kernel (reproducido) | **arreglado**: mueve su única entrada. Mutante `MUT_SETPRIO_STALE` (`PANIC`) |
| 3 | `syscall.c` (`SYS_YIELD`/`SYS_SLEEP`) | sin planificador, falta de página en anillo 0 (reproducido) | **arreglado**: `Yield` devuelve 0 y `Sleep` `-ENOSYS`. Programa de anillo 3 `prog_nosched`, mutante `MUT_NOSCHED_YIELD` (`PANIC`) |
| 4 | `objs.c` (`ut_reset`) | olvidaba arenas que no pudo terminar y devolvía 0 (reproducido: presupuesto perdido) | **arreglado**: las conserva y devuelve `-EBUSY`; también reapea las en `DYING`. Mutante `MUT_UT_RESET_FORGETS` |
| 5 | `objs.c` (`SOT_OBJ_REAP`) | no comprobaba la época del slot | **guarda agregada, sin prueba**: con las operaciones actuales no se puede construir un slot viejo (las capacidades de arena no se copian), así que no es alcanzable |
| 6 | `objs.c` (`REGS_READ`/`REGS_WRITE`) | el comentario decía «solo si espera a su manejador de faltas»; el código acepta cualquier hilo que no sea el llamador | **comentario corregido**: es seguro mientras el planificador corra en una CPU; con varias CPU hay que restringirlo |
| 7 | `objs.c` (`TCB_START`) | no reiniciaba `regs_valid`: arrancaba en los registros escritos antes (reproducido) | **arreglado**. Mutante `MUT_TCB_START_KEEPS_REGS` |
| 8 | `objs.c` (`MAP` + `REMAP`) | «desmapea antes de validar» | **no alcanzable**: tras desmapear el mapeo viejo las validaciones siguientes no pueden fallar (mismas páginas, tablas ya creadas) |
| 9 | `objs.c` (`IRQ_BIND`) | no guardaba nivel/polaridad en el slot | **arreglado, sin prueba**: no se puede observar desde anillo 3. El comentario de `IRQ_CLEAR` también estaba mal (la línea queda libre) |
| 10 | `ipc.c` (`do_recv`) | al tomar una Call nueva sin haber respondido la anterior, el llamador previo quedaba bloqueado para siempre (reproducido) | **arreglado**: recibe `-EPIPE`. Mutante `MUT_RECV_KEEPS_REPLY` |
| 11 | `kern.c` (`k_arena_kill`) | si el buzón de la CPU está lleno, la publicación se pierde | **no arreglado**: es del modelo verificado con CBMC (cota `MAX_MBOX`); cambiarlo exige repetir la verificación |
| 12 | `kern.c` (`k_wake_all`, `k_sleep_on`) | descartan sin avisar si no caben | **no arreglado**: ídem |
| 13 | `guest.h` (`sot_guest_elf_load`) | tras un fallo tardío entregaba páginas sin poner a cero a la lista de reciclado, y contaba un segmento antes de escribirlo | **arreglado**. Prueba de host `guest_test` (falla en el código viejo) |
| 14 | `cpio.h` (`cpio_get_file`) | el puntero devuelto podía pasar hasta 3 bytes del final del archivo | **arreglado**. Prueba de host `cpio_test` (falla en el código viejo) |
| 15 | `spawn.h` (`sot_spawn_configure`) | los slots de las páginas de pila y del IPC buffer no se registran: el padre no puede liberarlos | **no arreglado**: sin efecto práctico hoy (orch nunca destruye ni recrea procesos nativos); exige guardar los slots en `sot_proc_t` |
| 16 | `rt/src/start.c` | TLS que no cabe: arranque silencioso sin `%fs`; destructores corridos dos veces | **arreglado**: termina con un mensaje (127); los destructores corren una vez. Sin prueba dedicada |
| 17 | `memmap.c` (framebuffer) | guarda `size >= 8+21` leía un byte de más | **arreglado** |
| 18 | `main.c` (`cmdline_uint`) | `xcpus=3` coincidía con `cpus` | **arreglado** (la clave empieza una palabra; valor acotado). Sin prueba dedicada |
| 19 | `fbcon.c` | un `\n` en la última fila limpiaba la pantalla en el acto | **arreglado** (limpia cuando el siguiente carácter necesita fila). Sin prueba dedicada |

## Comentarios y scripts que no dicen lo que hacen

- `abi.h:205` dice «sotboot»; la constante `0x746F6F62736F74` lee «tosboot» (little-endian).
- `types.h:50`: `sot_UserContext` dice seguir el orden de `struct sot_regs`; `rip/rsp/rflags` van primero en una y al final en la otra (la conversión la hace `src/lucas/gt.h`, campo por campo).
- `stack.h:223` menciona `phdr_fill`, que no existe. `ipc.h` (comentario de `CS_IRQ`) describe campos que el código no usa así (`obj = gsi`, `cid = 1|0`, `gen` con nivel y polaridad).
- `uspace.c:2`, `uspace.h:1`, `uspace.c:180-182`, `user_prog.S:129,348` hablan de «PML4[0] del kernel» y de identidad bajo `USER_BASE`; el código copia `[256..511]` y ya no mapea nada bajo `USER_BASE`. `idt.c:40` dice «shootdown.c» (la función está en `bkl.c`).
- `memmap.c` (cabecera): «solo PVH»; ya no. En PVH no se copia la línea de comandos ni se llena `fbinfo`, así que `cpus=N` solo funciona con Multiboot2.
- `tools/qemu_test.sh` (bloque KVM): la guarda del portal (< 3000 ciclos) nunca puede hacer fallar el script, porque `RC` se reescribe antes de los dos `expect`.
- `tools/check_cbmc.sh`: título «cuatro núcleos rotos» con cinco mutantes y una línea muerta (`bash -c 'exit 0'`).
- `tools/run_gates_parallel.sh`: monta `$SLOTS/empty.conf` sin crearlo y siempre sobre `build/images`.
- `tools/loc.py`: en `.S` descarta todo desde `#`, así que las directivas de preprocesador no cuentan en el límite de 10 000 líneas.
- `spec/arena_spec.py` difiere del C en cosas que el fuzzer no alcanza: `arena_create` admite 64 arenas (el C, 63), `wake_all`/`ipi_handler` no validan ids fuera de rango, `arena_kill` no satura la época.
- Código muerto: `uas_cr3`, `boot_frozen`, `CAP_OFF`, `sot_proc_t.fault_ep`, `sot_guest_peek` (solo tests), el estado `TS_DEAD` (nadie lo asigna).

## Observaciones menores

- `sys_mmap` (`rt/src/sys.c`): `pages*PAGE > morecore_top` es la guarda contra el underflow de `morecore_top - pages*PAGE`; ignora `prot`, `addr` y `MAP_FIXED`, y `munmap` no hace nada.
- `sot_space__insert`: las tumbas solo se recuperan al insertar con sondeo que llegue a una vacía; con mucha rotación la tabla puede llegar al 3/4 de carga con pocos vivos.
- `sot_msg_nbrecv`: un mensaje real con badge, longitud y etiqueta en 0 se confunde con «nada en cola».
- `acpi_find_cpus` no valida el checksum extendido del RSDP v2; `calibrate_pit` espera sin límite.

## Ya corregido durante esta tarea

- `memmap.c:80` (guarda de la etiqueta de framebuffer, #17).
- `justfile`: `test-sotkernel-diff` no corría el mutante `DELETE_ORPHANS` (el diferencial lo rechaza: `difftest.py --mutant DELETE_ORPHANS`, comprobado); ahora lo corre.
- `ipc.h`: el comentario de `sot_msg_reply_recv` decía «en un paso»; son dos entradas al kernel (Reply, luego Recv).
- `tools/build_bench.sh`: la cabecera decía `build_root.sh`.
- `acpi.c`: el RSDP que da el cargador nunca se escaneaba (corregido antes, ver [[Hardware real]]).

Volver a la [[Referencia de codigo|referencia de código]] · [[sotKernel y libsot]] · [[Home]].

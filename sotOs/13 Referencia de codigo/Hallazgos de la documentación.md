---
tipo: referencia-codigo
area: referencia-codigo
tags: [referencia, codigo, hallazgos, defectos]
estado: completo
---

# Hallazgos de la documentación

Qué apareció al documentar cada función y al revisarla contra el código (ocho agentes escribieron las notas y cuatro revisaron una muestra amplia de ellas; ver [[Indice]]). **Todo esto sale de leer el código: nada de lo de abajo se reprodujo con un test**, salvo donde se dice. Los marcados «código» son defectos del programa; los demás son comentarios o scripts que no dicen lo que hacen. Ninguno se corrigió salvo lo listado en «Ya corregido».

## Defectos del código (por leer, sin reproducir)

| # | Dónde | Qué pasa |
|---|---|---|
| 1 | `ipc.c:85-103` (`wq_push`/`wq_pop`) | el `KASSERT(w->len < MAX_THREADS)` puede dispararse con nombres obsoletos o duplicados en la cola de un endpoint: matar un hilo bloqueado en `Recv` y reusar su slot 64 veces, o suspender/reanudar un hilo bloqueado en `Recv` (se vuelve a encolar con la entrada anterior vigente, `sched.c:443-447`). Es un `panic` del kernel alcanzable por quien controla hilos |
| 2 | `sched.c:473-475` (`thread_set_prio`) | el comentario «the entry in the old queue goes stale» es falso: `rq_pop_best` valida generación y estado, no prioridad. El hilo queda duplicado en dos colas y puede correr una vez más desde la prioridad vieja; con `SOT_CFG_PRIO` repetido, `rq_push` puede llegar a `KASSERT(rq_len < MAX_THREADS)` |
| 3 | `syscall.c:148-154` (`SYS_YIELD`, y `SYS_SLEEP`) | sin planificador (modo `user_run`) `sched_current` es NULL: un programa de `user_run` que haga `SYS_YIELD` produce una falta de página en anillo 0. Latente (los programas de prueba no lo hacen) pero rompe «ring 3 no puede hacer entrar en pánico al kernel» |
| 4 | `objs.c:690-699` (`ut_reset`) | pone `narenas = 0` aunque `do_kill` devolviera `-EBUSY` o `do_reap` `-EAGAIN`: esas arenas quedan vivas o muriendo, fuera del presupuesto y sin reembolso, y `SOT_OBJ_UT_RESET`/`CNODE_REVOKE` devuelven 0 igual |
| 5 | `objs.c:1117-1124` (`SOT_OBJ_REAP`) | no comprueba la época del slot (`arena_of` sí lo hace en `KILL`); como `k_arena_create` reutiliza arenas libres del mismo tamaño con el mismo id, un slot viejo puede completar el `REAP` de una arena en `DYING` de otro dueño |
| 6 | `objs.c:1125-1190` (`REGS_READ`/`REGS_WRITE`) | el encabezado (regla M6) dice que los registros de otro hilo solo se ven mientras espera a su manejador de faltas; el código solo rechaza `t == cur` y no mira el estado del hilo |
| 7 | `objs.c:466-473` (`TCB_START`/`tcb_resume`) | `TCB_START` no reinicia `regs_valid`: tras un `REGS_WRITE` previo, `tcb_resume` arranca con `tb->regs` en vez de `entry`/`sp` |
| 8 | `objs.c` (`SOT_OBJ_MAP` con `SOT_MAP_REMAP`) | desmapea el mapeo viejo antes de validar el resto: un `-EEXIST`/`-ENOMEM` posterior deja el frame sin ningún mapeo |
| 9 | `objs.c` (`SOT_OBJ_IRQ_BIND`/`IRQ_SET`) | `IRQ_BIND` deja `gen = 0` en el slot del handler: nivel y polaridad no se guardan y un `IRQ_SET` posterior usa nivel 0 y polaridad 0 |
| 10 | `ipc.c:339` (`do_recv`) | al recibir un `Call` pisa `cur->reply_to` sin mirar si había un llamador pendiente: el anterior queda bloqueado en `W_CALL_REPLY` sin quien le responda |
| 11 | `kern.c:410` (`k_arena_kill`) | si el buzón de la CPU está lleno (`ks_nmbox[c] >= MAX_MBOX`) la publicación se pierde sin avisar y `k_arena_reap` esperaría un ack que nunca llega |
| 12 | `kern.c` (`k_wake_all`, `k_sleep_on`) | `k_wake_all` descarta a los dormidos que no caben en la cola de ejecución; `k_sleep_on` no devuelve nada, así que un fallo es indistinguible de un éxito |
| 13 | `guest.h:251-255` (`sot_guest_elf_load`, rutas de `undo_pages`) | tras un fallo tardío entrega páginas **sin poner a cero** a la lista de reciclado (el contenido del ELF queda ahí y `sot_guest_page` las entrega como «a cero»: puede filtrar contenido a un `mmap` anónimo); y si falla una escritura tras `mapped++`, el primer bucle recorre `seg[mapped]`, que puede ser `seg[nseg]` sin inicializar |
| 14 | `cpio.h:184-211` (`cpio_get_file`) | el chequeo de límites omite el redondeo de `data` a múltiplo de 4 y devuelve por coincidencia de nombre antes de comprobar `next > len`: el puntero puede quedar hasta 3 bytes más allá de `len` |
| 15 | `spawn.h:60-62` (`sot_spawn_configure`) | solo `win[0..1]` se registran; `ipc_slot[0]` y los slots de las páginas de pila quedan en variables locales y el padre no puede liberarlos (ocupan slots de `m->slots`) |
| 16 | `rt/src/start.c:78`, `rt/src/sys.c:189-191` | si el TLS no cabe en los 16 KiB estáticos, `init_static_tls` vuelve sin avisar: el programa sigue sin `%fs` ni `sot__ipcbuf`. Además `exit()` de musl corre los destructores dos veces (`__libc_exit_fini` y luego `sotrt_exit`) |
| 17 | `memmap.c:80` (Multiboot2, framebuffer) | la guarda `size >= 8+21` leía el byte `+29` (fuera de la etiqueta mínima). **Corregido** a `8+22`; con GRUB no se manifestaba (la etiqueta mide 32) |
| 18 | `main.c` (`cmdline_uint`) | `cmdline_uint("cpus")` coincide con cualquier clave que termine en `cpus` (p. ej. `xcpus=3`) y no detecta desbordamiento |
| 19 | `fbcon.c` (`fbcon_putc`) | un `\\n` en la última fila limpia la pantalla en ese momento: si es el último carácter impreso, la pantalla queda en blanco |

## Comentarios y scripts que no dicen lo que hacen

- `abi.h:204` dice «sotboot»; la constante `0x746F6F62736F74` lee «tosboot» (little-endian).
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

Volver al [[Indice]].

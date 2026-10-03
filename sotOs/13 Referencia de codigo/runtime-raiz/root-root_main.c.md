---
tipo: referencia-codigo
area: runtime-raiz
fuente: sotkernel/root/root_main.c
tags: [referencia, codigo, runtime-raiz]
estado: completo
---

# root/root_main.c

**Propósito del archivo:** la tarea raíz de pruebas del kernel, el primer programa de usuario (anillo 3). Prueba que el camino de arranque funciona (ELF con segmentos W^X, información de arranque, paso a anillo 3) y luego ejercita las operaciones de objetos del kernel con intención hostil: cero al reusar memoria, capacidades viejas, W^X, revocación que debe también deshacer mapeos, cadenas de derivación huérfanas, faltas y `SOT_REPLY_SYSRET`, página de marco de falta compartida, capacidades transferidas por IPC, puertos y dispositivos, etc. Cualquier comprobación fallida termina la tarea con código 1 (`fail`). Se construye con `tools/build_root.sh` junto a [[root-start.S]] y [[root-root.ld]] (sin libc: define su propio `memset`), y la corre `tools/qemu_test.sh`. No usa `sotrt_start_main` (tiene su propio `_start_c`).

**Mutantes (`-DMUT_*`).** `tools/qemu_test.sh` (bucle `for m in "MUT_...:texto"`, `qemu_test.sh:120`; bloque de pánicos `qemu_test.sh:126`) recompila el kernel con un defecto intencional y exige que la salida contenga `CHECK FAILED: <texto>`. El defecto lo detecta la primera comprobación que falla (la tarea sale ahí), así que cada mutante se asocia a un texto concreto. Los mutantes que aparecen en este archivo: `MUT_OBJ_NO_ZERO` ("zero on reuse"), `MUT_OBJ_NO_SWEEP` ("the copy's mapping was torn down"), `MUT_OBJ_NO_SPLICE` ("chain: C still valid"), `MUT_OBJ_NO_WAKE` ("the caller blocked on B"), `MUT_OBJ_NO_TCBKILL` ("...no thread of A is left"), `MUT_OBJ_NO_RIPCHECK` ("a kernel rip is refused"), `MUT_FAULT_REPLY_CLOBBER` y `MUT_SYSRET_NO_ADVANCE` ("...number 41 in rax"), `MUT_UT_RESET_FORGETS` ("...and was told the budget could not be emptied"), `MUT_TCB_START_KEEPS_REGS` ("...at the entry TCB_START gave"), `MUT_RECV_KEEPS_REPLY` ("caller A was told its call failed"), `MUT_SYSRET_ANY_LABEL` ("the long-way answer arrived untouched"), `MUT_FF_NO_WRITE_CHECK` ("a read-only frame is no fault frame"), `MUT_FF_STALE_USE` ("...its frame is gone"), `MUT_OBJ_KEEP_CNODE_CAPS` ("cnode create/copy/kill round"), `MUT_IPC_NO_GRANT_CHECK` ("...the capability did not"), `MUT_IO_NO_RANGE` ("...refuses the keyboard controller"), `MUT_DEV_ALLOW_RAM` ("RAM is not device memory"), `MUT_SUSPEND_NO_RESTART` ("...with the label we sent", o la prueba se cuelga: "still running after 5 s"), `MUT_VTSC_NO_COMPENSATE` ("two RDTSC in a row show native cost", lo detecta `vtsc_test`; en `qemu_test.sh` va entre `MUT_SYSRET_NO_ADVANCE` y `MUT_UT_RESET_FORGETS`). Hay además dos mutantes que NO terminan en `CHECK FAILED` sino en un pánico del kernel: `MUT_WQ_NO_COMPACT` (`PANIC: kassert failed: w->len < MAX_THREADS`, lo provoca `wq_stale`) y `MUT_SETPRIO_STALE` (`PANIC: kassert failed: rq_len[t->prio] < MAX_THREADS`, lo provoca `setprio`); `qemu_test.sh` los compila en un bloque aparte y exige el pánico (código de salida 35) porque la raíz nunca llega a comprobar nada: ese pánico es lo que el kernel sin arreglar hacía antes. Y hay un tercero que no entra en ninguno de los dos grupos: `MUT_CPUID_ALWAYS_HIDE` lo detecta `vtsc_test` SIN fallar ningún `eq` (sale 33 y sin pánico): el defecto se ve en una línea impresa, `the machine as it is 0x0000000000000000`, que `qemu_test.sh` grepea en su bloque KVM (`qemu_test.sh:60-62`, con la raíz cargada por `-initrd`). Los demás escenarios no tienen mutante dedicado en `qemu_test.sh` (se indica en cada uno). Los mutantes `MUT_REAP_*` de `qemu_test.sh` se prueban con otra prueba (SMP stress), no con este archivo.

## Estructuras y constantes
- `VA(n)`: macro, `0x0000008040000000 + n * 0x100000` (separadas de 1 MiB). Direcciones de trabajo de la raíz: `VA(0)`/`VA(1)` en `objects`, `VA(20)` como zona de montaje de código en `spawn`, `VA(22)`/`VA(23)` zona temporal para libsot, `VA(30)` para el HPET y `libsot_mem`.
- `UT` = `SOT_ROOT_UNTYPED_SLOT` (1003): el "untyped", todo el pool de memoria, del que `arena` carve arenas. `IOP` = `SOT_ROOT_IOPORT_SLOT` (1000).
- `checks`: contador de comprobaciones superadas (se imprime al final: `root: kernel objects ok, 0x... checks`).
- `STACK(n)`: macro, tope (menos 16) de `stacks[n]`: pila de 4096 bytes alineada a 16 para los hilos de prueba. Se usan `STACK(0..3)` (`wq_stale`, `setprio` y `start_regs` usan `STACK(3)`; `reply_abandoned` usa `STACK(0..2)`); se reutilizan entre escenarios porque los hilos mueren con su arena antes del siguiente.
- Banderas volátiles de sincronía entre hilos: `flag_epipe`, `flag_busy`, `flag_a`, `served` (ipc_objects); `guest_ret`..`guest_ret5`, `guest_keep`, `guest_recovered` (faults); `srv_*` (long_ipc); `sc_r1`, `sc_r2`, `sc_saved` (sot_shaped); `tc_arg`, `tc_count`, `tc_got` (tcb_control).
- Banderas de `vtsc_test` (`root_main.c:426-427`): `vt_pair`, `vt_cpuid`, `vt_done`, `vt_hv` (lo medido por el hilo con perfil virtual, su señal de fin y el bit de hipervisor que ese hilo vio) y `raw_pair`, `raw_cpuid`, `raw_hv` (lo mismo medido por el hilo de la raíz, que no tiene el flag: TSC real y CPUID real), todas `static volatile uint64_t`.
- Banderas de los escenarios nuevos: `reset_rc` (`int64_t`, inicial 1: resultado de `UT_RESET` hecho por `resetter`; `until_set` espera a que deje de ser 1), `entry_seen` (`right_entry`/`wrong_entry`), `abandon_a`, `abandon_b`, `abandon_got` (`reply_abandoned`).
- `UNMAPPED` (`0x8070000000`): dirección que el invitado toca sin mapeo; `FFVA` (`0x8060000000`): dónde se mapea el marco de falta. `CHILD_CODE` (`0x400000`) y `CHILD_STACK` (`0x7FFFFFFDE000`): dónde se mapean código y pila de los procesos hijo. `cbuf`/`srvbuf`: buffers IPC (`struct sot_ipcbuf`, alineados a 1024) de la raíz y del servidor de `long_ipc`.
- `elfimg[512]`: ELF mínimo construido a mano por `libsot_proc` y `libsot_spawn`.
- Código de hijos en ensamblador (bloques `__asm__`), no son funciones C pero son el programa de los hijos: `child_a_start`: syscall 7 (Call) al slot 1 con rsi = 409600 (= etiqueta 100 << 12), segundo Call con rsi arrastrando la palabra de la primera respuesta, y syscall 2 (exit). `child_b_start`: lee la dirección `0x8040000000` (que en su espacio no existe) y gira. `child_c_start`: lee `argc` y `argv[1][0]` de su pila, hace un Call al slot 8 con etiqueta `argc` y `rdx = argv[1][0]`, y sale.

## Funciones

### `VA`
`#define VA(n) (0x0000008040000000ULL + (uint64_t)(n) * 0x100000)`  ·  `root/root_main.c:8`

**Qué hace:** macro con forma de función: dirección virtual de la ventana de 1 MiB número `n`. **Estado que toca:** ninguno. **La usan:** casi todos los escenarios.

### `STACK`
`#define STACK(n) ((uint64_t)&stacks[n][4096 - 16])`  ·  `root/root_main.c:154`

**Qué hace:** macro con forma de función: valor inicial de `rsp` (16 bytes bajo el borde superior) para el hilo de prueba `n`. **La usan:** `ipc_objects`, `faults`, `long_ipc`, `sot_shaped`, `tcb_control`.

### `memset`
`void *memset(void *d, int c, size_t n)`  ·  `root/root_main.c:11`

**Qué hace:** relleno byte a byte; sustituye a la libc inexistente (el compilador puede emitir `memset` al inicializar structs con `= { 0 }`).
**Devuelve:** `d`. **Estado que toca:** `n` bytes de `d`.

### `fail`
`static void fail(const char *what, int64_t got)`  ·  `root/root_main.c:23`

**Qué hace:** imprime `root: CHECK FAILED: <what> got 0x<got>` y llama `sot_exit(1)`. Esa línea es lo que busca `qemu_test.sh` para cada mutante.
**Parámetros:** `what` — descripción de la comprobación (texto de coincidencia de los mutantes); `got` — valor obtenido.
**Devuelve:** no retorna. **Estado que toca:** consola; termina la tarea. **La usan:** `eq`, `processes` (bucle de CNodes).

### `eq`
`static void eq(const char *what, int64_t got, int64_t want)`  ·  `root/root_main.c:34`

**Qué hace:** `checks++`; si `got != want` llama `fail(what, got)`. Es la única afirmación del archivo.
**Estado que toca:** `checks`. **La usan:** todos los escenarios.

### `arena`
`static int64_t arena(uint64_t dst, uint64_t pages)`  ·  `root/root_main.c:42`

**Qué hace:** `SOT_OBJ_ARENA` sobre `UT`: carva una arena de `pages` páginas desde el pool y la deja en el slot `dst`.
**Devuelve:** el resultado de la syscall: positivo (el test usa `> 0`; en `objects` el primero es exactamente 1) en éxito; `-SOT_ENOMEM` si no queda pool; otros `-SOT_E*`.

### `frame`
`static int64_t frame(uint64_t arena_slot, uint64_t pages, uint64_t dst)`  ·  `root/root_main.c:48`

**Qué hace:** `SOT_OBJ_RETYPE` de la arena en un objeto `SOT_T_FRAME` de `pages` páginas, en el slot `dst`. **Devuelve:** 0 o error (`-SOT_EINVAL` si el slot está usado o la arena está muerta).

### `map`
`static int64_t map(uint64_t slot, uint64_t va, uint64_t rights)`  ·  `root/root_main.c:54`

**Qué hace:** `SOT_OBJ_MAP` del frame `slot` en `va` con `rights`, en el espacio propio (`SOT_CNODE_SELF`). **Devuelve:** 0 o error.

### `info`
`static int64_t info(uint64_t slot)`  ·  `root/root_main.c:59`

**Qué hace:** `SOT_OBJ_INFO` del slot: devuelve `tipo | derechos << 8` (por ejemplo `SOT_T_FRAME | 7 << 8`) o `-SOT_EINVAL` si el slot está vacío o muerto. Se usa para comprobar que una capacidad "ya no resuelve".

### `fill`
`static void fill(volatile uint8_t *p, uint64_t n, uint8_t v)`  ·  `root/root_main.c:62`

**Qué hace:** escribe `v` en `n` bytes de `p`. **Estado que toca:** la memoria apuntada. **La usa:** `objects` (ensucia 8192 bytes con 0xAA).

### `count_nonzero`
`static uint64_t count_nonzero(const volatile uint8_t *p, uint64_t n)`  ·  `root/root_main.c:69`

**Qué hace:** cuenta cuántos de `n` bytes son distintos de cero. **Devuelve:** el conteo. **La usa:** `objects` para probar el cero al reusar memoria.

### `objects`
`static void objects(void)`  ·  `root/root_main.c:79`

**Qué hace / prepara:** primer escenario. Crea una arena de 4 páginas (slot 2), un frame de 2 páginas (slot 3) y lo mapea en `VA(0)`.
**Qué comprueba (en orden):**
- Lo básico: `info` del frame da tipo y derechos 7; un frame nuevo está todo en cero (8192 bytes).
- W^X y validaciones de `MAP`: W+X → `-EINVAL`; solapar `VA(0)+4096` → `-EEXIST`; dirección no alineada → `-EINVAL`; dirección de kernel `0x1000` → `-EINVAL`; sin derechos → `-EINVAL`; un slot que no es un frame (el 1000 es la capacidad IOPort de la raíz) o vacío (40) → `-EINVAL`; operación 99 → `-EINVAL`; arena demasiado grande (100000) → `-ENOMEM`; retype sobre slot usado → `-EINVAL`; retype de un tipo sin carga (`SOT_T_PORTAL`) → `-EINVAL`.
- Copia de sólo lectura: no se puede mapear con W, sí con R, y ve la misma memoria.
- Revocación: `REVOKE` del padre mata la copia (`info` → `-EINVAL`), el padre sobrevive, **el mapeo de la copia se deshizo** (`UNMAP` da `-ENOENT`) y la dirección queda libre. **Detectado por `MUT_OBJ_NO_SWEEP`** ("the copy's mapping was torn down").
- Cadena de derivación A→B→C: borrar B no deja huérfano a C (C sigue válido y el revoke de A todavía lo alcanza). **`MUT_OBJ_NO_SPLICE`** ("chain: C still valid").
- Lo hostil: `KILL` de la arena con memoria sucia mapeada, `REAP`, nueva arena del mismo tamaño y nuevo frame: ningún byte del dueño anterior sobrevive (**`MUT_OBJ_NO_ZERO`**, "zero on reuse: ..."), el mapeo viejo no persiste, y un slot de la época muerta sigue muerto. Una arena matada no puede retipar; reapear un slot ya reapeado da `-EINVAL`.
- Contabilidad del pool: dos arenas de 400 páginas caben, la tercera da `-ENOMEM`; al matar y reapear se devuelve todo y se puede reservar de nuevo (invariante de contabilidad del untyped).
**Estado que toca:** slots 2, 3, 5..11 de la raíz, `VA(0)`, `VA(1)`; deja todo liberado.
**Usa:** `arena`, `frame`, `map`, `info`, `fill`, `count_nonzero`, `eq` · **La usa:** `_start_c`.

### `server`
`static void server(void)`  ·  `root/root_main.c:157`

**Qué hace:** hilo servidor de `ipc_objects`. Bucle: `sot_recv(23)`; si falla (endpoint muerto) duerme 1 y reintenta (así sólo el kernel puede terminarlo); si recibe incrementa `served`, responde con etiqueta `label + 1` y `w[1] = badge` visto.
**Estado que toca:** `served`. **La usa:** `ipc_objects`.

### `waiter`
`static void waiter(void)`  ·  `root/root_main.c:174`

**Qué hace:** pone `flag_a = 1`, hace `sot_call(33)` sobre un endpoint que morirá mientras espera y anota en `flag_epipe` 1 si el resultado fue `-SOT_EPIPE`, 2 si otra cosa; sale con 0.
**La usa:** `ipc_objects` (detectado por `MUT_OBJ_NO_WAKE`).

### `suicidal`
`static void suicidal(void)`  ·  `root/root_main.c:184`

**Qué hace:** intenta `KILL` sobre el slot 20 (la arena donde él mismo vive); anota en `flag_busy` 1 si da `-SOT_EBUSY`, 2 si no; sale. **La usa:** `ipc_objects`.

### `until_set`
`static void until_set(volatile int64_t *f, const char *what)`  ·  `root/root_main.c:191`

**Qué hace:** como `until`, pero para banderas con signo cuyo valor inicial es 1: duerme de a 1 tick hasta 3000 veces mientras `*f == 1` y luego `eq(what, *f != 1, 1)`. Sirve cuando el resultado esperado puede ser 0 o negativo (no se puede esperar «distinto de 0»).
**Parámetros:** `f` — bandera escrita por otro hilo, inicializada en 1 · `what` — mensaje. **La usa:** `ut_reset_busy`.

### `until`
`static void until(volatile uint64_t *f, const char *what)`  ·  `root/root_main.c:199`

**Qué hace:** espera a que `*f` deje de ser 0, durmiendo de a 1 tick hasta 3000 veces; luego `eq(what, *f, 1)`. Si el tiempo se agota, `*f` sigue 0 y falla.
**Parámetros:** `f` — bandera escrita por otro hilo; `what` — mensaje. **La usan:** `ipc_objects`, `sot_shaped`, `reply_abandoned`.

### `ipc_objects`
`static void ipc_objects(void)`  ·  `root/root_main.c:207`

**Qué hace / prepara:** hilos e IPC sobre objetos que viven en arenas. Arena A (slot 20, 8 págs), endpoint (21), capacidad de envío W con badge 77 (22), de recepción R (23), TCB (24); arranca `server`.
**Qué comprueba:**
- Un TCB ejecuta un solo hilo (segundo `TCB_START` → `-EEXIST`); prioridad 0 → `-EINVAL`.
- Un `call` por la capacidad de envío vuelve con etiqueta + 1 y el servidor vio el badge 77; una capacidad sólo-R no puede enviar (`-EINVAL`) ni una sólo-W recibir (`-EINVAL`); el servidor atendió exactamente uno.
- Notificación: copia de señal (badge 4) y de espera; `signal`, `wait` devuelve 4; esperar por la capacidad de señal → `-EINVAL`.
- Un hilo no puede matar su propia arena: `suicidal` recibe `-EBUSY`.
- Matar una arena despierta a quien espera en sus endpoints y termina sus hilos: arena B (30) con un endpoint (31) y su capacidad de envío (33); `waiter` llama a 33 y se bloquea; al matar B, `waiter` recibe `-EPIPE` (**`MUT_OBJ_NO_WAKE`**), el número de hilos vivos no crece, 33 queda muerta (`-EINVAL`) y el endpoint de A sigue funcionando.
- Matar A termina a `server` y no queda ningún hilo (`STAT` vuelve al valor base) (**`MUT_OBJ_NO_TCBKILL`**, "...no thread of A is left"); su endpoint está muerto; `REAP`.
**Estado que toca:** slots 20..35 y 43 (la «capacidad de recepción en B» se copia a `23 + 20`), `stacks[0..3]`, banderas.
**Usa:** `server`, `waiter`, `suicidal`, `until`, `sot_call`, `sot_recv`, `sot_signal`, `sot_wait`, `sot_sleep` · **La usa:** `_start_c`.

### `rx_forever`
`static void rx_forever(void)`  ·  `root/root_main.c:270`

**Qué hace:** hilo receptor de `wq_stale`: `sot_recv(61, &m)` sobre un endpoint al que nadie envía (queda bloqueado en la cola de espera) y, si algún día recibe, `sot_exit(0)`. Sólo el KILL de su arena o un envío lo termina.
**La usa:** `wq_stale`.

### `wq_stale`
`static void wq_stale(void)`  ·  `root/root_main.c:279`

**Qué hace / prepara:** arena (60, 2 págs) con un endpoint (slot 62), copiado como capacidad de recepción R (61) y de envío W (63). Guarda `alive = STAT`.
**Qué comprueba:**
- 80 veces: arena (64, 2 págs), TCB (65) arrancado en `rx_forever` (`STACK(3)`, prioridad 10); duerme 1 tick (se bloquea en `Recv`); `KILL` de la arena (el receptor termina estando encolado: su nombre queda en la cola de espera del endpoint, que nadie desencola porque nadie envía); duerme, `REAP`, `DELETE` del slot 65. 80 > 64 (`MAX_THREADS`): antes de la corrección el 65.º `wq_push` chocaba con un `KASSERT` y detenía el kernel. Al final `STAT <= alive` (ningún receptor vivo).
- Un receptor vivo (TCB 66 en la arena 60) sí puede encolarse y ser servido: tras dormir, `sot_send(63)` con etiqueta 3 devuelve 0 (llega al vivo, no a un nombre muerto) y luego el hilo terminó (`STAT <= alive`). `KILL` y `REAP` de la arena 60.
**Detectado por `MUT_WQ_NO_COMPACT`:** quita de `wq_push` ([[x86_64-ipc.c]]) la compactación de nombres no vivos y la comprobación de «ya encolado»; el kernel se detiene con `PANIC: kassert failed: w->len < MAX_THREADS` (bloque de pánicos de `qemu_test.sh`, no `CHECK FAILED`).
**Estado que toca:** slots 60..66, `stacks[3]`.
**Usa:** `rx_forever`, `arena`, `sot_obj`, `sot_send`, `sot_sleep`, `eq` · **La usa:** `_start_c`.

### `resetter`
`static void resetter(void)`  ·  `root/root_main.c:316`

**Qué hace:** hilo de `ut_reset_busy`. Corre dentro de una arena del untyped (slot 80) y pide `reset_rc = sot_obj(SOT_OBJ_UT_RESET, 80, 0, 0, 0)`: reiniciar el presupuesto del que sale su propia arena. Luego `sot_exit(0)`.
**Estado que toca:** `reset_rc`. **La usa:** `ut_reset_busy`.

### `ut_reset_busy`
`static void ut_reset_busy(void)`  ·  `root/root_main.c:323`

**Qué hace / prepara:** `UT_SPLIT` de la raíz: presupuesto de 16 págs en el slot 80 (`UT_INFO` = 16, todo libre); `RETYPE2` (`struct sot_retype` con `src = 80`, `type = SOT_T_TCB`, 1 pág, destino slot 81) crea un TCB desde el presupuesto (`UT_INFO < 16`).
**Qué comprueba:** `TCB_START` de ese TCB en `resetter`; `until_set(&reset_rc)`; el `UT_RESET` hecho desde dentro devuelve `-SOT_EBUSY` (no puede terminar su propia arena). Tras dormir, `UT_INFO < 16`: la arena NO se olvidó (el presupuesto sigue faltando páginas). Desde fuera `UT_RESET` devuelve 0 y `UT_INFO` vuelve a 16.
**Detectado por `MUT_UT_RESET_FORGETS`:** `ut_reset` ([[x86_64-objs.c]]) borra la lista de arenas del presupuesto aunque no pudo terminarlas y devuelve 0 en vez de `-EBUSY`; falla "...and was told the budget could not be emptied".
**Estado que toca:** slots 80, 81 y la arena creada por `RETYPE2`.
**Usa:** `resetter`, `until_set`, `sot_obj` (`UT_SPLIT`, `UT_INFO`, `RETYPE2`, `TCB_START`, `UT_RESET`), `eq` · **La usa:** `_start_c`.

### `right_entry`
`static void right_entry(void)`  ·  `root/root_main.c:343`

**Qué hace:** `entry_seen = 1` y `sot_exit(0)`. Es la entrada que `start_regs` pasa a `TCB_START`. **La usa:** `start_regs`.

### `wrong_entry`
`static void wrong_entry(void)`  ·  `root/root_main.c:344`

**Qué hace:** `entry_seen = 2` y `sot_exit(0)`. Es el `rip` que `start_regs` escribe antes con `REGS_WRITE` y que `TCB_START` debe ignorar. **La usa:** `start_regs`.

### `start_regs`
`static void start_regs(void)`  ·  `root/root_main.c:347`

**Qué hace / prepara:** arena (90, 2 págs) y un TCB (91) sin arrancar. Con `REGS_WRITE` le escribe `rip = wrong_entry`, `rsp = STACK(3)`.
**Qué comprueba:** `TCB_START` con entrada explícita (`right_entry`, `STACK(3)`, prioridad 10); espera hasta 3000 ticks a `entry_seen != 0`; debe valer 1: el hilo corre en la entrada dada a `TCB_START`, no en los registros que un `REGS_WRITE` anterior dejó en el objeto. `KILL` y `REAP` de la arena.
**Detectado por `MUT_TCB_START_KEEPS_REGS`:** `TCB_START` ([[x86_64-objs.c]]) no pone `regs_valid = 0`, así que el hilo arranca en `wrong_entry` (`entry_seen == 2`); falla "...at the entry TCB_START gave".
**Estado que toca:** slots 90, 91, `entry_seen`.
**Usa:** `arena`, `sot_obj` (`RETYPE`, `REGS_WRITE`, `TCB_START`, `KILL`, `REAP`), `right_entry`, `wrong_entry`, `eq` · **La usa:** `_start_c`.

### `abandon_server`
`static void abandon_server(void)`  ·  `root/root_main.c:369`

**Qué hace:** servidor de `reply_abandoned`. `sot_recv(102)` (llamador A: nunca lo responde) y `abandon_got = 1`; `sot_recv(102)` otra vez (llamador B) y `abandon_got = 2`; responde con `SOT_INFO(9,0,0)` por `sot_reply`; luego duerme para siempre (sólo el KILL de la arena lo termina).
**Estado que toca:** `abandon_got`. **La usa:** `reply_abandoned`.

### `abandon_caller_a`
`static void abandon_caller_a(void)`  ·  `root/root_main.c:384`

**Qué hace:** `sot_call(101)` con etiqueta 1; `abandon_a = 1` si volvió con `-SOT_EPIPE`, 2 si volvió con otra cosa; `sot_exit(0)`. **La usa:** `reply_abandoned`.

### `abandon_caller_b`
`static void abandon_caller_b(void)`  ·  `root/root_main.c:393`

**Qué hace:** `sot_call(101)` con etiqueta 2; `abandon_b = 1` si volvió con 0 y la etiqueta de respuesta es 9, 2 si no; `sot_exit(0)`. **La usa:** `reply_abandoned`.

### `reply_abandoned`
`static void reply_abandoned(void)`  ·  `root/root_main.c:403`

**Qué hace / prepara:** arena (100, 8 págs), endpoint (103) con capacidad de envío (101, `SOT_W`) y de recepción (102, `SOT_R`), tres TCB (104 servidor, 105 llamador A, 106 llamador B). Arranca el servidor (`STACK(0)`) y A (`STACK(1)`).
**Qué comprueba:** el servidor tomó la llamada de A y no la respondió (`abandon_got == 1`, hasta 3000 ticks); arranca B (`STACK(2)`); `until(&abandon_b)`: B fue respondido; `until(&abandon_a)`: A fue avisado de que su llamada falló (`-EPIPE`) en lugar de quedar esperando para siempre cuando el servidor tomó otra llamada sin responder la primera. `KILL` y `REAP` de la arena 100.
**Detectado por `MUT_RECV_KEEPS_REPLY`:** `reply_abandon` ([[x86_64-ipc.c]]) no hace nada; A queda bloqueado para siempre y falla "caller A was told its call failed".
**Estado que toca:** slots 100..106, `abandon_a`, `abandon_b`, `abandon_got`.
**Usa:** `abandon_server`, `abandon_caller_a`, `abandon_caller_b`, `until`, `arena`, `sot_obj`, `eq` · **La usa:** `_start_c`.

### `rd`
`static inline uint64_t rd(void)`  ·  `root/root_main.c:429`

**Qué hace:** ejecuta `rdtsc` (sin `lfence`, a diferencia de `rdtsc()` del kernel) y devuelve `edx:eax` como 64 bits.
**Devuelve:** el TSC que ve el hilo que la llama (el real para la raíz, el virtual para un hilo con `SOT_TCB_VTSC`: la instrucción trampea y la contesta [[x86_64-vtsc.c]]).
**Usa:** — · **La usa:** `timing`.

### `cpuid1`
`static inline void cpuid1(void)`  ·  `root/root_main.c:430`

**Qué hace:** ejecuta `cpuid` con `eax = 1`, `ecx = 0` y descarta el resultado (solo importa lo que cuesta).
**Estado que toca:** ninguno (registros). **Usa:** — · **La usa:** `timing`. Bajo KVM con CPUID faulting la instrucción trampea y la emula `cpuid_emulate` ([[x86_64-cpuid.c]]).

### `hv_bit`
`static inline uint64_t hv_bit(void)`  ·  `root/root_main.c:431`

**Qué hace:** ejecuta `cpuid` con `eax = 1`, `ecx = 0` (igual que `cpuid1`, pero mirando el resultado) y devuelve el bit 31 de `ecx`: `(c >> 31) & 1`. Ese bit es el «hypervisor present» que un código de evasión de sandbox consulta primero.
**Devuelve:** 1 si el `CPUID` que vio el hilo que la llama anuncia hipervisor; 0 si no.
**Estado que toca:** ninguno (registros).
**Usa:** — · **La usan:** `vtsc_thread` (el hilo con perfil virtual, guarda en `vt_hv`) y `vtsc_test` (la propia raíz, sin el flag, guarda en `raw_hv`). Es el mismo helper corrido desde los dos lados: bajo KVM con CPUID faulting la instrucción trampea y la emula `cpuid_emulate` ([[x86_64-cpuid.c]]), que responde según el perfil del hilo — de ahí que los dos valores deban diferir.

### `sig_eax`
`static inline uint32_t sig_eax(void)`  ·  `root/root_main.c:432`

**Qué hace:** ejecuta `cpuid` con `eax = 1`, `ecx = 0` y devuelve `eax`: la **firma** del procesador (familia, modelo, stepping extendidos). Es el otro campo que lleva el perfil de CPU del hilo, además de la marca.
**Devuelve:** `CPUID.1:EAX` tal como lo vio el hilo que la llama.
**Estado que toca:** ninguno (registros).
**Usa:** — · **La usan:** `vtsc_thread`, que la guarda en `vt_sig` para que `vtsc_test` compare con `prof_test.sig`. Con perfil, `cpuid_emulate` ([[x86_64-cpuid.c]]) reemplaza `eax` por la firma del perfil; sin perfil pasa la del anfitrión.

### `str_eq`
`static int str_eq(const char *a, const char *b)`  ·  `root/root_main.c:435`

**Qué hace:** compara dos cadenas terminadas en NUL avanzando mientras coinciden y devolviendo si los dos terminaron en el mismo punto. La raíz no tiene libc, así que `strcmp` no existe: esto es el mínimo que hace falta para comparar una marca de CPUID con la esperada.
**Parámetros:** `a`, `b` — las dos cadenas.
**Devuelve:** 1 si son iguales, 0 si no.
**Estado que toca:** ninguno.
**Usa:** — · **La usan:** `vtsc_test`, para comprobar que un hilo con perfil no devuelve una marca vacía.

### `brand_of`
`static void brand_of(char out[49])`  ·  `root/root_main.c:444`

**Qué hace:** lee la **marca del procesador** como la lee cualquier programa: las hojas `0x80000002`, `0x80000003` y `0x80000004` de `CPUID`, 16 bytes cada una, en orden de registro (`eax`, `ebx`, `ecx`, `edx`) y little endian dentro de cada uno. Son los 48 bytes que Linux copia en la línea `model name` de `/proc/cpuinfo`.
**Parámetros:** `out` — buffer de 49 bytes; se escribe el NUL final en `out[48]`.
**Devuelve:** nada.
**Estado que toca:** solo `out`.
**Usa:** `cpuid` por `__asm__` · **La usan:** `vtsc_thread` (guarda en `vt_brand`) y `vtsc_test` (guarda en `raw_brand`). Corrida desde los dos lados mide lo que importa: el hilo **con** perfil tiene que ver el procesador del perfil y el hilo **sin** perfil el del anfitrión. Lo compara `qemu_test.sh` en su etapa de KVM, porque sin CPUID faulting no hay nada que comparar.

### `timing`
`static void timing(volatile uint64_t *pair, volatile uint64_t *cpu)`  ·  `root/root_main.c:469`

**Qué hace:** el mínimo sobre 60 intentos («lo que usaría una comprobación de evasión»): en cada intento `a = rd(), b = rd()` y se guarda el menor `b - a`; luego `c = rd(); cpuid1(); d = rd()` y se guarda el menor `d - c`.
**Parámetros:** `pair` — salida: mínimo de dos `RDTSC` seguidos · `cpu` — salida: mínimo de `RDTSC`/`CPUID`/`RDTSC`.
**Estado que toca:** `*pair`, `*cpu`.
**Usa:** `rd`, `cpuid1` · **La usan:** `vtsc_thread` (con `vt_pair`/`vt_cpuid`) y `vtsc_test` (con `raw_pair`/`raw_cpuid`).

### `vtsc_thread`
`static void vtsc_thread(void)`  ·  `root/root_main.c:489`

**Qué hace:** cuerpo del hilo que `vtsc_test` marca con perfil virtual: `timing(&vt_pair, &vt_cpuid)`, `vt_hv = hv_bit()` (`root_main.c:457`: qué dijo `CPUID` de la hoja 1 a ESTE hilo), `vt_done = 1`, `sot_exit(0)`.
**Estado que toca:** `vt_pair`, `vt_cpuid`, `vt_hv`, `vt_done`. **Usa:** `timing`, `hv_bit`, `sot_exit` · **La usa:** `vtsc_test` (como entrada de `TCB_START`).

### `vtsc_test`
`static void vtsc_test(void)`  ·  `root/root_main.c:504`

**Qué hace / prepara:** arena (110, 2 págs), TCB (111) con `SOT_OBJ_RETYPE` (`SOT_T_TCB`, 1, slot 111). `SOT_OBJ_TCB_FLAGS` con `a3 = 16` y resultado `& 16 == 16`: le da el reloj virtual. `TCB_FLAGS` con 32 -> `-SOT_EINVAL` (un flag que el kernel no conoce se rechaza). `TCB_START` en `vtsc_thread` con `STACK(3)` y prioridad 10. La raíz corre `timing(&raw_pair, &raw_cpuid)` ella misma (TSC real) y `raw_hv = hv_bit()` (`root_main.c:471`), y espera hasta 3000 `sot_sleep(1)` a que `vt_done` sea 1; imprime una línea `vtsc: real TSC: RDTSC pair ..., RDTSC/CPUID/RDTSC ...  |  virtual TSC: pair ..., with CPUID ...` y una segunda línea `vtsc: CPUID hypervisor bit: the machine as it is 0x...<raw_hv>, a thread with the virtual profile 0x...<vt_hv>` (`root_main.c:483-487`).
**Qué comprueba (11 `eq`):** arena y TCB creados; el flag 16 quedó puesto; un flag desconocido (32) se rechaza; el hilo arrancó; `vt_done == 1`; `vt_pair < 400` («two RDTSC in a row show native cost, not the trap's»); `vt_cpuid < 1500` («RDTSC / CPUID / RDTSC does not show a VM exit or a trap»); ambos `< 2^63` (el reloj no corrió hacia atrás: una resta negativa saldría enorme); `KILL` y `REAP` de la arena 110 (con `sot_sleep(2)` en medio).
**El bit de hipervisor NO es un `eq`:** `raw_hv` y `vt_hv` solo se imprimen. La comparación la hace `tools/qemu_test.sh` ([[tools-qemu_test.sh]]) bajo `QEMU_KVM=1`, exigiendo literalmente `CPUID hypervisor bit: the machine as it is 0x0000000000000001, a thread with the virtual profile 0x0000000000000000`: el hilo sin el flag ve el hipervisor del huésped KVM, el hilo con perfil virtual no. Bajo TCG no hay CPUID faulting y los dos valores salen iguales, por eso la comprobación vive solo en el bloque KVM del script y no como `eq` en la raíz.
**Detectado por `MUT_VTSC_NO_COMPENSATE`:** `vtsc_enter` ([[x86_64-vtsc.c]]) devuelve el TSC real con todo el costo de la trampa: `vt_pair` supera 400 y falla «two RDTSC in a row show native cost». El bucle de `qemu_test.sh` lo corre bajo TCG (`-cpu max -smp 2`); la prueba en sí corre en cada arranque de la raíz, también bajo KVM.
**Detectado por `MUT_CPUID_ALWAYS_HIDE`:** el ocultamiento vuelve a ser de la máquina y no del hilo (`cpuid_switch` fuerza `hide = 1` y `cpuid_emulate` pierde su primera rama, [[x86_64-cpuid.c]]), así que `raw_hv` sale 0: la línea impresa dice `the machine as it is 0x0000000000000000`, que es exactamente lo que `qemu_test.sh` exige del kernel roto (con la raíz cargada, bajo KVM, salida 33 — la raíz no falla ningún `eq`, el defecto se ve en la línea impresa).
**Estado que toca:** slots 110..111, `vt_pair`, `vt_cpuid`, `vt_done`, `vt_hv`, `raw_pair`, `raw_cpuid`, `raw_hv`; consola.
**Usa:** `arena`, `sot_obj` (`RETYPE`, `TCB_FLAGS`, `TCB_START`, `KILL`, `REAP`), `timing`, `hv_bit`, `vtsc_thread`, `eq`, `sot_sleep`, `sot_puts`, `sot_puthex` · **La usa:** `_start_c`.

### `spinner`
`static void spinner(void)`  ·  `root/root_main.c:613`

**Qué hace:** bucle infinito sin bloquearse: queda siempre ejecutable y, con prioridad menor que la raíz, nunca es elegido mientras la raíz corre. **La usa:** `setprio`.

### `setprio`
`static void setprio(void)`  ·  `root/root_main.c:620`

**Qué hace / prepara:** guarda `alive = STAT`; arena (70, 2 págs), TCB (71) arrancado en `spinner` con prioridad 5 (la raíz corre a 20).
**Qué comprueba:** 200 veces `TCB_CONFIGURE` con `mask = SOT_CFG_PRIO` alternando prioridad 5 y 6 sobre el hilo encolado: cada una devuelve 0. Antes de la corrección cada llamada volvía a encolar el hilo y dejaba válida la entrada vieja; tras 64 la cola de ejecución se llenaba y el kernel se detenía. Prioridad 0 y prioridad 21 devuelven `-SOT_EINVAL`. Tras dormir, `KILL` de la arena 70 termina al hilo (`STAT <= alive`: es un solo hilo) y `REAP`.
**Detectado por `MUT_SETPRIO_STALE`:** `thread_set_prio` ([[x86_64-sched.c]]) encola sin quitar la entrada vieja; `PANIC: kassert failed: rq_len[t->prio] < MAX_THREADS` (bloque de pánicos de `qemu_test.sh`).
**Estado que toca:** slots 70, 71.
**Usa:** `spinner`, `arena`, `sot_obj` (`RETYPE`, `TCB_START`, `TCB_CONFIGURE`, `KILL`, `REAP`, `STAT`), `eq` · **La usa:** `_start_c`.

### `recover`
`static void recover(void)`  ·  `root/root_main.c:648`

**Qué hace:** código al que el manejador redirige al invitado tras el fallo de página: `guest_recovered = 1`, hace la syscall 60 ("exit", interceptada también) y gira. **La usa:** `faults`.

### `guest`
`static void guest(void)`  ·  `root/root_main.c:657`

**Qué hace:** el invitado de `faults`. Hace cinco syscalls "Linux" interceptadas (39 con argumentos 7, 8, 9 — `guest_ret`; 40, 41, 42 y 43 — `guest_ret2..5`); antes de la 40 fija `r12 = 0x1234ABCD` (registro callee-saved) y justo tras la respuesta a la 40 copia su valor a `guest_keep` (el registro sigue vivo hasta la 43). Luego lee `UNMAPPED` (falla de página) y, si el manejador no lo reencamina, pone `guest_ret = 0xBAD` (inalcanzable) y gira.
**La usa:** `faults` (se lanza con `TCB_START` y la bandera de intercepción).

### `faults`
`static void faults(void)`  ·  `root/root_main.c:644`

**Qué hace / prepara:** manejadores de faltas en espacio de usuario. Arena G (50), endpoint (51), capacidad de envío con badge 9 (52, la "de faltas") y de recepción (53), TCB (54). La raíz hace de manejador.
**Qué comprueba:**
- `TCB_START` con `INTERCEPT` sin endpoint de faltas → `-EINVAL`; con una capacidad sólo-R como endpoint de faltas → `-EINVAL`; se arranca el invitado con 52 y `INTERCEPT`.
- Primera syscall (39): llega como falta de syscall (`SOT_FAULT_SYSCALL`), número 39 en `w[2]`, badge 9. `REGS_READ`: `rdi = 7`, `rsi = 8`, `rip == w[1]`. `REGS_WRITE` con un `rip` de kernel (`0xFFFFFFFF80000000`) → `-EINVAL` (**`MUT_OBJ_NO_RIPCHECK`**, "a kernel rip is refused"); con buffer inválido (`0x1000`) → `-EFAULT`. Escribe `rax = 1234`; `TCB_FLAGS(54, borrar 0, poner 10)` activa los bits 2 (ABI Linux: cada syscall es una falta) y 8 (layout de marco de falta, `live->fmt` en el kernel) y la prueba solo verifica el bit 8 del resultado; `sot_reply`.
- Segunda (40): llega en el layout de marco (etiqueta 2, número en `w[1]`). Se responde con `SOT_REPLY_SYSRET` y la palabra 5555: debe completar la syscall con `rax = 5555`, avanzar `rip` y respetar los registros callee-saved (`guest_keep`).
- Tercera (41): se responde "a la larga": `rax = 777`, `rip += 2` (en este layout `rip` está EN la instrucción `syscall`), `REGS_WRITE`, y después un `reply` simple con la palabra 4242 que **no** debe convertirse en `rax`. Detectan: **`MUT_FAULT_REPLY_CLOBBER`** y **`MUT_SYSRET_NO_ADVANCE`** (ambos se manifiestan en "...number 41 in rax", la lectura siguiente al valor mal avanzado/pisado), y **`MUT_SYSRET_ANY_LABEL`** (que cualquier etiqueta se tratase como SYSRET, visible en "the long-way answer arrived untouched").
- Página de marco de falta: arena F (55), frame de escritura (56) mapeado en `FFVA`, copia R (57). `SET_FAULTFRAME` con la copia R → `-EINVAL` (**`MUT_FF_NO_WRITE_CHECK`**, "a read-only frame is no fault frame"), con un endpoint → `-EINVAL`, con el frame W → 0. La cuarta syscall (42) llega con `SOT_FAULT_FRAME` en la etiqueta, longitud 3, y `ff[0] = 42`, `ff[3..5]` los argumentos (rdx, rsi, rdi) en la página. Se mata la arena del frame mientras el invitado espera y se responde con SYSRET (6666). La quinta (43) llega por el camino viejo, sin bandera, con 19 palabras (**`MUT_FF_STALE_USE`**, "...its frame is gone"); se limpia el bit 8 con `TCB_FLAGS` y se responde con 7777.
- La falta de página (lectura de `UNMAPPED`): `SOT_FAULT_EXCEPTION`, vector 14, dirección en `w[3]`; se confirman los retornos del invitado (`guest_ret2` = 5555, `guest_keep` = 0x1234ABCD, `guest_ret3` = 777, `guest_ret4` = 6666, `guest_ret5` = 7777, `guest_ret` = 1234). Se mueve `rip` a `recover` con `REGS_WRITE`.
- Su "exit" (60) llega al manejador; `REGS_READ` sobre el slot 28 → `-EINVAL` (ese slot es el TCB de la arena A de `ipc_objects`, ya matada y reapeada: la capacidad está muerta, así que el error sale de que el slot no resuelve, no de que el hilo no esté esperando); se mata la arena del invitado y no queda hilo; `REAP`.
**Estado que toca:** slots 50..57, páginas `FFVA`, `STACK(0)`, banderas `guest_*`.
**Usa:** `guest`, `recover`, `arena`, `frame`, `map`, `sot_obj`, `sot_recv`, `sot_reply` · **La usa:** `_start_c`.

### `spawn`
`static int64_t spawn(uint64_t base, uint64_t arena_slot, const uint8_t *cs, const uint8_t *ce, uint64_t fault_src_slot, uint64_t vs_pages)`  ·  `root/root_main.c:795`

**Qué hace:** arma un proceso hijo completo "desde fuera", sin reanudarlo. Slots: `base+0` CNode, `+1` VSpace (con `vs_pages` páginas de tablas), `+2` TCB, `+3` frame de código, `+4` frame de pila (todos del `arena_slot`). Si `fault_src_slot != 0`, copia esa capacidad (con derecho W y badge conservado) al slot 3 del CNode del hijo con `CNODE_COPY` (el endpoint de faltas se nombra en el cspace del hijo, por eso va primero). Mapea el frame de código en `VA(20)` de la raíz, copia el programa `[cs, ce)`, lo desmapea, mapea el código en `CHILD_CODE` (R+X) y la pila en `CHILD_STACK` (R+W) en el VSpace del hijo, y llama `TCB_CONFIGURE` con `SOT_CFG_ALL`, `cnode = base`, `vspace = base+1`, `fault = 3` (o 0), `prio = 10`, `entry = CHILD_CODE`, `sp = CHILD_STACK + 4096 - 16`.
**Devuelve:** 0 o el primer error negativo de cualquier paso. No hace `TCB_RESUME`.
**Estado que toca:** slots `base..base+4`, `VA(20)` temporalmente.
**Usa:** `frame`, `map`, `sot_obj` · **La usa:** `processes`.

### `processes`
`static void processes(void)`  ·  `root/root_main.c:827`

**Qué hace / prepara:** procesos con CNode, VSpace y TCB propios. Primero borra los slots 21..99 (el `if (sl != 22 || 1)` es siempre verdadero: borra todos). Crea arena P (60, 40 págs), arena de servicio (9) con un endpoint (21), envío (22, badge 77) y recepción (23).
**Qué comprueba:**
- `spawn(70, ...)` con `child_a`; mapear sobre una página del VSpace del hijo (`CHILD_STACK` en el VSpace 71) → `-EEXIST`; `CNODE_COPY` de la capacidad de servicio al CNode del hijo (slot 1, badge 5) funciona y repetirla da `-EINVAL` (el slot ya tiene algo); `TCB_RESUME` arranca al hijo, una segunda → `-EEXIST`.
- El hijo hace un Call a través de la capacidad puesta en SU cspace: la raíz recibe badge 5 y etiqueta 100, responde 200 y el hijo vuelve con 200 (corre en su propio espacio).
- Aislamiento: segundo hijo (`child_b`, `spawn(80, ...)` con endpoint de faltas con badge 3): su lectura salvaje llega a su manejador como falla de página (vector 14) en `VA(0)` (dirección de la raíz, que no existe en su espacio), con el badge 3; `REGS_READ` sobre el slot 5 (un resto vacío/muerto de `objects`: no hay capacidad de TCB) → `-EINVAL`; sobre 82 funciona y su `rip` está dentro de su código. Se mata su arena: no queda hilo; `REAP`.
- VSpace pequeño (4 páginas): mapear necesita tres niveles de tabla y no caben en dos páginas: `-ENOMEM` dos veces seguidas (no queda nada mapeado a medias).
- Bucle de 3000 rondas: arena de 2 páginas, CNode (61), `CNODE_COPY` de un slot, `KILL`, `REAP`. Si al matar un CNode no se devolvieran sus capacidades, se agotaría la tabla de 2048 (**`MUT_OBJ_KEEP_CNODE_CAPS`**, "cnode create/copy/kill round"). Al final hace `checks++` a mano (no pasa por `eq`).
**Estado que toca:** slots 9, 21..23, 30..32, 60..82, `VA(20)`.
**Usa:** `spawn` y bloques `child_a_*`/`child_b_*` · **La usa:** `_start_c`.

### `longsrv`
`static void longsrv(void)`  ·  `root/root_main.c:907`

**Qué hace:** servidor de mensajes largos de `long_ipc`. Registra `srvbuf` como su buffer IPC (`SET_IPCBUF`; si falla `sot_exit(4)`), pone `srvbuf.recv_index = 100` (donde caerán las capacidades recibidas). Bucle: `recv(94)`; guarda en `srv_*` la palabra de info completa (etiqueta, longitud y ncaps; `srv_info`), `mr[3]`, `mr[9]`, el `INFO` de los slots 100, 101 y 102, y el badge; si la etiqueta es `0x77` usa la notificación recibida (`sot_signal(100)`); prepara la respuesta (`mr[3..5] = 7, 8, 9`, `w = {INFO(0x99, 6, 0), 1, 2, 3}`), cuenta `srv_done` y `reply`; luego borra los slots 100..102 para la ronda siguiente.
**La usa:** `long_ipc`.

### `long_ipc`
`static void long_ipc(void)`  ·  `root/root_main.c:944`

**Qué hace / prepara:** mensajes largos y transferencia de capacidades. Borra los slots 90..119, arena L (90), endpoint (91), envío con derecho `GRANT` (92), envío sin grant (93), recepción (94), notificación (95) con espera (96) y señal con badge 6 y `GRANT` (97), TCB (98).
**Qué comprueba:**
- `SET_IPCBUF` con un buffer que cruza página (`0x8000000000 + 4088`) o en dirección de kernel (`0x1000`) → `-EINVAL`.
- `call` de 10 palabras y 2 capacidades por 92: el servidor ve etiqueta y longitud, `mr[3]`, `mr[9]`; llegan una notificación en el slot 100 y un endpoint en el 101 y nada en el 102; la respuesta larga vuelve con etiqueta `0x99`, longitud 6, palabras de registro y de buffer correctas. La capacidad de señal transferida conserva su badge 6 (el servidor señala, la raíz espera y obtiene 6).
- Sin derecho `GRANT` (llamada por 93): las palabras llegan y la capacidad no (`-EINVAL`). **Detectado por `MUT_IPC_NO_GRANT_CHECK`** ("...the capability did not").
- Hostil: slots de capacidad ajenos o vacíos (5 vacío; `UT` nunca transferible) y longitud 127: el kernel recorta a 120 palabras y ninguna capacidad basura llega.
- `KILL` y `REAP` de L.
**Estado que toca:** slots 90..119, `cbuf`, `srvbuf`, banderas `srv_*`, `STACK(0)`.
**Usa:** `longsrv`, `sot_call`, `sot_wait` · **La usa:** `_start_c`.

### `inb_`
`static int64_t inb_(uint64_t slot, uint64_t port)`  ·  `root/root_main.c:1014`

**Qué hace:** `SOT_OBJ_IOPORT_IN` de 1 byte por la capacidad `slot`. **Devuelve:** el valor o `-SOT_EPERM`.

### `outb_`
`static int64_t outb_(uint64_t slot, uint64_t port, uint64_t v)`  ·  `root/root_main.c:1015`

**Qué hace:** `SOT_OBJ_IOPORT_OUT` de 1 byte con valor `v`. **Devuelve:** 0 o `-SOT_EPERM`.

### `io_tests`
`static void io_tests(void)`  ·  `root/root_main.c:1018`

**Qué hace / prepara:** E/S: puertos, memoria de dispositivo, interrupciones. Borra slots 120..139.
**Qué comprueba:**
- Lectura de `0x3FD` por la capacidad de la raíz (todos los puertos).
- `IOPORT_MINT` de un rango estrecho 0x3F8..0x3FF (slot 120): funciona dentro; rechaza el controlador de teclado (`0x60`, `-EPERM`) (**`MUT_IO_NO_RANGE`**, "...refuses the keyboard controller"); rechaza un acceso que cruza el final (`0x3FF` de 2 bytes); no se puede ampliar (`-EINVAL`) pero sí estrechar (121); tamaño de acceso impar (3) → `-EPERM`. Escribe un texto por el puerto 0x3F8 desde la capacidad estrecha (se ve en la salida: `io: bytes written through an IOPort capability`, que busca `qemu_test.sh`). Un slot que no es IOPort → `-EPERM`.
- `DEVFRAME` del HPET (`0xFED00000`): mapeado sin caché, el registro de capacidades tiene el vendor id de Intel (0x8086). RAM (`0x2000000`) → `-EPERM` (**`MUT_DEV_ALLOW_RAM`**, "RAM is not device memory"); el APIC local (`0xFEE00000`), el I/O APIC (`0xFEC00000`) y el hueco legacy (`0xB8000`) → `-EPERM`; dirección no alineada → `-EINVAL`.
- Interrupciones: arena I (124), notificación (125), señal con badge 0x10 (126) y espera (127). `IRQ_BIND` de la línea 4 con una capacidad sólo-R → `-EINVAL`; con la de señal → ok (handler en 128); otra vez la misma línea → `-EEXIST`; línea 200 → `-EINVAL`. Pide interrupción de transmisión vacía al UART (`0x3F9 ← 2`); `wait` devuelve el badge 0x10; se calla el dispositivo, `IRQ_ACK`, `IRQ_CLEAR` libera la línea, `IRQ_SET` la reenlaza, otra vez `IRQ_CLEAR`, `DELETE`, y `KILL`/`REAP` de I.
**Estado que toca:** slots 120..139, `VA(30)` (mapa temporal del HPET), el puerto serie y la línea 4.
**Usa:** `inb_`, `outb_`, `map` · **La usa:** `_start_c`.

### `sc_client1`
`static void sc_client1(void)`  ·  `root/root_main.c:1072`

**Qué hace:** cliente de `sot_shaped`: `call` por el slot 172 con etiqueta 1; guarda en `sc_r1` la etiqueta de la respuesta y sale.

### `sc_client2`
`static void sc_client2(void)`  ·  `root/root_main.c:1082`

**Qué hace:** idéntico con etiqueta 2; guarda en `sc_r2`.

### `sc_server`
`static void sc_server(void)`  ·  `root/root_main.c:1092`

**Qué hace:** servidor de `sot_shaped` que mantiene dos llamadores a la vez: `recv(173)` (etiqueta → `got1`), `SAVE_CALLER` en el slot 160; `recv(173)` (→ `got2`), `SAVE_CALLER` en el 161 (si alguno falla sale con 5 o 6); pone `sc_saved = 1`; responde primero al segundo llamador con `send(161)` (etiqueta `got2*10+2`) y luego al primero con `send(160)` (`got1*10+1`); sale.

### `sot_shaped`
`static void sot_shaped(void)`  ·  `root/root_main.c:1114`

**Qué hace / prepara:** IPC con un solo `recv`/`send` para endpoints y notificaciones, variantes no bloqueantes y llamadores guardados. Borra slots 170..189, 160 y 161. Arena S (170), endpoint (171), envío (172), recepción (173).
**Qué comprueba:**
- `Poll` (`SOT_IPC_NB`) sobre un endpoint vacío vuelve de inmediato con mensaje vacío y badge 0; `NBSend` sin oyente se descarta con 0.
- Notificación (174) con señal badge 5 (175) y espera (176): `Poll` silencioso devuelve badge 0; `send` por 175 señala, `recv` por 176 espera y devuelve 5; `send` por la capacidad de espera → `-EINVAL`.
- Tres TCBs: `sc_server` (prio 12), luego `sc_client1`, y tras dormir `sc_client2`: el servidor retiene los dos llamadores a la vez; el cliente 1 recibe su respuesta (11) aunque se respondió último y el 2 la suya (22). Una respuesta guardada es de un solo uso: borrar el slot 160 después da `-EINVAL`.
- `KILL` y `REAP` de S.
**Estado que toca:** slots 160, 161, 170..179, `STACK(0..2)`, `sc_*`.
**Usa:** `sc_server`, `sc_client1`, `sc_client2`, `until` · **La usa:** `_start_c`. No hay mutante dedicado en `qemu_test.sh`.

### `tc_worker`
`static void tc_worker(uint64_t arg)`  ·  `root/root_main.c:1159`

**Qué hace:** guarda `arg` en `tc_arg` y luego incrementa `tc_count` para siempre. Se usa para comprobar que arrancó con `rdi = 77` (registros iniciales) y que un hilo suspendido no avanza.

### `tc_receiver`
`static void tc_receiver(void)`  ·  `root/root_main.c:1167`

**Qué hace:** `recv(193)`; guarda en `tc_got` la etiqueta recibida; sale.

### `tcb_control`
`static void tcb_control(void)`  ·  `root/root_main.c:1177`

**Qué hace / prepara:** control de TCB: registros antes de arrancar, suspender/reanudar, IPC cancelada y reintentada, prioridad. Arena T (190), TCB (191); `TCB_CONFIGURE` sólo de espacios y prioridad (`SOT_CFG_SPACE | SOT_CFG_PRIO`, ambos `SOT_CNODE_SELF`).
**Qué comprueba:**
- Sin contexto, `TCB_RESUME` → `-EINVAL`. Se leen y escriben los registros de un hilo no arrancado (`rip = tc_worker`, `rsp = STACK(3)`, `rdi = 77`); un `rip` de kernel → `-EINVAL` también aquí. Al reanudar, `tc_arg == 77` y `tc_count` avanza.
- `SUSPEND`: `tc_count` no cambia en 5 ticks; los registros se pueden leer y `rip` cae dentro de `tc_worker`; `RESUME` reanuda (un segundo → `-EEXIST`).
- Cambiar la prioridad de un hilo en marcha funciona; cambiar sus espacios → `-EEXIST`.
- Un hilo bloqueado en `Recv` (`tc_receiver` sobre el endpoint 192, recepción 193, envío 194) se suspende, su IPC se cancela y **se reintenta al reanudar**: un mensaje enviado después le llega (etiqueta 31). **Detectado por `MUT_SUSPEND_NO_RESTART`** ("...with the label we sent", o cuelgue).
- Mata y reapea las arenas.
**Estado que toca:** slots 190..199, `STACK(3)`, `tc_*`.
**Usa:** `tc_worker`, `tc_receiver` · **La usa:** `_start_c`.

### `libsot_mem`
`static void libsot_mem(void)`  ·  `root/root_main.c:1241`

**Qué hace / prepara:** la capa de memoria de libsot (`sot/mem.h`) contra el kernel real. Crea un `sot_mem_t` con sólo 3 slots (500..503) y un registro de rangos de 8 entradas, `ut = UT`.
**Qué comprueba:** `sot_map_new` de 4 páginas con 3 slots falla (-1), no filtra slots (`sot_slots_live == 0`) ni rangos de direcciones (`m.va.n == 0`) (todo-o-nada); 3 páginas caben; se leen y escriben la primera y la tercera; el mismo rango no puede tomarse dos veces; `sot_unmap_free` devuelve slots y rango; un nuevo mapeo reusa slots y la memoria vuelve a cero.
**Estado que toca:** slots 500..503, `VA(30)`. **Usa:** `sot_slots_init`, `sot_vareserve_init`, `sot_map_new`, `sot_unmap_free` · **La usa:** `_start_c`. Sin mutante dedicado.

### `w16`
`static void w16(uint8_t *p, uint16_t v)`  ·  `root/root_main.c:1273`

**Qué hace:** escribe `v` en `p[0..1]` en little-endian.

### `w32`
`static void w32(uint8_t *p, uint32_t v)`  ·  `root/root_main.c:1274`

**Qué hace:** escribe `v` en `p[0..3]` en little-endian (dos `w16`).

### `w64`
`static void w64(uint8_t *p, uint64_t v)`  ·  `root/root_main.c:1275`

**Qué hace:** escribe `v` en `p[0..7]` en little-endian (dos `w32`). Las tres sirven para fabricar el ELF de prueba en `elfimg`.

### `libsot_proc`
`static void libsot_proc(void)`  ·  `root/root_main.c:1278`

**Qué hace / prepara:** libsot de punta a punta. Fabrica en `elfimg` un ELF64 mínimo (ET_EXEC x86-64, entrada `CHILD_CODE`, un `PT_LOAD` R+X con el código de `child_a`) y lo procesa: `sot_elf_parse` lo acepta (un segmento, derechos 5), `sot_proc_create` crea los objetos, `sot_elf_load` carga la imagen (una página), `sot_proc_map_new` da una pila, se crea un endpoint con `RETYPE2` (610; envío badge 5 en 611, recepción en 612), se pone la capacidad de envío en el slot 1 del CNode del hijo con `CNODE_COPY` y se arranca con `sot_proc_start`.
**Qué comprueba:** el hijo cargado hace su Call con badge 5 y etiqueta 100; se responde 200; vuelve con 200.
**Estado que toca:** slots 610..612, 620..700, `VA(22)`, `elfimg`.
**Usa:** `w16`, `w32`, `w64`, funciones de `sot/load.h` y `sot/proc.h` · **La usa:** `_start_c`. Sin mutante dedicado.

### `libsot_spawn`
`static void libsot_spawn(void)`  ·  `root/root_main.c:1337`

**Qué hace / prepara:** `sot/spawn.h` en el kernel real. ELF con el código de `child_c`; `sot_spawn_configure` (CNode de 64 slots, VSpace de 24 páginas, imagen, buffer IPC y pila de 4 páginas); endpoint 640 (envío badge 9 en 641, recepción en 642); `sot_cs_give` da la capacidad de envío al hijo; `sot_spawn_launch` lo lanza con `argv = {"prog", "Z", "w"}`.
**Qué comprueba:** la primera capacidad entregada cae en el slot 8; el hijo lee su pila inicial como un runtime C y reporta por esa capacidad: badge 9, `argc = 3` en la etiqueta y `argv[1][0] = 'Z'` en `w[1]`; la raíz responde y el hijo sale.
**Estado que toca:** slots 640..642, 720..800, `VA(23)`.
**Usa:** `sot_spawn_configure`, `sot_cs_give`, `sot_spawn_launch` · **La usa:** `_start_c`. Sin mutante dedicado.

### `_start_c`
`void _start_c(const struct sot_bootinfo *bi)`  ·  `root/root_main.c:1381`

**Qué hace:** si `bi->magic`/`bi->version` no son `SOT_BOOTINFO_MAGIC`/`VERSION` imprime `root: BAD BOOTINFO` y sale con 1. Suma el tamaño de las regiones de tipo 1 (RAM), imprime `root: hello from the root task; <MiB> MiB of RAM handed over in <n> region(s), <ncpu> CPU(s)`, y ejecuta los escenarios en este orden: `objects`, `ipc_objects`, `wq_stale`, `ut_reset_busy`, `setprio`, `start_regs`, `reply_abandoned`, `vtsc_test`, `faults`, `processes`, `long_ipc`, `io_tests`, `sot_shaped`, `tcb_control`, `libsot_mem`, `libsot_proc`, `libsot_spawn`. Imprime `root: kernel objects ok, 0x<checks> checks` y `sot_exit(0)`.
**Parámetros:** `bi` — información de arranque entregada en `rdi` por [[root-start.S]].
**Devuelve:** no retorna. **Estado que toca:** todo lo anterior; consola. Esas líneas las busca `qemu_test.sh` (`root: hello from the root task; ...`, `0x0000000000000002 CPU(s)`, `root: kernel objects ok`).
**Notas:** los escenarios comparten slots y arenas; por eso cada uno limpia (`DELETE` de rangos de slots) lo que dejaron los anteriores. El orden importa.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/root|root]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

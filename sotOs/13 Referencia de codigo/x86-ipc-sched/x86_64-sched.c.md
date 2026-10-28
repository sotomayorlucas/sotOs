---
tipo: referencia-codigo
area: x86-ipc-sched
fuente: sotkernel/core/arch/x86_64/sched.c
tags: [referencia, codigo, x86-ipc-sched]
estado: completo
---

# core/arch/x86_64/sched.c

**Propósito del archivo:** planificador preemptivo de prioridad fija para una CPU (los AP siguen ociosos: colas por CPU y BKL vienen después). Mantiene el pool estático de TCBs (`pool[MAX_THREADS]`), las colas de ejecución por prioridad, el bloqueo/despertar de hilos, el cambio de contexto (`sched_switch`), el temporizador LAPIC y la vida/muerte de hilos (`thread_*`). Corre en anillo 0 con interrupciones enmascaradas (desde el temporizador, `int $0x81` y la ruta de syscall). Estructuras en [[x86_64-sched.h]]; el IPC ([[x86_64-ipc.c]]) llama a `sched_block`/`sched_wake`/`sched_switch`. Los TCB viven en un pool estático por ahora (el comentario del archivo dice que ubicarlos en memoria de arena por retype es parte de conectar F3 con el modelo de objetos F2).

## Estructuras y constantes

- `VEC_TIMER_` = 239: vector del temporizador LAPIC. `MSR_X2APIC_LVT_TIMER` 0x832, `MSR_X2APIC_TIMER_INIT` 0x838, `MSR_X2APIC_TIMER_CUR` 0x839, `MSR_X2APIC_TIMER_DIV` 0x83E: MSR x2APIC del temporizador.
- `pool[MAX_THREADS]`: todos los TCB; `id` = índice.
- `fpu_clean[512]` (alineado 16): estado FXSAVE con que arranca un hilo nuevo (se captura en `sched_init` tras `fninit`); `fpu_ready`: 1 cuando ya fue capturado.
- `runq[SCHED_PRIOS][MAX_THREADS]`: ring buffer por prioridad de `struct tref` (id, gen) para saltar entradas obsoletas; `rq_head[]`, `rq_len[]` por prioridad; `prio_bitmap` (bit p = la cola p no está vacía).
- `n_sleepers`: cantidad de hilos `TS_BLOCKED` con `wake_tick != 0` (permite saltarse el barrido en `sched_switch`).
- `idle` (hilo ocioso, prioridad 0, siempre ejecutable), `boot_thread` (hilo 0, de kernel, prio 31), `n_user_alive` (hilos de usuario vivos).
- Globales públicas: `sched_ticks`, `sched_current`, `sched_active`; `extern tsc_hz`, `tsc_delay_us`.
- Con `SOTK_TRACE_DUMP`: `struct prof { key; n }` y `profs[512]` (perfilador estadístico: hash de (id de hilo, rip>>4)).
- Con `SOTK_TRACE_POOL`: incluye `kern.h` e imprime el pool de páginas.

## Funciones

### `rq_push`
`static void rq_push(struct tcb *t)`  ·  `sched.c:51`

**Qué hace:** agrega `{t->id, t->gen}` al final de la cola `runq[t->prio]` (`(rq_head + rq_len++) % MAX_THREADS`) y activa el bit `t->prio` de `prio_bitmap`.
**Parámetros:** `t` hilo que pasa a ejecutable (el llamador pone `state = TS_RUNNABLE`).
**Devuelve:** nada. `KASSERT(rq_len[t->prio] < MAX_THREADS)`.
**Estado que toca:** `runq`, `rq_len`, `prio_bitmap`.
**Precondiciones e invariantes:** no comprueba duplicados: lo que mantiene a un hilo ejecutable con una sola entrada es que quien cambia su prioridad usa `rq_remove` antes (ver `thread_set_prio`).
**Usa:** — · **La usan:** `sched_init`, `thread_create_user`, `sched_wake`, `sched_switch`, `thread_resume`, `thread_set_prio`.

### `rq_remove`
`static int rq_remove(const struct tcb *t)`  ·  `sched.c:61`  (compilada sólo sin `MUT_SETPRIO_STALE`)

**Qué hace:** recorre la cola `runq[t->prio]` (la de la prioridad ACTUAL de `t`) de `head` a `head + len`; copia a `keep[]` todas las entradas salvo la que tiene `id == t->id && gen == t->gen`. Si no encontró ninguna devuelve 0 sin tocar nada. Si la encontró, reescribe la cola desde el índice 0 con `keep[]`, `rq_head[p] = 0`, `rq_len[p] = n`, y apaga el bit `p` de `prio_bitmap` si quedó vacía.
**Parámetros:** `t` hilo cuya entrada se quita; se lee `t->prio`, `t->id`, `t->gen` (no se modifica).
**Devuelve:** 1 si `t` estaba en la cola de su prioridad, 0 si no.
**Estado que toca:** `runq[p]`, `rq_head[p]`, `rq_len[p]`, `prio_bitmap`.
**Precondiciones e invariantes:** conserva el orden relativo de las demás entradas. Sostiene el invariante «un hilo ejecutable tiene como máximo una entrada». Debe llamarse ANTES de cambiar `t->prio` (usa la prioridad vieja para ubicar la cola). No mira `state`.
**Usa:** — · **La usa:** `thread_set_prio`.
**Notas:** costo O(`MAX_THREADS`) con un arreglo de pila de `MAX_THREADS` `tref`.

### `rq_pop_best`
`static struct tcb *rq_pop_best(void)`  ·  `sched.c:87`

**Qué hace:** en bucle: `KASSERT(prio_bitmap != 0)` (el ocioso siempre está ejecutable); `p = 31 - clz(prio_bitmap)` (la prioridad más alta con entradas); saca la cabeza de `runq[p]` (`rq_head` avanza, `rq_len--`, y si queda 0 apaga el bit); toma `t = &pool[r.id]` y lo devuelve si `t->gen == r.gen && t->state == TS_RUNNABLE`; si no (hilo muerto estando encolado, o ya no ejecutable) descarta la entrada y repite.
**Parámetros:** ninguno.
**Devuelve:** el hilo ejecutable de mayor prioridad (más antiguo dentro de ella: round robin).
**Estado que toca:** `runq`, `rq_head`, `rq_len`, `prio_bitmap`.
**Precondiciones e invariantes:** el idle (prio 0) nunca está bloqueado, de modo que el bucle termina.
**Usa:** — · **La usa:** `sched_switch`.
**Notas:** el chequeo es de generación y estado, NO de prioridad: por eso `thread_set_prio` no puede dejar una entrada vieja en otra cola (no se descartaría si el hilo es `TS_RUNNABLE`); la mueve con `rq_remove` (ver `thread_set_prio`).

### `alloc_tcb`
`static struct tcb *alloc_tcb(void)`  ·  `sched.c:107`

**Qué hace:** busca el primer slot con `state == TS_FREE`; fija `id = i`; `gen = g != 0 ? g : 1` (0 es "ningún hilo": un slot nunca usado arranca en 1); reinicia `wait_kind = W_NONE`, `wake_tick = 0`, `reply_to`/`reply_from` = {0,0}, `cs = NULL`, `fault_cid`, `fault_badge`, `ipcbuf`, `ffcid`, `fs_base`, `gs_base`, `suspended` = 0, `send_grant = 0`, `intercept`, `faulted`, `fmt`, `compat32`, `vtsc` = 0 (un hilo nuevo no tiene reloj virtual; `tcb_resume` lo pone después según el flag); si `fpu_ready` copia `fpu_clean` a `fpu`. Si no hay slot libre: `panic("out of threads")`.
**Parámetros:** ninguno.
**Devuelve:** el TCB inicializado (aún `TS_FREE`; el llamador fija `state`).
**Estado que toca:** `pool[i]`.
**Precondiciones e invariantes:** no reinicia `state`, `prio`, `kernel`, `as`, `wait_obj`, `send_badge`, `fsys`, `fw`, `dbg_*`, `ticks_run`; `thread_create_user` fija `state/prio/kernel/as/ticks_run`, pero `sched_init` sólo fija `state/kernel/prio` (`as` y `ticks_run` de los hilos 0 y 1 quedan en 0 por ser el pool estático virgen); `fsys` y `fw` quedan con el valor previo (se reescriben en `ipc_fault` antes de usarse).
**Usa:** `panic` · **La usan:** `sched_init`, `thread_create_user`.

### `seed_frame`
`static struct trapframe *seed_frame(struct tcb *t, uint64_t rip, uint64_t rsp, int user)`  ·  `sched.c:144`

**Qué hace:** fija `t->kstack_top = &t->stack[TSTACK_SIZE]`; ubica un `struct trapframe` al final de la pila (`kstack_top - sizeof`), lo pone todo a cero y lo arma como lo dejaría una interrupción: `rip`, `rsp` dados, `rflags = 0x202` (IF=1), `cs`/`ss` = 0x2B/0x23 si `user` (anillo 3), 0x08/0x10 si no. `t->saved = tf`.
**Parámetros:** `t` hilo · `rip` punto de entrada · `rsp` pila inicial (de usuario o de kernel) · `user` 1 = anillo 3.
**Devuelve:** el marco sembrado.
**Estado que toca:** `t->kstack_top`, `t->saved`, el marco en `t->stack`.
**Precondiciones e invariantes:** el marco es de 22 palabras (`sizeof(struct trapframe) == 176`).
**Usa:** — · **La usan:** `sched_init` (idle), `thread_create_user`.

### `idle_loop`
`static void idle_loop(void)`  ·  `sched.c:162`

**Qué hace:** bucle infinito `sti; hlt`: espera interrupciones con la CPU detenida. Es el `rip` del hilo ocioso.
**Parámetros/Devuelve:** no vuelve.
**Estado que toca:** ninguno propio (IF=1).
**Usa:** — · **La usa:** `sched_init` (como entrada del idle).

### `sched_init`
`void sched_init(void)`  ·  `sched.c:169`

**Qué hace:** captura `fpu_clean` con `fninit; fxsave`, `fpu_ready = 1`. Crea el hilo de arranque (`alloc_tcb`, id 0): `TS_RUNNING`, `kernel = 1`, `prio = SCHED_PRIOS - 1` (31: "supera a todo hasta que duerme"); `sched_current = boot_thread`. Crea el idle (id 1): `TS_RUNNABLE`, `kernel = 1`, `prio = 0`; `seed_frame(idle, idle_loop, <arg>, 0)` (el argumento `rsp` se evalúa antes de que `seed_frame` fije `kstack_top`, así que vale 0 en un TCB virgen); luego `idle->saved->rsp = kstack_top - 64` ("algo debajo del marco sembrado": 64 bytes bajo el tope, que cae dentro de los 176 bytes que ocupa el marco sembrado); `rq_push(idle)`.
**Parámetros/Devuelve:** ninguno.
**Estado que toca:** `fpu_clean`, `fpu_ready`, `boot_thread`, `idle`, `sched_current`, `pool[0..1]`, colas.
**Precondiciones e invariantes:** llamada una sola vez (por eso existe `sched_init_once`); debe correr en el hilo de arranque.
**Usa:** `alloc_tcb`, `seed_frame`, `rq_push` · **La usa:** `sched_init_once`.

### `thread_create_user`
`struct tcb *thread_create_user(struct uas *as, uint64_t entry, uint64_t stack_top, unsigned prio)`  ·  `sched.c:189`

**Qué hace:** `alloc_tcb`; `KASSERT(prio > 0 && prio < SCHED_PRIOS - 1)` (1..30); `state = TS_RUNNABLE`, `kernel = 0`, `prio`, `as`; `wake_tick = 0`, `ticks_run = 0`; `seed_frame(t, entry, stack_top, 1)`; `rq_push(t)`; `n_user_alive++`.
**Parámetros:** `as` espacio de direcciones del hilo (no se copia; compartido) · `entry` rip inicial · `stack_top` rsp inicial de usuario · `prio` 1..30.
**Devuelve:** el nuevo TCB. El llamador fija `cs`, `ipcbuf`, etc. después (los pone en cero `alloc_tcb`).
**Estado que toca:** `pool`, colas, `n_user_alive`.
**Usa:** `alloc_tcb`, `seed_frame`, `rq_push` · **La usan:** `root.c:161` (prio 20), `objs.c:466` (creación de hilos desde SOT_OBJ, con `tb->prio` del objeto hilo), `mk()` de [[x86_64-test_ipc.c]] (`test_ipc.c:36`) y [[x86_64-test_sched.c]] (`test_sched.c:58-61`).
**Notas:** prioridad 31 queda reservada al hilo de arranque; 0 al idle.

### `sched_block`
`void sched_block(struct tcb *t, uint64_t wake_tick)`  ·  `sched.c:210`

**Qué hace:** `t->state = TS_BLOCKED`; `t->wake_tick = wake_tick`; si `wake_tick != 0`: `wait_kind = W_SLEEP` y `n_sleepers++`. No cambia de hilo por sí misma (el llamador debe retornar `sched_switch`).
**Parámetros:** `t` hilo (típicamente el actual) · `wake_tick` tick absoluto de despertar (0 = sin plazo).
**Devuelve:** nada.
**Estado que toca:** `t->state`, `t->wake_tick`, `t->wait_kind` (sólo si duerme), `n_sleepers`.
**Precondiciones e invariantes:** con `wake_tick == 0` el llamador fija `wait_kind`/`wait_obj` (`do_send`, `do_recv`, `do_wait`). Llamarla con un hilo que ya dormía con plazo (`wake_tick != 0`) y un nuevo `wake_tick != 0` incrementaría `n_sleepers` dos veces y `sched_wake` lo decrementa una (verificado por lectura; ningún llamador actual lo hace: los de `syscall.c:110` y `sched_wait_all_user_until` llaman sobre el hilo que está corriendo).
**Usa:** — · **La usan:** `ipc.c` (`do_send`, `do_recv`, `do_wait`), `syscall.c:110` (SYS_SLEEP), `sched_wait_all_user`, `sched_wait_all_user_until`.

### `sched_wake`
`void sched_wake(struct tcb *t)`  ·  `sched.c:222`

**Qué hace:** si `t->state == TS_BLOCKED`: si `wake_tick != 0` hace `n_sleepers--`; `state = TS_RUNNABLE`; `wake_tick = 0`; `wait_kind = W_NONE`; `rq_push(t)`. Si no está bloqueado no hace nada.
**Parámetros:** `t` hilo a despertar.
**Devuelve:** nada.
**Estado que toca:** `t->state`, `wake_tick`, `wait_kind`, `n_sleepers`, colas.
**Precondiciones e invariantes:** idempotente para hilos no bloqueados (no encola dos veces por esta vía). Despierta también a un hilo `W_SUSPEND` si se la llama (pero `thread_resume` es el camino previsto; `suspended` quedaría en 1 en ese caso). Verificado por revisión de todos los llamadores: ninguno puede alcanzar un hilo `W_SUSPEND` (`thread_suspend` pone `wake_tick = 0`, así el barrido de `sched_switch` no lo toca; las colas de IPC lo descartan porque `wait_kind` ya no coincide; `do_reply` exige `W_CALL_REPLY`; `thread_release` sólo despierta `W_CALL_REPLY` y al hilo de arranque).
**Usa:** `rq_push` · **La usan:** `ipc.c` (muchas), `sched_switch` (sleepers), `thread_release`.

### `sched_switch`
`struct trapframe *sched_switch(struct trapframe *cur)`  ·  `sched.c:239`

**Qué hace:** guarda `cur` como marco del hilo actual y elige el siguiente. Antes de nada cierra la cuenta de CPU del hilo que sale: lee el TSC y suma a `prev->tsc_run` los ciclos desde `this_cpu()->switch_tsc` (si no es 0: la primera vez no hay tramo), y deja el TSC leído en `switch_tsc`; es un `rdtsc` por cambio, y de ahí sale `SOT_OBJ_TCB_CPUTIME` ([[x86_64-objs.c]]).
1. `prev = sched_current`; `prev->saved = cur`.
2. Si `!prev->kernel`: `fxsave` a `prev->fpu`; guarda `fs_base` (con `rdfsbase` si `fsgsbase_enabled`, si no `rdmsr(0xC0000100)`: el usuario pudo cambiarla); `gs_base = rdmsr(0xC0000102)` (IA32_KERNEL_GS_BASE guarda el GS del usuario mientras está en el kernel).
3. Si `prev->state == TS_RUNNING`: pasa a `TS_RUNNABLE` y `rq_push(prev)` (al final de su prioridad: expropiado o cedió). Si está bloqueado o libre no se reencola.
4. Si `n_sleepers != 0`: recorre el pool y `sched_wake` de cada `TS_BLOCKED` con `wake_tick != 0 && wake_tick <= sched_ticks`.
5. `next = rq_pop_best()`; `TS_RUNNING`; `ticks_run++`; `sched_current = next`.
6. Si `!next->kernel`: `fxrstor` de `next->fpu`; `vtsc_switch(next->vtsc)` ([[x86_64-vtsc.c]], `sched.c:256`: `CR4.TSD` puesto si el hilo tiene reloj virtual, limpio si no, solo en esta CPU); `pc->kstack_top` y `tss.rsp[0]` = `next->kstack_top` (la próxima trampa desde anillo 3 aterriza en SU pila); `uas_switch(next->as)` si `!prev || prev->as != next->as`; si `next->compat32`: escribe en `gdt[8]` un descriptor de datos con base = `fs_base` (32 bits) y carga `ds`/`es` = 0x4B, `fs` = 0x43; si no, `wrfsbase`/`wrmsr(0xC0000100)` con `next->fs_base`; finalmente `wrmsr(0xC0000102, next->gs_base)`.
7. Si `next` es de kernel y `prev` no: `write_cr3(kernel_cr3)` (tablas propias del kernel).
8. Devuelve `next->saved`.
**Parámetros:** `cur` marco vivo del hilo que sale (el que `isr` empujó).
**Devuelve:** el marco a reanudar (puede ser `cur` mismo si es el mismo hilo).
**Estado que toca:** `sched_current`, estados y colas, FPU, MSR FS/GS base, CR3 (vía `uas_switch`/`write_cr3`), `percpu.kstack_top`, `tss.rsp[0]`, `gdt[8]`, `percpu.tsd` y CR4 (vía `vtsc_switch`).
**Precondiciones e invariantes:** llamada con interrupciones enmascaradas; no soporta varias CPUs. Si `prev` acaba de liberarse (`thread_exit`), igual se guarda `fxsave` en su TCB (ya libre), no se reencola, y su marco se descarta.
**Usa:** `rq_push`, `sched_wake`, `rq_pop_best`, `uas_switch`, `rdmsr/wrmsr`, `this_cpu` · **La usan:** `sched_trap`, `resume_or_preempt`/`do_*` de `ipc.c`, `syscall.c` (YIELD, SLEEP, EXIT), `idt.c:103`.
**Notas:** `prev` nunca es NULL (el `!prev` del paso 6 es defensivo). Con `prev == next` (único ejecutable) no se re-mapea el espacio pero sí se recargan FS/GS/FPU.

### `prof_hit`
`static void prof_hit(const struct trapframe *tf)`  ·  `sched.c:323` (sólo `SOTK_TRACE_DUMP`)

**Qué hace:** cuenta una muestra en `profs[]`: `key = (id del hilo actual, o 99 si no hay) << 56 ^ (tf->rip >> 4)`; hash `(key * 0x9E37...) >> 55 & 511`; sondeo lineal de hasta 512 entradas hasta encontrar una vacía (`n == 0`) o la misma clave; fija `key` e incrementa `n`.
**Parámetros:** `tf` marco interrumpido por el temporizador.
**Estado que toca:** `profs`.
**La usa:** `sched_trap` en cada tick.

### `prof_dump`
`static void prof_dump(void)`  ·  `sched.c:340` (sólo `SOTK_TRACE_DUMP`)

**Qué hace:** hasta 16 veces, busca el `profs[]` con más muestras, y si `n == 0` corta; imprime `prof tN rip=.. n=..` (rip reconstruido `(key & 0x00FF...) << 4`) y pone esa `n` en 0 (para no repetirla).
**Estado que toca:** `profs`, consola.
**La usa:** `sched_dump`.

### `sched_dump`
`static void sched_dump(void)`  ·  `sched.c:356` (sólo `SOTK_TRACE_DUMP`)

**Qué hace:** imprime el estado de los hilos: (1) uno por línea para los no libres/no muertos/no kernel: id, estado, prio, wait_kind, wait_obj, wake_tick, rip guardado, `ticks_run`, `suspended`, `faulted`, `as`; (2) para los de id >= 16 no libres: `fault_badge`, `fmt`, `dbg_w`, `dbg_s`; (3) para los de id >= 16 con `as`: registros guardados, 8 bytes de código en `rip` y 4 palabras de la pila (leídos con `uas_copy`); luego `prof_dump()` e `ipc_dump()`.
**Estado que toca:** consola; lee `pool`.
**Usa:** `uas_copy`, `prof_dump`, `ipc_dump`, `kprintf` · **La usa:** `sched_trap` cada `SOTK_TRACE_DUMP * TICK_HZ` ticks.

### `sched_trap`
`struct trapframe *sched_trap(struct trapframe *tf)`  ·  `sched.c:394`

**Qué hace:** punto de entrada del planificador desde `trap_dispatch` (`idt.c:79`). Si `tf->vec == VEC_TIMER_` (239): `sched_ticks++`, `apic_eoi()`, (trazas: `SOTK_TRACE_POOL` imprime cada `SOTK_TRACE_POOL*TICK_HZ` ticks; `SOTK_TRACE_DUMP` hace `prof_hit` y `sched_dump` cada `SOTK_TRACE_DUMP*TICK_HZ`); si `!sched_active` devuelve `tf` sin cambiar de hilo. Para cualquier otro vector que llegue acá (p. ej. `int $0x81`, `VEC_YIELD`) y para el tick con el planificador activo: `return sched_switch(tf)`.
**Parámetros:** `tf` marco interrumpido.
**Devuelve:** marco a reanudar.
**Estado que toca:** `sched_ticks`, el LAPIC (EOI), y lo de `sched_switch`.
**Usa:** `apic_eoi`, `sched_switch` · **La usa:** `idt.c:79`. (Su prototipo está declarado en `idt.c`, no en `sched.h`.)
**Notas:** el EOI se envía antes de cambiar de hilo.

### `sched_start_timer`
`void sched_start_timer(void)`  ·  `sched.c:415`

**Qué hace:** `KASSERT(x2apic_init() == 0)` (idempotente: los registros del temporizador son MSR x2APIC; `KASSERT` nunca se compila fuera, así que la inicialización siempre corre); divisor 1 (`wrmsr(0x83E, 0xB)`); enmascara el LVT (`1<<16`); carga `0xFFFFFFFF` en el contador inicial; espera 1 ms con `tsc_delay_us(1000)`; `ticks_per_ms = 0xFFFFFFFF - CUR` (`KASSERT > 0`); programa el LVT periódico (`1<<17 | VEC_TIMER_`) y el contador inicial `ticks_per_ms * 1000 / TICK_HZ`; `sched_active = 1`.
**Parámetros/Devuelve:** ninguno.
**Estado que toca:** MSR del LAPIC, `sched_active`.
**Precondiciones e invariantes:** requiere `tsc_hz`/`tsc_delay_us` calibrados. Tras llamarla el planificador es preemptivo.
**Usa:** `x2apic_init`, `wrmsr`, `rdmsr`, `tsc_delay_us` · **La usan:** `root.c:160`, `ipc_selftest` (`test_ipc.c:144`), `sched_selftest` (`test_sched.c:65`).
**Notas:** los autotests (`test_ipc.c:220`, `test_sched.c:67`) y `root.c:174` apagan el temporizador con `sched_active = 0` y `wrmsr(0x832, 1u << 16)` al terminar.

### `sched_wait_all_user`
`void sched_wait_all_user(void)`  ·  `sched.c:433`

**Qué hace:** mientras `n_user_alive > 0`: `sched_block(sched_current, 0)` y `int $0x81` (cede la CPU; el hilo de arranque queda `TS_BLOCKED` sin plazo hasta que `thread_release` lo despierte con el último hilo de usuario).
**Parámetros/Devuelve:** ninguno.
**Estado que toca:** estado del hilo actual (el hilo de arranque).
**Precondiciones e invariantes:** debe llamarla el hilo de arranque con el planificador activo.
**Usa:** `sched_block` · **La usan:** `root.c:166` (sólo con `ROOT_WAIT_FOREVER`; si no, `root.c` usa `sched_wait_all_user_until(5000)`), `sched_selftest`.

### `tref_of`
`struct tref tref_of(const struct tcb *t)`  ·  `sched.c:442`

**Qué hace:** devuelve `{t->id, t->gen}`.
**Parámetros:** `t` hilo. **Devuelve:** su nombre estable. **Estado que toca:** ninguno.
**La usan:** `ipc.c` (colas y `reply_to`/`reply_from`), `thread_release`, `thread_kill`.

### `tref_get`
`struct tcb *tref_get(struct tref r)`  ·  `sched.c:448`

**Qué hace:** NULL si `r.id >= MAX_THREADS` o `r.gen == 0`; si no `t = &pool[r.id]` y lo devuelve sólo si `t->gen == r.gen` y `state` no es `TS_FREE` ni `TS_DEAD`.
**Parámetros:** `r` nombre. **Devuelve:** el hilo vivo o NULL (liberado o reutilizado).
**Estado que toca:** ninguno.
**Precondiciones e invariantes:** es lo que hace seguras las colas por nombre (el nombre de un hilo muerto nunca resuelve a otro).
**La usan:** `wq_pop`, `wq_pop_sender`, `do_reply`, `SYS_KILL`, `thread_kill`.

### `sched_tcb`
`struct tcb *sched_tcb(uint32_t id)`  ·  `sched.c:459`

**Qué hace:** `&pool[id]` si `id < MAX_THREADS`, si no NULL. No verifica estado ni generación.
**Parámetros:** `id`. **Devuelve:** TCB o NULL. **Estado que toca:** ninguno.
**La usa:** `objs.c` (operaciones sobre capabilities THREAD).

### `thread_release`
`static void thread_release(struct tcb *t)`  ·  `sched.c:469`

**Qué hace:** libera el slot de `t`. `KASSERT(!t->kernel)`; si estaba `TS_BLOCKED` con `wake_tick != 0`: `n_sleepers--`; `state = TS_FREE`; `gen++` (si da 0, pasa a 1: todo nombre en cola queda obsoleto); `KASSERT(n_user_alive > 0)`; `--n_user_alive`, y si llegó a 0 `sched_wake(boot_thread)`. Luego recorre el pool: todo hilo `TS_BLOCKED` con `wait_kind == W_CALL_REPLY` y `reply_from == {id, gen}` del liberado recibe `saved->rax = -32` (`-EPIPE`: el servidor murió), `reply_from = {0,0}`, `faulted = 0` y `sched_wake`.
**Parámetros:** `t` hilo de usuario a liberar.
**Devuelve:** nada.
**Estado que toca:** `t->state`, `t->gen`, `n_user_alive`, `n_sleepers`; marco guardado, `reply_from`, `faulted` y estado de los llamadores que esperaban a `t`.
**Precondiciones e invariantes:** no toca `t->as`, `t->cs` ni colas de endpoints (los nombres obsoletos se descartan en `wq_pop`). No limpia `fsys` del llamador (se reescribe en la próxima falta). Un llamador de `t` aún en cola (aún no recibido, `reply_from.gen == 0`) no se afecta: espera en el endpoint, no a `t`.
**Usa:** `tref_of`, `sched_wake` · **La usan:** `thread_exit`, `thread_kill`.

### `thread_suspend`
`void thread_suspend(struct tcb *t)`  ·  `sched.c:497`

**Qué hace:** detiene `t` (controlador de hilos de SOT_OBJ). `KASSERT(t != sched_current && !t->kernel)`; si `t->suspended` o `t->state == TS_FREE` vuelve. Si `t` estaba `TS_BLOCKED`: si dormía con plazo, `n_sleepers--` y `wake_tick = 0`; si esperaba por IPC (`W_RECV`, `W_SEND`, `W_CALL_REPLY`, `W_NOTIFY`), cancela la espera "reiniciable": `saved->rip -= 2` (las dos bytes de `syscall` vuelven al `rip`, así al reanudar ejecuta la misma instrucción) salvo en una falta pendiente cuyo `rip` ya está bien (formato `fmt`, o formato legado que no es de syscall); precisamente: `if (!t->faulted || (!t->fmt && (t->fw[0] >> 12 & 0xFF) == 1)) rip -= 2`. Luego `faulted = 0`, `reply_from = {0,0}`. En todos los casos: `state = TS_BLOCKED`, `wait_kind = W_SUSPEND`, `suspended = 1`.
**Parámetros:** `t` hilo a suspender (no el actual, no de kernel).
**Devuelve:** nada.
**Estado que toca:** estado, `wait_kind`, `suspended`, `wake_tick`, `n_sleepers`, `saved->rip`, `faulted`, `reply_from`.
**Precondiciones e invariantes:** un hilo suspendido mientras esperaba una respuesta ya no cumple `W_CALL_REPLY`, de modo que el `do_reply` del servidor devuelve `-EPIPE` en lugar de entregar. Un hilo suspendido estando `TS_RUNNABLE` queda `TS_BLOCKED`; su entrada de cola queda obsoleta por el chequeo de estado. Para hilos con `W_SLEEP` no se rebobina `rip` (no hay syscall a repetir; el `rax` ya está en 0).
**Usa:** — · **La usa:** `objs.c:1260`.
**Notas:** mutante `MUT_SUSPEND_NO_RESTART`: omite el `rip -= 2`, de modo que al reanudar el hilo continuaría tras la syscall con la espera cancelada (pierde el reintento): defecto intencional para los tests de suspensión.

### `thread_resume`
`void thread_resume(struct tcb *t)`  ·  `sched.c:524`

**Qué hace:** si `t->suspended`: `suspended = 0`, `wait_kind = W_NONE`, `state = TS_RUNNABLE`, `rq_push(t)`. Si no estaba suspendido, no hace nada.
**Parámetros:** `t` hilo. **Devuelve:** nada.
**Estado que toca:** `t->suspended`, `wait_kind`, `state`, colas.
**Precondiciones e invariantes:** el hilo retoma desde su marco guardado (con `rip` rebobinado si su IPC fue cancelado).
**Usa:** `rq_push` · **La usa:** `objs.c:457`.

### `thread_set_prio`
`void thread_set_prio(struct tcb *t, unsigned prio)`  ·  `sched.c:535`

**Qué hace:** `KASSERT(prio > 0 && prio < SCHED_PRIOS - 1)`. Sin `MUT_SETPRIO_STALE`: si `t->state == TS_RUNNABLE && rq_remove(t)` (estaba encolado en su prioridad vieja) hace `t->prio = prio` y `rq_push(t)`, moviendo su única entrada a la cola de la prioridad nueva (al final); si no estaba encolado (`TS_RUNNING`, bloqueado, etc.) sólo asigna `t->prio = prio`: quien lo vuelva ejecutable lo encolará con esa prioridad.
**Parámetros:** `t` hilo · `prio` 1..30.
**Devuelve:** nada.
**Estado que toca:** `t->prio`, colas (`runq`, `rq_head`, `rq_len`, `prio_bitmap`).
**Precondiciones e invariantes:** conserva que un hilo ejecutable tiene a lo sumo una entrada en las colas.
**Usa:** `rq_remove`, `rq_push` · **La usa:** `objs.c:1066`.
**Notas (defecto corregido):** antes la función hacía `t->prio = prio` y, si el hilo era `TS_RUNNABLE`, `rq_push(t)` suponiendo que la entrada vieja «quedaba obsoleta». Era falso: `rq_pop_best` descarta por generación y estado, no por prioridad, así que la entrada vieja seguía siendo válida y el hilo quedaba duplicado en dos colas (podía salir elegido desde la cola vieja, y la capacidad de 64 por cola podía agotarse por el `KASSERT` de `rq_push`). Mutante `MUT_SETPRIO_STALE`: restaura ese cuerpo (`rq_remove` no se compila) para probar que los tests detectan la duplicación.

### `thread_exit`
`void thread_exit(void)`  ·  `sched.c:551`

**Qué hace:** `thread_release(sched_current)`. El llamador debe luego `sched_switch` (el marco del hilo actual no se reanuda nunca).
**Parámetros/Devuelve:** ninguno.
**Estado que toca:** lo de `thread_release`.
**Usa:** `thread_release` · **La usan:** `syscall.c:102` (SYS_EXIT con planificador activo), `idt.c:102` (una falta no manejada termina sólo a ese hilo).

### `thread_kill`
`void thread_kill(struct tcb *t)`  ·  `sched.c:557`

**Qué hace:** `KASSERT(t != sched_current)`; si `tref_get(tref_of(t)) != NULL` (está vivo) llama `thread_release(t)`; si no, no hace nada (idempotente).
**Parámetros:** `t` hilo a terminar (otro distinto del actual).
**Devuelve:** nada.
**Estado que toca:** lo de `thread_release`.
**Usa:** `tref_get`, `tref_of`, `thread_release` · **La usan:** `SYS_KILL` (`ipc.c:704`), `objs.c:392,520,532`.
**Notas:** un hilo `TS_RUNNABLE` matado queda con una entrada obsoleta en `runq` (se descarta por generación).

### `sched_wait_all_user_until`
`int sched_wait_all_user_until(uint64_t ticks)`  ·  `sched.c:565`

**Qué hace:** `deadline = sched_ticks + ticks`; mientras `n_user_alive > 0 && sched_ticks < deadline`: `sched_block(sched_current, deadline)` (despierta con el último `thread_release` o al llegar el plazo, por el barrido de sleepers) y `int $0x81`. Devuelve `n_user_alive == 0`.
**Parámetros:** `ticks` plazo en ticks (1 tick = 1 ms con `TICK_HZ` = 1000).
**Devuelve:** 1 si todos terminaron, 0 si venció el plazo.
**Estado que toca:** estado del hilo actual.
**Usa:** `sched_block` · **La usan:** `finish()` de [[x86_64-test_ipc.c]] (plazo 3000 ticks, `test_ipc.c:69`) y `root.c:169` (plazo 5000, imagen de prueba sin `ROOT_WAIT_FOREVER`).
**Notas:** un fallo del plazo se trata como colgado (el test hace `panic`).

### `sched_init_once`
`void sched_init_once(void)`  ·  `sched.c:577`

**Qué hace:** llama `sched_init()` la primera vez (variable estática `done`) y no hace nada después.
**Parámetros/Devuelve:** ninguno.
**Estado que toca:** `done`, y lo de `sched_init`.
**Usa:** `sched_init` · **La usan:** `root.c:159`, `ipc_selftest`, `sched_selftest`.

### `sched_user_threads`
`unsigned sched_user_threads(void)`  ·  `sched.c:588`

**Qué hace:** devuelve `n_user_alive`.
**Estado que toca:** ninguno.
**La usan:** `objs.c:1519` (SOT_OBJ_STAT), tests (`panic` de `finish`, `KASSERT(== 4)` en `sched_selftest`).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/orch|orch]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

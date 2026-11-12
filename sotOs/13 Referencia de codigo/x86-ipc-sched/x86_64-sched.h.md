---
tipo: referencia-codigo
area: x86-ipc-sched
fuente: sotkernel/core/arch/x86_64/sched.h
tags: [referencia, codigo, x86-ipc-sched]
estado: completo
---

# core/arch/x86_64/sched.h

**Propósito del archivo:** cabecera de hilos y planificador (hoja de ruta F3). Una pila de kernel por hilo; el contexto guardado de un hilo es un `struct trapframe` en el tope de esa pila, de modo que todo cambio de contexto es "reanudar otro marco" por la salida normal de interrupción/syscall. Prioridades 0 (la más baja, el hilo ocioso) a `SCHED_PRIOS-1`, round robin dentro de una. Implementación en [[x86_64-sched.c]]; el IPC ([[x86_64-ipc.c]]) lee y escribe casi todos los campos de `struct tcb`. No define funciones; las declaraciones están al final y se documentan en [[x86_64-sched.c]].

## Estructuras y constantes

- `SCHED_PRIOS` 32 (prioridades 0..31), `MAX_THREADS` 64 (tamaño del pool de TCBs y de las colas), `TSTACK_SIZE` 8192 (bytes de pila de kernel por hilo), `TICK_HZ` 1000 (frecuencia del temporizador; un tick = 1 ms).
- `enum tstate`: `TS_FREE`=0 (slot libre), `TS_RUNNABLE` (en una cola de ejecución), `TS_RUNNING` (es `sched_current`), `TS_BLOCKED` (esperando; ver `wait_kind`), `TS_DEAD` (definido; nada en el kernel lo asigna: sólo se compara en `sched.c:297` (`sched_dump`) y `sched.c:390` (`tref_get`); `thread_release` libera con `TS_FREE`; verificado con grep en todo `sotkernel/`).
- `struct tref`: nombre de un hilo, `id` (índice en el pool) y `gen` (generación: se mueve cuando el slot se libera, así un nombre viejo nunca llega a un hilo nuevo que reusa el slot; misma idea que la época del arena). `gen == 0` significa "ningún hilo".
- `enum wait_kind`: `W_NONE`, `W_SLEEP` (dormido hasta `wake_tick`), `W_RECV` (bloqueado en Recv de un endpoint), `W_SEND` (Send encolado), `W_CALL_REPLY` (Call; esperando que lo reciban y luego la respuesta), `W_NOTIFY` (Wait de una notificación), `W_SUSPEND` (detenido por su controlador).
- `struct tcb`, campo por campo:
  - `saved`: puntero al marco donde vive su contexto cuando no corre (en su propia pila; también lo escribe el IPC para entregar mensajes a un hilo bloqueado).
  - `state`: `enum tstate`. `prio`: prioridad 0..31 (los hilos de usuario usan 1..30). `kernel`: 1 = hilo de kernel (cs 0x08, sin espacio de direcciones propio).
  - `id`: índice en el pool. `as`: espacio de direcciones del hilo (`struct uas *`; NULL en hilos de kernel). `kstack_top`: dirección del tope de su pila de kernel (se carga en `tss.rsp[0]` y `percpu.kstack_top` cuando corre).
  - `wake_tick`: con `TS_BLOCKED` y `!= 0`, duerme hasta ese tick (`sched_ticks`). `ticks_run`: porciones de tiempo recibidas (+1 cada vez que `sched_switch` lo elige). `tsc_run`: ciclos de TSC que el hilo ejecutó —`sched_switch` le suma los transcurridos desde el último cambio en esa CPU (`percpu.switch_tsc`) al sacarlo—; lo publica `SOT_OBJ_TCB_CPUTIME` en nanosegundos y `alloc_tcb` lo deja en 0. `gen`: se incrementa cuando se libera el slot.
  - `wait_kind`: qué espera un hilo `TS_BLOCKED`. `wait_obj`: dirección del endpoint/notificación para `W_RECV`, `W_SEND`, `W_NOTIFY` (y `W_CALL_REPLY` en cola). `send_badge`: de un emisor bloqueado, el badge de la capability con la que envió. `send_grant`: de un emisor bloqueado, si su mensaje puede llevar capabilities.
  - `reply_to` (`tref`): de un receptor, el llamador al que debe una respuesta (`gen` 0 = ninguno). `reply_from` (`tref`): de un llamador bloqueado, quién le debe la respuesta (`gen` 0 = su Call está en cola, aún no recibido).
  - `gs_base`: su base GS de usuario (se guarda en `IA32_KERNEL_GS_BASE` mientras corre en el kernel). `fs_base`: su puntero TLS, se carga en `IA32_FS_BASE` cada vez que corre.
  - `ipcbuf`: VA de usuario de su `struct sot_ipcbuf` (0 = ninguno). 
  - `ffva` (SÓLO con `MUT_FF_STALE_USE`): dirección de kernel cacheada al registrar el frame de faltas, usada sin resolver la época (defecto intencional).
  - `ffcid`: id de capability del frame donde se escriben sus marcos de falta (0 = ninguno); se resuelve, con la época, en cada uso.
  - `fault_cid`: id de capability del endpoint de faltas (0 = ninguno): las faltas se vuelven IPC a su manejador. `fault_badge`: badge con el que se entregan.
  - `intercept`: toda syscall de este hilo es una falta (un invitado cuyo kernel está emulado). `suspended`: detenido por su controlador, no ejecutable hasta reanudarlo (su IPC bloqueado fue cancelado). `faulted`: bloqueado esperando a su manejador de faltas; `fw` es su mensaje pendiente. `compat32`: corre en modo de compatibilidad de 32 bits (cs 0x1B, ss/ds/es 0x4B, fs vía la GDT).
  - `dbg_w[4]`, `dbg_s[4]`: depuración con `SOTK_TRACE_SYS`: última `REGS_WRITE` (rip, rax, rsp, rflags) y última falta de syscall (faultip, nr, rsp, rdi).
  - `vtsc`: el hilo tiene reloj virtual (`SOT_TCB_VTSC`): `sched_switch` le pone `CR4.TSD` al correrlo, su `RDTSC`/`RDTSCP` trampean y se contestan con el reloj virtual de [[x86_64-vtsc.c]] (`sched.h:63`). Lo pone `tcb_resume` desde el bit 16 de `tcbobj.flags`; `alloc_tcb` lo deja en 0.
  - `fsys`: la falta pendiente es una `UnknownSyscall` (una respuesta `SOT_REPLY_SYSRET` es válida). `fmt`: los mensajes de falta van en la disposición de marco de falta (label = tipo de falta, MRs = marco guardado), la que decodifican los clientes libsotapi.
  - `fw[20]`: `[0]` = info; `[1..]` = las palabras del mensaje MR0.. (el mensaje de falta del kernel).
  - `cs`: espacio de capabilities (compartido por los hilos de un proceso), `struct cspace *`.
  - `fpu[512]` (alineado a 16): área FXSAVE (x87/SSE), se guarda al sacarlo de la CPU. `stack[TSTACK_SIZE]` (alineado a 16): su pila de kernel.
- Globales: `volatile uint64_t sched_ticks` (ticks desde el arranque del temporizador), `struct tcb *sched_current` (hilo en ejecución), `int sched_active` (1 = el planificador está activo/preemptivo).

## Funciones

Ninguna se define en este archivo. Declaraciones (todas documentadas en [[x86_64-sched.c]]): `sched_init`, `thread_create_user`, `sched_start_timer`, `sched_block`, `sched_wake`, `sched_switch`, `sched_wait_all_user`, `sched_wait_all_user_until`, `sched_init_once`, `thread_exit`, `thread_suspend`, `thread_resume`, `thread_set_prio`, `thread_kill`, `sched_tcb`, `tref_of`, `tref_get`, `sched_user_threads`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/orch|orch]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

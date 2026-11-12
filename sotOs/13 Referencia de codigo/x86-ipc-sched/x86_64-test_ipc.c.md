---
tipo: referencia-codigo
area: x86-ipc-sched
fuente: sotkernel/core/arch/x86_64/test_ipc.c
tags: [referencia, codigo, x86-ipc-sched]
estado: completo
---

# core/arch/x86_64/test_ipc.c

**Propósito del archivo:** escenarios de arranque del IPC (código de prueba, no cuenta en el TCB). Cada escenario arma algunos hilos de usuario que comparten un espacio de direcciones y una disposición de capabilities, los corre hasta terminar bajo un plazo, y verifica el ORDEN y el contenido de lo que imprimieron (consola capturada). Un cuelgue es un fallo (`panic`), no un pase silencioso. Los programas de usuario están en `user_prog.S` (`prog_ipc_start`..`prog_ipc_end`: una página de código con muchos puntos de entrada `i_*`). Ejercita [[x86_64-ipc.c]] y [[x86_64-sched.c]].

## Estructuras y constantes

- `ias` (`struct uas`): espacio de direcciones común: código en `USER_BASE` (R+X), 8 páginas de pila R+W en `USER_BASE + 0x100000 + i*0x1000` (la pila del hilo `stack` = `n` termina en `USER_BASE + 0x101000 + n*0x1000 - 8`, es decir el tope de su página), y 8 páginas de bench en `0x8000200000` (R+W) a las que el kernel accede por `bench` (kernel VA) y el usuario por `BENCH_VA` = `0x8000200000` (en `i_bench`, `r13`).
- `store[4][CS_SLOTS]`, `cs[4]`: cuatro espacios de capabilities de 64 slots (uno por hilo del escenario); `out[512]`, `outn`: texto capturado de la consola y su largo.
- Programas (`user_prog.S`): `i_server` (recv; responde `m0 + 1000` con el badge visto en rdx; hasta `m0 == 0`; en error escribe "SBAD"), `i_client` (100 llamadas, cada una comprobada: rsi = i + 1000, rdx = badge 7; luego manda 0 para detener al servidor; escribe "OK\n" o "BAD\n"), `i_server_die` (recibe un Call y sale sin responder), `i_client_epipe` (Call; espera `-32`; escribe "EPIPE\n"), `i_hostile` (una syscall mal usada tras otra; cada una debe dar su errno; escribe "H\n" o "HBAD\n"), `i_nwait` (Wait; espera rdi == 5; escribe "N5\n"), `i_nsignal` (Signal), `i_victim` (recv eterno en ep1; escribiría "VBAD" si despertara), `i_controller` (SYS_KILL del slot 1, luego Call a ep1 con 42; espera rsi == 43; escribe "C\n"), `i_recvone` (recv; escribe "R\n"; responde con `m + 1`), `i_bench` (4096 Calls cronometrados con `rdtsc`/`rdtscp` contra `i_server`).

## Funciones

### `va`
`static uint64_t va(const uint8_t *sym)`  ·  `test_ipc.c:28`

**Qué hace:** devuelve `USER_BASE + (sym - prog_ipc_start)`: la dirección virtual en el espacio de usuario de un punto de entrada del código de `prog_ipc`.
**Estado que toca:** ninguno. **La usa:** `mk`.

### `mk`
`static struct tcb *mk(const uint8_t *entry, unsigned stack, unsigned prio, struct cspace *c)`  ·  `test_ipc.c:34`

**Qué hace:** crea un hilo de usuario en `ias` con `thread_create_user(&ias, va(entry), USER_BASE + 0x101000 + stack*0x1000 - 8, prio)` y le asigna el espacio de capabilities `c` (`t->cs = c`).
**Parámetros:** `entry` símbolo `i_*` · `stack` índice de página de pila (cada hilo la suya) · `prio` prioridad (1..30) · `c` su `cspace`.
**Devuelve:** el TCB (para registrar su `id`/`gen` en un slot THREAD).
**Estado que toca:** pool de hilos, colas de ejecución.
**Usa:** `thread_create_user`, `va` · **La usa:** `ipc_selftest`.

### `cap`
`static void cap(struct cspace *c, unsigned slot, uint8_t type, uint32_t obj, uint64_t badge)`  ·  `test_ipc.c:43`

**Qué hace:** pone `c->slot[slot]` con `type`, `obj`, `gen = 0`, `badge` (no toca `cid`, que `begin` dejó en 0: pool legacy).
**Parámetros:** `c` espacio · `slot` índice · `type` `enum cap_type` · `obj` id de endpoint/notificación/hilo · `badge`.
**Devuelve:** nada. **Estado que toca:** `*c`.
**La usa:** `ipc_selftest`.

### `begin`
`static void begin(void)`  ·  `test_ipc.c:52`

**Qué hace:** deja cada `cs[i]` apuntando a `store[i]` con `n = CS_SLOTS` y todos los slots a cero; `ipc_reset()` (vacía endpoints y notificaciones del pool); `console_capture_begin(out, sizeof out)`.
**Parámetros/Devuelve:** ninguno.
**Estado que toca:** `cs`, `store`, pools de IPC, captura de consola.
**Usa:** `ipc_reset`, `console_capture_begin` · **La usa:** `ipc_selftest` (al comienzo de cada escenario).

### `finish`
`static void finish(const char *what)`  ·  `test_ipc.c:65`

**Qué hace:** `sched_wait_all_user_until(3000)`; si devuelve 0 (plazo de 3000 ticks): `panic("ipc scenario '%s' HUNG: %u thread(s) still alive", what, sched_user_threads())`. Si no: `outn = console_capture_end()`.
**Parámetros:** `what` nombre del escenario. **Devuelve:** nada.
**Estado que toca:** `outn`; el hilo de arranque duerme mientras corren los de usuario.
**Usa:** `sched_wait_all_user_until`, `sched_user_threads` · **La usa:** `ipc_selftest`.
**Notas:** un cuelgue del IPC (receptor que nunca despierta) se convierte en panic con nombre de escenario.

### `has`
`static int has(const char *s)`  ·  `test_ipc.c:75`

**Qué hace:** 1 si la cadena `s` aparece en `out[0..outn)`, 0 si no (búsqueda ingenua).
**Estado que toca:** ninguno. **La usa:** `ipc_selftest` (en los `KASSERT`).

### `before`
`static int before(const char *a, const char *b)`  ·  `test_ipc.c:93`

**Qué hace:** busca la primera aparición de `a` y de `b` en `out`; devuelve 1 sólo si ambas existen y la de `a` está antes que la de `b`.
**Estado que toca:** ninguno. **La usa:** `ipc_selftest` (escenario 6).

### `shell_sort`
`static void shell_sort(uint64_t *a, unsigned n)`  ·  `test_ipc.c:113`

**Qué hace:** ordena `a[0..n-1]` ascendente con shell sort (gap n/2, /2). **La usa:** `ipc_selftest` (bench).

### `ipc_selftest`
`void ipc_selftest(void)`  ·  `test_ipc.c:127`

**Qué hace:** copia el código de `prog_ipc` a una página y arma `ias` (código, 8 páginas de pila, 8 de bench); `sched_init_once()`; `sched_start_timer()`. Corre los escenarios, cada uno con `begin()`, `cap()`, `mk()`, `finish()` y `KASSERT`:
1. **Eco, receptor esperando** (`i_server` prio 5, `i_client` prio 5): el servidor bloquea en recv antes y los Calls lo encuentran esperando (`do_send` con receptor). Espera "OK\n" y ninguna "BAD".
2. **Eco, emisor esperando** (cliente prio 10 > servidor 5): los Calls se encolan como emisores y el servidor los encuentra en cola (`wq_pop_sender`, `W_CALL_REPLY`). Mismo resultado.
3. **El servidor muere con un Call sin responder** (`i_server_die`, `i_client_epipe`): el llamador recibe `-EPIPE` (`thread_release` despierta con `-32`), no se queda esperando. Espera "EPIPE\n".
4. **Mal uso de cada syscall** (`i_hostile`; slot 0 = endpoint, slot 1 = notificación): cada abuso devuelve un errno y nada peor (recv sobre slot 99 -> -22; Call sobre slot vacío 2 -> -22; Reply sin llamador -> -1; Signal sobre slot 0 (un endpoint) -> -22; Kill sobre slot 0 -> -22; syscall 999 -> -38). Espera "H\n", sin "HBAD".
5. **Notificaciones** (dos variantes): waiter primero (`i_nwait` prio 5 > `i_nsignal` 4) y señal primero (nwait prio 4 < nsignal 5); en ambas "N5\n": la palabra no se pierde (badge 5 acumulado).
6. **Receptor matado mientras estaba en cola** (ep1: `i_victim` prio 6, `i_controller` prio 5 con un slot THREAD (`id`, `gen` del víctima), `i_recvone` prio 3): el mensaje debe ir al siguiente receptor, no al muerto. Espera "R\n" y "C\n", ningún "VBAD"/"BAD", y `before("R\n", "C\n")`. Imprime "ipc: rendezvous both ways, -EPIPE on a dead server, misuse refused, notifications, dead receivers skipped".
7. **Latencia de base**: 4096 Calls/Replys (`i_server` + `i_bench`), ordena las muestras con `shell_sort` e imprime min, p50 (`s[2048]`), p99 (`s[4096*99/100]`) en ciclos (2 cambios de contexto por viaje, misma CPU, sin cruce de mitigación). Medición, no aserción.
Al final deja `sched_active = 0` y enmascara el temporizador (`wrmsr(0x832, 1u<<16)`).
**Defectos que detectaría:** pérdida de mensaje o de badge en el rendezvous (1, 2), no despertar al llamador cuando muere el servidor (3), falta de validación de slots/syscalls (4), pérdida de bits de notificación (5), entrega a un nombre obsoleto/hilo muerto (6; `wq_pop` sin chequeo de generación), cuelgues (`finish`). No ejercita transferencia de capabilities, buffer IPC ni faltas como IPC (los ejercita `sotkernel/root/root_main.c`: p. ej. «sender with grant»/«sender without grant» y «call through a capability without grant», líneas 571-610, con el mutante `MUT_IPC_NO_GRANT_CHECK` en `tools/qemu_test.sh:108`; el frame de faltas y `SOT_REPLY_SYSRET`, con `MUT_FF_*`/`MUT_SYSRET_*`). No contiene ramas `MUT_*`; los mutantes de `ipc.c` se prueban con otros programas.
**Estado que toca:** `ias`, `store`, `cs`, `out`, pools de IPC, temporizador, `sched_active`, `bench` (memoria de arranque).
**Precondiciones e invariantes:** corre una vez en el arranque (llama `boot_alloc`, `uas_init`), después de `portal_selftest` según `main.c`; termina con el planificador desactivado.
**Usa:** `mk`, `cap`, `begin`, `finish`, `has`, `before`, `shell_sort`, `sched_init_once`, `sched_start_timer`, `uas_map` · **La usa:** `main.c:199`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/orch|orch]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

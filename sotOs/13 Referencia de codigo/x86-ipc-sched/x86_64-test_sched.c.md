---
tipo: referencia-codigo
area: x86-ipc-sched
fuente: sotkernel/core/arch/x86_64/test_sched.c
tags: [referencia, codigo, x86-ipc-sched]
estado: completo
---

# core/arch/x86_64/test_sched.c

**Propósito del archivo:** prueba de arranque del planificador (código de prueba, no cuenta en el TCB). Cuatro hilos de un mismo proceso: un girador que nunca cede (sólo el temporizador puede expropiarlo), uno que cede, uno dormilón de alta prioridad que debe expropiar al girador al despertar, y uno de baja prioridad que sólo puede correr cuando todo lo de arriba está bloqueado o terminó. El orden de su salida es la evidencia. Los programas de usuario están en `user_prog.S` (`prog_threads_start`, `t_busy`, `t_yield`, `t_sleep`, `t_low`). Corre en anillo 0 con el hilo de arranque; llama a [[x86_64-sched.c]].

## Estructuras y constantes

- Programas (de `user_prog.S`): `t_busy` (prio 5; gira ~100M ciclos de TSC y escribe "A\n"), `t_yield` (prio 5; escribe "B\n" y hace `SYS_YIELD` cinco veces), `t_sleep` (prio 10; `SYS_SLEEP` 20 ticks y escribe "C!\n"), `t_low` (prio 3; escribe "D\n"). Todos terminan con `SYS_EXIT`.
- Dirección de pila de cada hilo: `USER_BASE + 0x100000 + n*0x1000 - 8` (cuatro páginas R+W mapeadas).

## Funciones

### `find_from`
`static const char *find_from(const char *hay, unsigned n, const char *needle, unsigned m, unsigned from)`  ·  `test_sched.c:22`

**Qué hace:** búsqueda ingenua de subcadena: desde `from` hasta `n - m`, devuelve el puntero a la primera aparición de `needle` (de largo `m`) en `hay` (de largo `n`), o NULL.
**Parámetros:** `hay` texto capturado · `n` su largo · `needle` patrón · `m` su largo · `from` índice inicial.
**Devuelve:** puntero dentro de `hay`, o NULL.
**Estado que toca:** ninguno.
**La usa:** `sched_selftest`.

### `va_of`
`static uint64_t va_of(const uint8_t *sym)`  ·  `test_sched.c:36`

**Qué hace:** convierte un símbolo de entrada del código de usuario en su dirección virtual: `USER_BASE + (sym - prog_threads_start)` (el código se copia a una página mapeada en `USER_BASE`).
**Estado que toca:** ninguno.
**La usa:** `sched_selftest` para los `entry` de `thread_create_user`.

### `sched_selftest`
`void sched_selftest(void)`  ·  `test_sched.c:42`

**Qué hace:** (escenario) reserva una página con `boot_alloc` y copia `prog_threads_*`; `uas_init(&as)`; mapea el código en `USER_BASE` (R+X) y 4 páginas de pila (R+W); `sched_init_once()`; crea los hilos `a` (`t_busy`, prio 5), `b` (`t_yield`, 5), `c` (`t_sleep`, 10), `d` (`t_low`, 3); `KASSERT(sched_user_threads() == 4)`; `console_capture_begin(out, 256)`; `sched_start_timer()`; `sched_wait_all_user()` (el hilo de arranque duerme hasta que terminan los cuatro); `sched_active = 0`; enmascara el temporizador (`wrmsr(0x832, 1u<<16)`); `n = console_capture_end()`. Imprime los ticks y las porciones (`ticks_run`) de cada hilo.
**Qué espera ver (KASSERT):**
- `pb && pa && pc && pd`: aparecen "B\n", "A\n", "C!\n", "D\n".
- `nb == 5`: el cedente terminó sus cinco rondas.
- `a->ticks_run > 4`: el girador, que nunca cede, fue expropiado por el temporizador repetidamente.
- `pc < pa`: "C!" salió ANTES que "A": el dormilón de prio 10 despertó durante el giro y expropió al girador.
- `pd > pa && pd > pc`: el hilo de prio 3 corrió último, sólo cuando los demás terminaron.
Al final imprime "sched: preemption, yield, sleep/wake and strict priority order verified".
**Defectos que detectaría:** expropiación por temporizador rota (a no vería más de 4 porciones o `C!` saldría después de `A`), `sched_wake` que no encola, orden de prioridad invertido en `rq_pop_best` (`D` antes que `A`/`C`), `SYS_YIELD` que no rota (conteo de B).
**Estado que toca:** `sched_ticks`, el LAPIC (arranca y vuelve a enmascarar el temporizador), `sched_active`, la consola capturada.
**Precondiciones e invariantes:** corre una vez en el arranque con el hilo de arranque como único hilo de kernel; deja `sched_active = 0`.
**Usa:** `thread_create_user`, `sched_start_timer`, `sched_wait_all_user`, `find_from`, `va_of`, `console_capture_*` · **La usa:** `main.c:198`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/orch|orch]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

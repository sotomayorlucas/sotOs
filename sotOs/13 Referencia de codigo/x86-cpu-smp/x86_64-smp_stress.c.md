---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/smp_stress.c
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/smp_stress.c

**Propósito del archivo:** prueba F2 de deadlock con concurrencia real: una CPU mata y crea arenas en bucle mientras las otras entran y salen del kernel por el BKL, y la BSP vigila que todas progresen. Roles: CPU 0 = watchdog, CPU 1 = asesina (`killer`), CPU 2.. = trabajadoras (`worker`); requiere `-smp >= 3`. Se compila con `SELFTEST_SMP` (las AP llaman `smp_stress_ap` desde `ap_main`, [[x86_64-smp.c]]); usa [[x86_64-bkl.c]] y el modelo de arenas (`k_*`, `arena_tab`).

Comprobación en cada reap (bajo el BKL): ninguna CPU sigue ejecutando la arena que se libera.
Variantes que DEBEN fallar (ver `tools/qemu_test.sh`):
- `-DSELFTEST_KILL_WAITS -DSELFTEST_BLIND_SPIN`: kill espera los acks bajo BKL y el giro ignora el buzón: deadlock, el watchdog hace `panic`.
- `-DSELFTEST_NO_EPOCH_CHECK`: los trabajadores no validan la arena al entrar: use-after-free.
- `-DMUT_REAP_NO_ACK`: el reap del modelo ignora los acks: use-after-free.
Y una que debe PASAR: `-DSELFTEST_KILL_WAITS` sola (la otra solución de BklIpi.tla: se espera pero sirviendo el buzón).

## Estructuras y constantes
- `STRESS_ITERS` = 20000 (sobrescribible): iteraciones del asesino. `MAX_DYING` = 4: arenas muertas pendientes de reap simultáneas. `STALL_SECONDS` = 3: tiempo sin progreso que el watchdog toma como deadlock.
- `cur_target` (volatile u32): arena que los trabajadores "ejecutan" (0 = ninguna). `cur_epoch`: su época. `stop`: el asesino terminó. `stress_go`: la BSP inicializó el modelo (las AP esperan). `workers_done`: trabajadores terminados.
- `stat_kills`, `stat_reaps`, `stat_uaf`: contadores (kills, reaps, use-after-free detectados).

## Funciones

### `killer`
`static void killer(struct percpu *pc)`  ·  `smp_stress.c:41`

**Qué hace:** `STRESS_ITERS` veces: (1) bajo BKL, `k_arena_create(2)`; si `a > 0`: `KASSERT(k_retype(a, T_TCB, 1) > 0)` (anti-fuga: una arena que vive y muere debe devolver sus slots de capacidad, si el reap los pierde falla al llenarse `MAX_CAPS`), publica `cur_epoch = a_epoch` y `cur_target = a` (RELEASE); suelta BKL y `irq_enable`. (2) Si `a > 0`: espera 10 + (it%7)*10 `cpu_relax` para que los trabajadores entren; toma BKL; pone `cur_target = 0`; `k_arena_kill(a)`; `shootdown_post()`; `stat_kills++`. Con `SELFTEST_KILL_WAITS` espera bajo BKL `a_acks == a_cpus` (sirviendo el buzón salvo `SELFTEST_BLIND_SPIN`). Suelta, `irq_enable`, y agrega `a` a `dying[]` si cabe (`nd < MAX_DYING`). (3) Bajo BKL intenta `k_arena_reap` de cada arena en `dying`; si quedó `A_FREE` verifica que ninguna `percpu[c].running == d` (si no: `stat_uaf++` y `panic("use-after-free...")`), cuenta `stat_reaps++` y la saca de la lista; si no, la deja para el próximo intento (acks faltantes). `pc->iters++`. Al terminar el bucle principal drena `dying` (reap repetido con `cpu_relax`) y pone `stop = 1`.
**Parámetros:** `pc` — percpu de la CPU 1.
**Estado que toca:** modelo de arenas (`arena_tab`, `kst`), `cur_target`, `cur_epoch`, `stop`, `pc->iters`, contadores.
**Precondiciones e invariantes:** `k_init` ya corrió (BSP). Invariante verificado: no hay CPU con `running == arena` al liberarla (I6, UAF). Defecto detectado: `MUT_REAP_NO_ACK` (reap sin acks) provoca el `panic` de UAF.
**Usa:** `bkl_lock/unlock`, `k_arena_create/kill/reap`, `k_retype`, `shootdown_post`, `shootdown_serve`, `irq_enable` · **La usan:** `smp_stress_ap`.

### `worker`
`static void worker(struct percpu *pc)`  ·  `smp_stress.c:123`

**Qué hace:** hasta que `stop`: lee `cur_target` (ACQUIRE) y `cur_epoch` ("lo que este hilo ejecutaba"); `irq_enable` ("modo usuario": aquí se toman las IPI); 20 `cpu_relax`; `bkl_lock` ("un syscall: IF=0, BKL"); si `aid != 0` y (salvo `SELFTEST_NO_EPOCH_CHECK`) la arena está `A_LIVE` y su época coincide, hace `k_enter_kernel(cpu_id, aid)` y `pc->running = aid` (la validación de época equivale a "return-to-user no reanuda un hilo de arena muerta"); si `aid == 0`, `running = 0`. `bkl_unlock`, `irq_enable`, `pc->iters++`. Al salir incrementa `workers_done` (SEQ_CST).
**Parámetros:** `pc` — percpu de la trabajadora.
**Estado que toca:** `pc->running`, `pc->iters`, `workers_done`, estado de arena vía `k_enter_kernel`.
**Precondiciones e invariantes:** con `SELFTEST_NO_EPOCH_CHECK` el chequeo se elimina y una trabajadora puede marcar `running` sobre una arena muerta o reciclada: use-after-free que `killer` detecta.
**Usa:** `bkl_lock/unlock`, `k_enter_kernel` · **La usan:** `smp_stress_ap`.

### `smp_stress_ap`
`void smp_stress_ap(struct percpu *pc)`  ·  `smp_stress.c:153`

**Qué hace:** espera (`cpu_relax`) a `stress_go`; si `pc->cpu_id == 1` ejecuta `killer`, si no `worker`; luego `irq_enable` y `hlt` en bucle infinito.
**Usa:** `killer`, `worker` · **La usan:** `ap_main` ([[x86_64-smp.c]], con `SELFTEST_SMP`).

### `smp_stress_bsp`
`void smp_stress_bsp(void)`  ·  `smp_stress.c:168`

**Qué hace:** `KASSERT(n >= 3 && n <= MAX_CPUS)` con `n = cpus_expected`; `k_init(n)`; marca `stamp[c] = rdtsc()`; `stress_go = 1` (RELEASE); `irq_enable`. Bucle watchdog hasta `stop && workers_done == n - 2`: cada 1 ms (`tsc_delay_us(1000)`) compara `percpu[c].iters` de las CPU 1..n-1 con el último valor visto; si cambió actualiza `stamp`; si no cambió y pasaron más de `tsc_hz * STALL_SECONDS` (y no es una trabajadora tras `stop`) hace `panic("deadlock: cpu %u made no progress...")`. Al terminar suma `shootdowns` de todas, imprime estadísticas y `KASSERT(stat_kills > 0 && stat_reaps == stat_kills && stat_uaf == 0 && sd > 0)` y que cada trabajadora tenga `iters > 0`; imprime `"smp-stress: ok"`.
**Estado que toca:** inicializa el modelo (`k_init`), lee `percpu[*].iters/shootdowns`.
**Precondiciones e invariantes:** se llama en la BSP tras `smp_start`. Los `SELFTEST_KILL_WAITS`+`SELFTEST_BLIND_SPIN` detienen el progreso de la CPU 1 y disparan el panic de deadlock.
**Usa:** `k_init`, `tsc_delay_us`, `rdtsc`, `panic`, `kprintf` · **La usan:** `main.c:204`.
**Notas:** no se verifican acá `cpus_online` ni la afinidad de CPU.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

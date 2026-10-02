---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/cpuid.c
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/cpuid.c

**Propósito del archivo:** qué ve el anillo 3 cuando ejecuta `CPUID`. Bajo QEMU/KVM, el `CPUID` real dice «hay hipervisor» (hoja 1, bit 31 de ECX) y la hoja `0x40000000` deletrea «KVMKVMKVM»: lo primero que mira un código de evasión de sandbox. Los CPU Intel tienen CPUID faulting (el MSR `MSR_PLATFORM_INFO` bit 31 lo anuncia; `IA32_MISC_FEATURES_ENABLES` bit 0 lo activa): con eso puesto, ejecutar `CPUID` en CPL > 0 levanta un #GP en vez de responder, y KVM se lo ofrece a sus huéspedes. El manejador de #GP (`cpuid_emulate`, llamado desde `trap_dispatch` en [[x86_64-idt.c]], después de `vtsc_emulate` ([[x86_64-vtsc.c]]) y antes de que la falla llegue a cualquier otro manejador) corre el `CPUID` real, oculta el hipervisor y retoma justo después de la instrucción. Anillo 0 nunca se ve afectado (CPUID faulting solo aplica a CPL > 0): el kernel sigue viendo la verdad. Sin CPUID faulting (un emulador, una CPU vieja) no hay nada que ocultar: el kernel lo dice en el arranque y el anillo 3 ve el CPUID real. `cpuid_raw=1` en la línea de comandos apaga el ocultamiento aunque la CPU lo soporte.

**El perfil es por hilo.** El ocultamiento no es de la máquina sino del hilo que corre: el mismo bit que le da reloj virtual a un hilo (`SOT_TCB_VTSC`, ver [[x86_64-vtsc.c]]) decide si ese hilo ve o no el hipervisor. `cpuid_switch` lo aplica en cada cambio de contexto (la llama `vtsc_switch` desde `sched_switch`, [[x86_64-sched.c]]), encendiendo o apagando CPUID faulting en esta CPU y recordando el estado en `percpu.cpuidf` ([[x86_64-percpu.h]]) para no reescribir el MSR si no cambió. Y por si el hilo «la máquina como es» llega a trampear igual (la trampa puede quedar armada un instante después de un cambio, o el MSR puede no haberse apagado todavía), `cpuid_emulate` tiene una primera rama que le contesta el `CPUID` REAL y vuelve: un hilo sin perfil virtual ve el hipervisor aunque la trampa siga puesta. Antes del planificador no hay perfil que consultar y el ocultamiento vale para todo el anillo 3 (los autotests de arranque lo necesitan así).

## Estructuras y constantes

- `MSR_PLATFORM_INFO` = `0xCE`: MSR de Intel; bit 31 (`PLATFORM_CPUID_FAULT`) dice si la CPU soporta CPUID faulting.
- `MSR_MISC_FEATURES` = `0x140` (`IA32_MISC_FEATURES_ENABLES`): bit 0 lo activa para la CPU actual.
- `cpuid_fault_ok` (`static int`, `cpuid.c:31`): la CPU/hipervisor soporta CPUID faulting (lo decidió `cpuid_hide_init`, solo la CPU de arranque lo prueba).
- `cpuid_hide_on` (`int`, `cpuid.c:32`, no `static`): el ocultamiento está además encendido (CPUID faulting soportado Y no desactivado por `cpuid_raw=1`). La leen `cpuid_emulate`, `cpuid_hide_cpu`, `cpuid_switch` y `user_selftest`/`kmain` en [[x86_64-main.c]].

## Funciones

### `cpuid_hide_init`
`void cpuid_hide_init(int enable)`  ·  `cpuid.c:44`

**Qué hace:** sondea `MSR_PLATFORM_INFO` sin confiar en que exista. Guarda `before = trap_expect_hits()`, declara `trap_expect(13, 2)` (espera un #GP de 2 bytes: el `rdmsr` en sí) y ejecuta `rdmsr`; desarma con `trap_expect(-1, 0)`. Si `trap_expect_hits()` cambió (hubo #GP: el MSR no existe) o el bit 31 de `lo` no está puesto, imprime que esta CPU/hipervisor no tiene CPUID faulting y vuelve (el anillo 3 ve el CPUID real, hipervisor incluido). Si el bit está, fija `cpuid_fault_ok = 1`; si `enable` es falso, imprime que quedó apagado por la línea de comandos y vuelve. Si no, fija `cpuid_hide_on = 1`, llama `cpuid_hide_cpu()` (activa el faulting en esta misma CPU, la de arranque) e imprime que el anillo 3 ya no ve el hipervisor.
**Parámetros:** `enable` — si se quiere activar el ocultamiento cuando el hardware lo permite; `kmain` le pasa `cmdline_uint("cpuid_raw", 0) == 0` (por omisión, ocultar; `cpuid_raw=1` lo desactiva).
**Devuelve:** nada.
**Estado que toca:** `cpuid_fault_ok`, `cpuid_hide_on`; `IA32_MISC_FEATURES_ENABLES` de esta CPU (vía `cpuid_hide_cpu`); consola; `expect_vec`/`expect_skip`/`expect_hits` de [[x86_64-idt.c]] mientras dura la sonda.
**Precondiciones e invariantes:** solo la CPU de arranque, con una sola CPU corriendo (antes de `smp_start`): usa el mecanismo de `trap_expect` de un autotest de una sola CPU. Se llama después de `tsc_init()` en `kmain`.
**Usa:** `trap_expect`, `trap_expect_hits`, `rdmsr`, `cpuid_hide_cpu`, `kprintf` · **La usa:** `kmain` (`main.c:209`, justo después de `tsc_init()` y de fijar `vtsc_enabled`, y antes de `smp_start()`: la decisión queda tomada antes de que arranque cualquier otra CPU).

### `cpuid_hide_cpu`
`void cpuid_hide_cpu(void)`  ·  `cpuid.c:61`

**Qué hace:** si `cpuid_hide_on`, hace `wrmsr(MSR_MISC_FEATURES, rdmsr(MSR_MISC_FEATURES) | 1)` (activa CPUID faulting en la CPU actual) y además anota `this_cpu()->cpuidf = 1` (`cpuid.c:65`), para que `cpuid_switch` sepa en qué estado quedó el MSR y no lo reescriba de más. Si `cpuid_hide_on` es falso, no hace nada (ni siquiera toca el MSR ni el campo).
**Devuelve:** nada.
**Estado que toca:** `IA32_MISC_FEATURES_ENABLES` y `percpu.cpuidf` de la CPU actual.
**Precondiciones e invariantes:** asume que `cpuid_hide_init` ya decidió (en la CPU de arranque) que el hardware soporta el MSR; una CPU donde no existiera haría #GP aquí sin que nada lo atrape (no hay `trap_expect` en este camino). Exige además que la base de GS de esta CPU ya esté fijada (`this_cpu`); el comentario del código lo dice explícito: el faulting queda encendido hasta que el planificador empiece a elegir por hilo, de modo que los programas de anillo 3 del arranque vean el CPUID oculto.
**Usa:** `rdmsr`, `wrmsr`, `this_cpu` · **La usan:** `cpuid_hide_init` (en la propia CPU de arranque) y `ap_main` ([[x86_64-smp.c]], `smp.c:83`: cada CPU aplicada, una vez, después de que la de arranque ya decidió).

### `cpuid_switch`
`void cpuid_switch(int hide)`  ·  `cpuid.c:80`

**Qué hace:** aplica el perfil del hilo que va a correr a CPUID faulting en ESTA CPU. `pc = this_cpu()`; si `!cpuid_hide_on` (el hardware no lo soporta o `cpuid_raw=1`) o `pc->cpuidf == (uint8_t)hide` (ya está como se quiere) vuelve sin tocar nada; si no, anota `pc->cpuidf = (uint8_t)hide` y escribe `MSR_MISC_FEATURES` con el bit 0 puesto (`hide`) o limpio (`!hide`), preservando los demás bits (`rdmsr(...) | 1` / `rdmsr(...) & ~1ULL`). Una sola escritura de MSR, y solo cuando el estado cambia.
**Parámetros:** `hide` — el hilo que va a correr oculta (1) o no oculta (0) el hipervisor. Es el mismo bit de perfil que decide el reloj virtual: `vtsc_switch(next->vtsc)` se lo pasa tal cual, antes de aplicarle `vtsc_enabled`.
**Devuelve:** nada.
**Estado que toca:** `percpu.cpuidf` y `IA32_MISC_FEATURES_ENABLES` de esta CPU.
**Precondiciones e invariantes:** corre en la CPU que cambia de hilo, con la base de GS ya fijada (`this_cpu`). La caché `cpuidf` solo evita escrituras redundantes del MSR; arranca en 0 y `cpuid_hide_cpu` la pone en 1 al encender el faulting en el arranque, así que coincide con el MSR. Con `MUT_CPUID_ALWAYS_HIDE` lo primero que hace la función es `hide = 1` (`cpuid.c:75-77`): el defecto antiguo, todo hilo de la máquina recibe el CPUID oculto sin importar su perfil.
**Usa:** `this_cpu`, `rdmsr`, `wrmsr` · **La usa:** `vtsc_switch` ([[x86_64-vtsc.c]], `vtsc.c:58`, como primera línea), que a su vez la llama `sched_switch` ([[x86_64-sched.c]], `sched.c:256`) solo para hilos que no son de kernel.

### `cpuid_emulate`
`int cpuid_emulate(struct trapframe *tf)`  ·  `cpuid.c:96`

**Qué hace:** se llama para cada #GP; decide si es un `CPUID` de anillo 3 y, si lo es, lo responde él mismo. Si `!cpuid_hide_on`, o `tf->vec != 13`, o el CS no tiene RPL 3 (`!(tf->cs & 3)`), devuelve 0 de inmediato (no es asunto suyo). Lee los 2 bytes en `tf->rip` con `copy_from_user`; si falla o no son `0x0F 0xA2` (la codificación de `CPUID`), devuelve 0. Si no, toma `leaf = tf->rax`, `sub = tf->rcx`. **Primera rama (`cpuid.c:101-108`, salvo con `MUT_CPUID_ALWAYS_HIDE`):** si `sched_active && !vtsc_active()` — ya hay planificador y el hilo que corre NO tiene perfil virtual —, ejecuta `cpuid(leaf, sub, r)` tal cual, copia `r[0..3]` a `rax/rbx/rcx/rdx`, avanza `tf->rip += 2` y devuelve 1 SIN tocar nada: ese hilo pidió ver la máquina como es (un huésped de KVM) y la ve, hipervisor incluido, aunque la trampa siguiera armada (puede quedarlo un instante después de un cambio de contexto). Nótese que en esta rama no se llama a `vtsc_cpuid`: el hilo no tiene reloj virtual, no hay nada que compensar. Si el planificador todavía no está activo (los autotests de anillo 3 del arranque) o el hilo sí tiene perfil virtual, sigue al camino de ocultamiento. Salvo que se compile con `MUT_CPUID_NOHIDE`: si `leaf` cae en `0x40000000..0x4FFFFFFF` (por encima de la hoja básica más alta, el rango que un Intel sin hipervisor contesta con los datos de su hoja básica más alta), reemplaza `leaf` por esa hoja básica más alta (`cpuid(0,0,top); leaf = top[0]`) — así «KVMKVMKVM» nunca aparece. Ejecuta `cpuid(leaf, sub, r)` con la hoja (ya corregida); salvo con `MUT_CPUID_NOHIDE`, si la hoja pedida originalmente era 1, limpia el bit 31 de `r[2]` (ECX): oculta «hay hipervisor». Cualquier otra hoja (fabricante, familia/modelo, flags, caché) sale tal cual la CPU real la responde — el perfil es el del anfitrión, no de una celda, nota el comentario del archivo como un paso posterior. Copia `r[0..3]` a `rax/rbx/rcx/rdx` del marco, avanza `tf->rip += 2` (el tamaño de la instrucción `CPUID`), llama `vtsc_cpuid(t0)` ([[x86_64-vtsc.c]]; `cpuid.c:125`) y devuelve 1. `t0 = rdtsc()` se toma al ENTRAR a la función (antes de decodificar nada, `cpuid.c:89`); `vtsc_cpuid` solo hace algo si el hilo actual tiene reloj virtual (`SOT_TCB_VTSC`): hace avanzar el reloj virtual `N_CPUID` y oculta lo que costó esta emulación (y, bajo un hipervisor, el VM exit), para que `RDTSC`/`CPUID`/`RDTSC` no delate nada.
**Parámetros:** `tf` — el marco de la excepción (su `rax`/`rcx` de entrada son el leaf/subleaf pedidos; su `cs` da el anillo).
**Devuelve:** 1 si era un `CPUID` de anillo 3 y ya quedó respondido (el marco a reanudar está listo); 0 si no era de su competencia (sigue el camino normal de `trap_dispatch`).
**Estado que toca:** `tf->rax`, `tf->rbx`, `tf->rcx`, `tf->rdx`, `tf->rip`; el reloj virtual de [[x86_64-vtsc.c]] (vía `vtsc_cpuid`, solo si el hilo tiene el flag).
**Precondiciones e invariantes:** solo actúa con `cpuid_hide_on` puesto (si el hardware no soporta CPUID faulting, este camino nunca se alcanza porque el #GP no ocurriría). Dos mutantes:
- `MUT_CPUID_NOHIDE` (detectado por `tools/qemu_test.sh` bajo `QEMU_KVM=1`, construido con `bash build_kernel.sh ... -DMUT_CPUID_NOHIDE`) quita las dos correcciones (la de la hoja alta y la del bit 31): el programa de usuario `prog_cpuid` ([[x86_64-user_prog.S]]), corrido por `user_selftest` en [[x86_64-main.c]], ve entonces el hipervisor real y sale con un código distinto de 77, lo que dispara `KASSERT(rc == 77)` en `user_selftest` y el kernel entra en pánico (`PANIC: kassert failed: rc == 77`), que es justamente lo que el test del mutante espera.
- `MUT_CPUID_ALWAYS_HIDE` quita a la vez la primera rama de esta función y el respeto al perfil en `cpuid_switch` (ahí `hide = 1` siempre): el defecto antiguo, en que el ocultamiento era de la máquina y no del hilo. Lo detecta `vtsc_test` ([[root-root_main.c]]) imprimiendo `the machine as it is 0x0000000000000000` — el hilo sin perfil virtual tampoco ve el hipervisor —, y `tools/qemu_test.sh` lo exige bajo `QEMU_KVM=1` con la raíz cargada (`-initrd`, salida 33).
**Usa:** `copy_from_user`, `cpuid`, `rdtsc`, `sched_active`, `vtsc_active`, `vtsc_cpuid` · **La usan:** `trap_dispatch` ([[x86_64-idt.c]], `idt.c:87`: para todo #GP, DESPUÉS de `vtsc_emulate` y antes de mirar si viene de anillo 3 por el camino normal de fallas).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

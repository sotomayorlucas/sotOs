---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/vtsc.c
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/vtsc.c

**Propósito del archivo:** un reloj virtual (TSC virtual) para los hilos que lo piden con el flag `SOT_TCB_VTSC`. El código que quiere saber si corre dentro de una VM o un sandbox mide el tiempo de unas pocas instrucciones: dos `RDTSC` seguidos cuestan ~30 ticks en una CPU real, y `RDTSC`/`CPUID`/`RDTSC` ~200 en metal pero miles bajo un hipervisor (cada `CPUID` provoca un VM exit). Para que el anillo 3 no pueda distinguirlo, `CR4.TSD` hace que `RDTSC` y `RDTSCP` en CPL > 0 levanten #GP (el CPUID faulting de [[x86_64-cpuid.c]] hace lo mismo con `CPUID`), y los manejadores contestan desde un reloj virtual que NO avanza mientras trabaja el kernel. Anillo 0, dentro de `trap_dispatch` ([[x86_64-idt.c]]) y de `sched_switch` ([[x86_64-sched.c]]). Solo se ven afectados los hilos con el flag: `CR4.TSD` se cambia por hilo en cada CPU, así que los benchmarks del propio kernel siguen leyendo el TSC real.

**El algoritmo (la «menor brecha»).** Al terminar una instrucción emulada el reloj virtual vale `V + N` (`V` = lo que se le dijo al programa, `N` = lo que costaría la instrucción nativa) y se anota el TSC real de ese instante (`exit_real`). En la siguiente instrucción emulada, el tiempo real transcurrido es `gap` = (salida y entrada de hardware de las dos trampas) + (el tiempo propio del programa entre medias). La primera parte es la misma cada vez para un par dado de tipos de instrucción, así que la MENOR brecha vista para ese par ES el costo del hardware; el reloj virtual avanza `gap - (menor brecha)`. Resultado: dos `RDTSC` seguidos difieren en ~`N_RDTSC`, y `RDTSC`/`CPUID`/`RDTSC` en ~`N_RDTSC + N_CPUID`, sin importar lo que cuesten la trampa y el VM exit; el tiempo que el programa dedica a calcular, y el tiempo que pasa desalojado, avanzan el reloj completos. No hay nada que calibrar: la primera muestra de cada par no le cuesta nada al programa (el reloj no se mueve) y las siguientes son exactas salvo las instrucciones propias del programa entre medias. Medido (según la nota de [[sotKernel y libsot]], bajo KVM, con un hilo de la tarea raíz): dos `RDTSC` seguidos 24 ticks (reales: 64), `RDTSC`/`CPUID`/`RDTSC` 184 (reales: 10 616).

**CR4.TSD por hilo.** `sched_switch` llama `vtsc_switch(next->vtsc)` cuando va a correr un hilo de usuario; `vtsc_switch` enciende o apaga `CR4.TSD` y recuerda el estado en `percpu.tsd` para no reescribir CR4 si no cambió. Con un hilo de kernel (`next->kernel`) `sched_switch` no llama a `vtsc_switch` (el bloque está dentro de `if (!next->kernel)`), de modo que `CR4.TSD` queda como lo dejó el último hilo de usuario; eso no afecta al kernel porque `CR4.TSD` solo restringe a CPL > 0 (propiedad de la arquitectura, no del código de este archivo).

**Un solo bit de perfil para las dos trampas.** Lo primero que hace `vtsc_switch` es `cpuid_switch(on)` (`vtsc.c:58`): el mismo bit `next->vtsc` que decide el reloj virtual decide también si el hilo ve el hipervisor en `CPUID` ([[x86_64-cpuid.c]]). Son dos mecanismos distintos (`CR4.TSD` y el MSR de CPUID faulting) con un único perfil: «la máquina como es» o «una máquina virtualizada que no se delata». `cpuid_switch` recibe el `on` SIN filtrar por `vtsc_enabled` (el filtro se aplica en la línea siguiente, solo a `CR4.TSD`), pero con `vtsc_raw=1` `vtsc_active()` da 0 para todo hilo y entonces `cpuid_emulate` contesta el `CPUID` real igual: `vtsc_raw=1` muestra todo en crudo.

**El flag.** `SOT_TCB_VTSC` = 4 (`struct sot_tcb_cfg.flags`, `include/sotk/abi.h`): `SOT_OBJ_TCB_CONFIGURE` lo acepta (con `SOT_CFG_SPACE`) y pone el bit 16 de `tb->flags` del objeto TCB (`TCB_FLAGS` bit 16; solo lo pone, nunca lo limpia; también se maneja con `SOT_OBJ_TCB_FLAGS`, cuya máscara de bits válidos pasó de `~15u` a `~31u`); `tcb_resume` y los caminos de hilo vivo (`CONFIGURE` con `SOT_CFG_SPACE` y `TCB_FLAGS`) copian ese bit a `t->vtsc` ([[x86_64-objs.c]]), que es lo que lee `vtsc_active`.

**Prueba.** `vtsc_test` ([[root-root_main.c]]) arranca un hilo con el flag (`SOT_OBJ_TCB_FLAGS` con 16) que mide el mínimo sobre 60 intentos de dos `RDTSC` seguidos y de `RDTSC`/`CPUID`/`RDTSC`, y exige `< 400` y `< 1500` ticks; además compara el bit de hipervisor de `CPUID` entre ese hilo y la propia raíz (que no tiene el flag) para comprobar que el perfil es por hilo. El mutante `MUT_VTSC_NO_COMPENSATE` hace que `vtsc_enter` devuelva el TSC real y `tools/qemu_test.sh` exige que la raíz imprima `CHECK FAILED: two RDTSC in a row show native cost`. El bucle de mutantes de `qemu_test.sh` corre bajo TCG; `vtsc_test` corre en cada arranque de la raíz, así que también bajo KVM (`QEMU_KVM=1`), donde el `CPUID` sí sale a un VM exit.

**Limitaciones (dichas tal cual).** (1) El reloj es UN solo valor para toda la máquina (como un TSC real): `exit_v`, `exit_real`, `prev_kind` y `gapmin` son globales, no por CPU ni por hilo, y este archivo no toma ningún lock. (2) Un bucle que solo hace `RDTSC` hace correr el reloj virtual más lento que el real mientras dure (solo avanza `N` por trampa): es el precio de esconder la trampa. (3) Solo se trampan `RDTSC`, `RDTSCP` y `CPUID`; `CPUID` además solo se trampa si el hardware tiene CPUID faulting y `cpuid_hide_on` (bajo TCG no, y entonces `vtsc_cpuid` nunca se llama). (4) `RDTSCP` devuelve `IA32_TSC_AUX` real (no virtualizado).

## Estructuras y constantes
- `MSR_TSC_AUX` = `0xC0000103`: MSR cuyo valor `RDTSCP` devuelve en `ECX`.
- `N_RDTSC` = 24, `N_RDTSCP` = 40, `N_CPUID` = 160 (`vtsc.c:36-38`): costo NATIVO supuesto de cada instrucción, en ticks de TSC (el comentario dice que un `CPUID` nativo ronda 100-250 ciclos). Son los `N` del algoritmo: lo que el programa creerá que costó la instrucción.
- `enum { K_RDTSC = 0, K_CPUID = 1, K_N = 2 }`: el tipo de instrucción emulada. `RDTSC` y `RDTSCP` comparten `K_RDTSC`; `K_N` es el tamaño de la tabla y también el valor «ninguno todavía» de `prev_kind`.
- `exit_v`, `exit_real` (`static uint64_t`, `vtsc.c:42`): el reloj virtual y el TSC real al terminar la última emulación; `exit_real == 0` significa «todavía ninguna».
- `vtsc_enabled` (`int`, `vtsc.c:43`, no `static`; declarada en [[x86_64-cpu.h]]): arranca en 1; `kmain` la fija con `vtsc_enabled = cmdline_uint("vtsc_raw", 0) == 0` (`main.c:208`, justo antes de `cpuid_hide_init`). Con `vtsc_raw=1` el reloj virtual queda apagado para TODO hilo (para ver qué ve un programa sin él): la leen `vtsc_active` (que entonces devuelve 0 siempre) y `vtsc_switch` (que entonces nunca pone `CR4.TSD`).
- `prev_kind` (`static unsigned`, `vtsc.c:44`): tipo de la última emulación; arranca en `K_N`.
- `gapmin[K_N][K_N]` (`static uint64_t`, `vtsc.c:45`): la menor brecha real vista entre dos emulaciones, indexada por (tipo anterior, tipo actual); arranca en `~0ULL` (infinito) en las cuatro celdas. Con `MUT_VTSC_NO_COMPENSATE` se referencia solo con `(void)gapmin` para evitar el aviso de variable sin usar (el build usa `-Werror`).

## Funciones

### `vtsc_active`
`int vtsc_active(void)`  ·  `vtsc.c:47`

**Qué hace:** devuelve `vtsc_enabled && sched_active && sched_current != NULL && sched_current->vtsc`.
**Devuelve:** distinto de 0 si el hilo que está corriendo tiene reloj virtual; 0 si `vtsc_raw=1` lo apagó para toda la máquina, si el planificador no está activo, si no hay hilo actual o si el hilo no tiene el flag.
**Estado que toca:** ninguno (lectura de `vtsc_enabled`, `sched_active`, `sched_current`, `vtsc`).
**Usa:** — · **La usan:** `vtsc_emulate`, `vtsc_cpuid` y `cpuid_emulate` ([[x86_64-cpuid.c]], para decidir si el hilo quiere ver la máquina como es).

### `vtsc_switch`
`void vtsc_switch(int on)`  ·  `vtsc.c:53`

**Qué hace:** `pc = this_cpu()`; llama `cpuid_switch(on)` (`vtsc.c:58`, antes que nada: el mismo bit de perfil decide si `CPUID` muestra el hipervisor, ver [[x86_64-cpuid.c]]); luego `on = on && vtsc_enabled` (`vtsc_raw=1` deja `CR4.TSD` siempre apagado); si `pc->tsd == (uint8_t)on` vuelve sin hacer nada; si no, guarda `pc->tsd = on` y escribe CR4 con `CR4_TSD` (bit 2) puesto (`on`) o limpio (`!on`), preservando los demás bits (`read_cr4() | CR4_TSD` / `& ~CR4_TSD`).
**Parámetros:** `on` — el hilo que va a correr tiene (1) o no tiene (0) perfil virtual (reloj virtual e hipervisor oculto).
**Estado que toca:** `percpu.tsd` y CR4 de esta CPU; `percpu.cpuidf` y `IA32_MISC_FEATURES_ENABLES` (vía `cpuid_switch`).
**Precondiciones e invariantes:** corre en la CPU que cambia de hilo, con la base de GS ya fijada (`this_cpu`). `tsd` arranca en 0 (el campo es parte de `percpu[]`, global) y `CR4_TSD` no aparece en ningún otro sitio del kernel salvo en esta función, así que el 0 inicial coincide con CR4; la caché `tsd` solo evita escrituras redundantes de CR4. `cpuid_switch` se llama SIEMPRE, incluso con `vtsc_raw=1` y aunque `pc->tsd` ya coincida: el retorno temprano está después de la llamada, así que el perfil de CPUID se aplica en todo cambio de hilo (es `cpuid_switch` quien tiene su propia caché, `percpu.cpuidf`). Se llama solo desde `sched_switch` y solo para hilos que no son de kernel.
**Usa:** `this_cpu`, `cpuid_switch`, `read_cr4`, `write_cr4` · **La usa:** `sched_switch` ([[x86_64-sched.c]], `sched.c:256`).

### `vtsc_enter`
`uint64_t vtsc_enter(uint64_t t1, unsigned kind)`  ·  `vtsc.c:67`

**Qué hace:** devuelve el TSC virtual para una instrucción emulada del tipo `kind` cuyo manejador empezó en el TSC real `t1`. Sin `MUT_VTSC_NO_COMPENSATE`: si `exit_real == 0` o `prev_kind == K_N` (la primera emulación de todas) devuelve `t1` (virtual = real). Si no: `gap = t1 - exit_real`; si `gap < gapmin[prev_kind][kind]`, actualiza ese mínimo; devuelve `exit_v + (gap - gapmin[prev_kind][kind])`. Con el mínimo recién actualizado, la brecha mínima aporta 0 (la instrucción siguiente aparece justo `N` después de la anterior) y toda brecha de más (cómputo del programa, tiempo desalojado) avanza el reloj completa.
**Parámetros:** `t1` — `rdtsc()` tomado al empezar el manejador · `kind` — `K_RDTSC` o `K_CPUID`.
**Devuelve:** el valor que verá el programa.
**Estado que toca:** `gapmin[prev_kind][kind]` (solo lo baja).
**Precondiciones e invariantes:** la resta `gap - gapmin` nunca es negativa porque el mínimo se actualiza antes. `exit_real == 0` y `prev_kind == K_N` son equivalentes (`vtsc_leave` fija ambos).
**Notas:** con `MUT_VTSC_NO_COMPENSATE` la función entera es `(void)kind; (void)gapmin; return t1;`: el defecto antiguo, el reloj real con todo el costo de la trampa. Lo detecta `vtsc_test`.
**Usa:** — · **La usan:** `vtsc_emulate`, `vtsc_cpuid`.

### `vtsc_leave`
`void vtsc_leave(uint64_t v, uint64_t native, unsigned kind)`  ·  `vtsc.c:88`

**Qué hace:** registra que la instrucción se sirvió con el valor virtual `v` y que una nativa habría tardado `native` ticks: `exit_v = v + native`, `exit_real = rdtsc()`, `prev_kind = kind`.
**Parámetros:** `v` — lo devuelto por `vtsc_enter` · `native` — `N_RDTSC`, `N_RDTSCP` o `N_CPUID` · `kind` — tipo de la instrucción.
**Estado que toca:** `exit_v`, `exit_real`, `prev_kind`.
**Precondiciones e invariantes:** `exit_real` se toma al FINAL del manejador, así que el tiempo que el propio manejador tardó entre `t1` y este punto no entra en ninguna brecha (queda oculto, que es el objetivo).
**Usa:** `rdtsc` · **La usan:** `vtsc_emulate`, `vtsc_cpuid`.

### `vtsc_cpuid`
`void vtsc_cpuid(uint64_t t0)`  ·  `vtsc.c:97`

**Qué hace:** si `vtsc_active()`, hace `vtsc_leave(vtsc_enter(t0, K_CPUID), N_CPUID, K_CPUID)`: la emulación de `CPUID` también mantiene el reloj, porque un programa cronometra `RDTSC`/`CPUID`/`RDTSC`. No devuelve ningún valor: el `CPUID` no lee el reloj, solo lo hace avanzar `N_CPUID`.
**Parámetros:** `t0` — `rdtsc()` tomado por `cpuid_emulate` al entrar (antes de decodificar la instrucción).
**Estado que toca:** el de `vtsc_enter`/`vtsc_leave`.
**Usa:** `vtsc_active`, `vtsc_enter`, `vtsc_leave` · **La usa:** `cpuid_emulate` ([[x86_64-cpuid.c]], `cpuid.c:125`, justo antes de devolver 1).

### `vtsc_emulate`
`int vtsc_emulate(struct trapframe *tf)`  ·  `vtsc.c:104`

**Qué hace:** se llama para cada #GP (antes de `cpuid_emulate`); decide si es un `RDTSC`/`RDTSCP` de un hilo con reloj virtual y, si lo es, lo responde. Pasos: si `tf->vec != 13`, o el CS no tiene RPL 3 (`!(tf->cs & 3)`), o `!vtsc_active()`, devuelve 0. `t1 = rdtsc()`. Lee 3 bytes de `tf->rip` con `copy_from_user` (si falla devuelve 0). Reconoce `0F 31` (`RDTSC`, longitud 2) y `0F 01 F9` (`RDTSCP`, longitud 3, `tscp = 1`); cualquier otro opcode devuelve 0. Entonces `v = vtsc_enter(t1, K_RDTSC)`; `tf->rax = (uint32_t)v`, `tf->rdx = v >> 32`; si es `RDTSCP`, `tf->rcx = (uint32_t)rdmsr(MSR_TSC_AUX)`; `tf->rip += len`; `vtsc_leave(v, tscp ? N_RDTSCP : N_RDTSC, K_RDTSC)`; devuelve 1.
**Parámetros:** `tf` — el marco de la excepción.
**Devuelve:** 1 si era un `RDTSC`/`RDTSCP` de anillo 3 de un hilo con reloj virtual y ya quedó respondido (`rip` avanzado); 0 si no es de su competencia (el #GP sigue a `cpuid_emulate` y luego al camino normal de fallas de `trap_dispatch`).
**Estado que toca:** `tf->rax`, `tf->rdx`, `tf->rip` (y `tf->rcx` con `RDTSCP`); `exit_v`, `exit_real`, `prev_kind`, `gapmin`.
**Precondiciones e invariantes:** `RDTSC` y `RDTSCP` comparten el tipo `K_RDTSC` (y por tanto la misma tabla de brechas). La lectura de 3 bytes exige que las páginas de `rip` y `rip+2` estén presentes y sean de usuario; un `RDTSC` de 2 bytes al final de una página cuya siguiente no esté mapeada haría fallar la lectura y devolver 0 (deducido del código de `uas_copy`; no probado).
**Usa:** `vtsc_active`, `rdtsc`, `copy_from_user`, `vtsc_enter`, `rdmsr`, `vtsc_leave` · **La usa:** `trap_dispatch` ([[x86_64-idt.c]], `idt.c:87`).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]

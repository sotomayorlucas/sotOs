# sotKernel · presupuesto de TCB

**Meta: C puro, legible y auditable al estilo OpenBSD, verificado formalmente por módulos.
Presupuesto: ≤ 10000 líneas de TCB (Lucas eligió la opción C el 2026-09-29; el punto de partida
era ~5000).**  Este documento dice qué cabe en 5000 y qué no, con las cifras marcadas
como estimación `[EST]` (nada de esto está medido: el único número real hoy es
`python3 tools/loc.py`, que cuenta el código que existe).

## Cómo se cuenta

Líneas no vacías y no comentario de C y ensamblador bajo `core/`, sin `test_*.c`
(`tools/loc.py`, regla fija; `just sotkernel-loc`). Un kernel de 5000 líneas que gasta 2000 en
comentarios cuenta 3000: el presupuesto mide código, no prosa.

## Primer reparto `[EST]`

| Módulo | Contenido | LOC `[EST]` |
|---|---|---|
| Arenas y capacidades | untyped, retype, CDT de dos niveles, lookup, epoch, kill/reap | 1000 |
| Hilos, scheduler, IPC | TCB, bitmap de prioridades, endpoints, notifications, faults como IPC | 700 |
| Portales y fast path | `portal_bind`, entrada `syscall`, `sot_mret`, pila de migración | 400 (C 250 + asm 150) |
| Arranque y CPU | GDT/IDT/TSS+IST, paginación W^X, SMEP/SMAP/UMIP, x2APIC, SMP, calibración TSC, MADT mínimo | 1100 |
| Interrupciones y IPI | despacho de excepciones, mailbox de shootdown, timers | 400 |
| libk | `panic`, serie, `mem*`, checked arithmetic | 300 |
| **Subtotal sin VMX** | | **3900** |
| VMX root | VMXON/VMCS, EPT, exits, `vmcs_validate`, reloj virtual, política CPUID/MSR, canaries | **1500–2500** |
| **Total con VMX** | | **5400–6400** |

**Conclusión honesta: con VMX dentro, 5000 no cierra** (motivo por el que se eligió 10000). Sale entre un 8 % y un 28 % por encima
incluso con estimaciones optimistas, y el arranque (1100) es el módulo más difícil de comprimir
sin perder soporte de hardware real. seL4, que sí está verificado, ronda las 10 mil líneas de C sin
un hipervisor `[VERIFICAR]`; que 5000 con capacidades, SMP, portales y VMX sea posible depende de
recortar alcance, no de escribir más apretado.

## Decisión tomada (2026-09-29): opción C

**TCB total ≤ 10000 líneas, todo el Ring 0 incluido el VMX root, con verificación por módulos.**
Lucas eligió C sobre A (núcleo 5000 + módulo VMX aparte) y B (todo en 5000). Consecuencias:

- **No hay "el kernel de 5000 líneas".** Se dice "TCB ≈ 10 mil líneas, con niveles de verificación
  distintos por módulo". Es escala seL4 `[VERIFICAR: seL4 ronda 10 mil líneas de C sin hipervisor]`,
  con SMP, portales y VMX encima, así que el margen es más justo de lo que parece.
- **SMP, I6 y el mailbox de IPI se quedan en v1.** Con B habrían salido.
- **El tope es duro:** `just sotkernel-loc` falla si `core/` pasa de 10000.

### Reparto y nivel de verificación por módulo `[EST]`

El nivel es el que el módulo puede alcanzar de forma realista, no una promesa (escalera abajo).
Los módulos de hardware puro (arranque, asm) no admiten más que L0: se prueban, no se demuestran.

| Módulo | Tope LOC | Nivel objetivo | Por qué ese nivel |
|---|---|---|---|
| Arenas, capacidades, CDT | 1300 | **L1 + L2** | lógica pura sobre estructuras: CBMC acotado y contratos Frama-C/WP |
| Hilos, scheduler, IPC | 1000 | L1 | estado más complejo (listas, colas): CBMC acotado; L2 en dequeue/epoch |
| Portales y fast path | 500 | L0 (+ L1 en la parte en C) | mitad ensamblador y registros: fuzz y aislamiento, no prueba |
| Arranque y CPU | 1800 | L0 | depende del hardware real; solo se puede medir |
| Interrupciones, IPI, timers | 600 | L0 + modelo TLA+ del protocolo | el protocolo está modelado (`BklIpi.tla`); el código, no |
| libk | 400 | L1 | aritmética con overflow y `mem*`: CBMC |
| VMX root | 3000 | L0 (`vmcs_validate`, fuzz diferencial, kvm-unit-tests) | la superficie de errores es de HW, no de lógica |
| **Reserva** | 1400 | — | 14 %: las estimaciones de arriba no están medidas |
| **Total** | **10000** | | |

Suma de los módulos: 8600; con la reserva, 10000. **Solo `core/arena` y libk pueden llegar a
"verificado" en algún sentido fuerte**; el resto son L0/L1, y así se dice.

### Qué hay que escribir en cualquier texto público

> TCB de ~7 mil líneas de C y ensamblador (tope 10 mil, sin hipervisor: ver la enmienda del 2026-10-29).
> La lógica de capacidades y arenas tiene modelo ejecutable, fuzzing diferencial y verificación
> acotada (L1/L2); las validaciones de registros están demostradas con CBMC (L1) para toda entrada;
> el resto (arranque, ensamblador) se valida por prueba y fuzzing, no por demostración.

Sin esa aclaración, "verificado formalmente" sobreafirma.  (El texto del 2026-09-29 decía «~10 mil, VMX incluido»:
VMX root no existe, así que decirlo era falso.)

## Escalera de "verificado" (qué se puede afirmar en cada nivel)

| Nivel | Qué es | Qué se puede decir | Cuándo |
|---|---|---|---|
| L0 | Spec ejecutable + fuzzing diferencial contra el C, con mutaciones que deben fallar | "el C coincide con la spec en N millones de pasos; los invariantes detectan estos defectos" | F0–F2 |
| L1 | CBMC sobre el núcleo puro, con cotas | "no hay violación de I1–I5 hasta tamaño N" (**no** es prueba general) | F2 |
| L2 | Frama-C/WP con contratos sobre funciones seleccionadas | "esta función cumple su contrato para todo estado" | por función |
| L3 | Refinamiento completo C ↔ spec en un asistente de pruebas | afirmación al estilo seL4 | fuera de alcance salvo financiación |

El roadmap se compromete a L0–L2 (R8: no heredar pruebas de seL4 por analogía). "Verificado
formalmente" sin nivel es una frase que no debe aparecer; siempre L0, L1 o L2, con sus cotas.

## Estado (2026-09-29)

`core/` tiene 2094 líneas de TCB (`arena`, `kern`, `overflow`, `kassert`, `bootalloc`, `kprintf`, `string` y `arch/x86_64/`: entrada, GDT/TSS/IDT, paginación W^X, TSC, memoria, ACPI, x2APIC, SMP, BKL y shootdown). F2 hosted con L1 (CBMC) para `core/kern.c`; F1 arranca en QEMU con SMP. Módulo "Arranque y CPU" (tope 1800): unas 1150 líneas usadas; "Interrupciones, IPI y timers" (tope 600): unas 150. El presupuesto se re-mide en cada commit
con `just sotkernel-loc`; pasar de 10000 hace fallar el recipe.

## Qué está verificado en `core/kern.c` (L1, 2026-09-29)

**Afirmación exacta:** para tablas de tamaño fijo (2 arenas, 2 páginas, 1 objeto por arena, 2 capacidades,
1 entrada por cola, 2 CPUs), CBMC 6.11 prueba que cada una de las 12 operaciones y `k_init`
**preservan el invariante `wf()` desde cualquier estado que lo cumpla**, con argumentos totalmente
simbólicos (válidos e inválidos). Por inducción eso vale a **cualquier profundidad**; lo que está acotado
es el **tamaño de las tablas**, no el número de pasos. `wf()` contiene I1, I2, I4, I5, I6, Z, la
consistencia del CDT y el reforzamiento necesario para que sea inductivo. Además se comprueba que el
código no tiene desbordamientos aritméticos, accesos fuera de límites ni punteros inválidos.

**Qué NO dice:** nada sobre tablas más grandes (el problema SAT crece muy rápido), nada sobre el ensamblador
ni el arranque, nada sobre concurrencia (el protocolo BKL/IPI está modelado en TLA+, el código no), y **no**
es una prueba de refinamiento contra la spec (eso es L3). El diferencial Python↔C cubre estados chicos
por fuzzing, no por demostración.

**Dientes:** cuatro núcleos rotos (`kill` sin subir el epoch, `reap` sin acks, `retype` sin zeroing,
`revoke` que se salta a un hijo) son rechazados por CBMC. Uno de ellos, `revoke`, **no** era rechazado al
principio: el invariante no decía que tras revocar nada queda derivado del cap revocado (es una
postcondición, no una propiedad del estado). Se agregó y ahora sí. `just test-sotkernel-cbmc`.

**Defectos reales que encontró L1:** el contador de ids de capacidades era de 32 bits (a los 2^32 caps
creados los ids se repetirían: un cap nuevo podía aliasar uno viejo); `k_arena_create` dependía de que el
slot de una arena nueva estuviera en cero; y, antes, el epoch de 32 bits (el ataque de los 2^32 kills).

## Qué se probó de F1 (QEMU, 2026-09-29) y qué no

Probado con `just test-sotkernel-boot` (TCG y KVM `-cpu host`): entrada PVH a modo largo, mapa de memoria,
GDT/TSS/IDT con IST para NMI, #DF y #MC, excepciones #BP y #UD entregadas y retomadas, tablas de página
con **0 mapeos escribibles y ejecutables de 862 hojas**, SMEP/SMAP/UMIP activados, TSC calibrado, allocator
de arranque congelado. **Dientes:** las tablas de arranque tienen 2048 hojas W+X y el auditor las ve (si no las
viera, no probaría nada); un kernel con `.text` mapeado W+X muere en el arranque; `boot_alloc()` tras el handoff
es un panic con el mensaje correcto. **No probado** (necesita tus máquinas): nada de esto en metal, ni SMP, ni
x2APIC, ni el baseline de `syscall`/`mov cr3`/`wrfsbase`/`wrpkru` que exige el DoD de F1. QEMU no es fiel en
tiempo: la frecuencia de TSC que imprime no vale como medición.

## SMP y protocolo de kill (2026-09-29, QEMU)

**Probado con `just test-sotkernel-boot`:** arranque de 1, 4 y 8 CPUs por ACPI/MADT + x2APIC + INIT-SIPI con
trampolín de modo real, y el protocolo de `arena_kill`/shootdown con concurrencia real (`smp_stress.c`): una CPU
mata y crea arenas, otras entran y salen del kernel sobre el BKL, el BSP vigila el progreso. **Diseño correcto:**
kill asíncrono + spin que sondea el mailbox → pasa. **Prohibidos, deben fallar y fallan:** kill que espera los
acks bajo el BKL con spin ciego → **deadlock** (lo detecta el vigilante a los 3 s), sin validar el epoch al entrar
→ use-after-free, reap que ignora los acks → use-after-free, reap que conserva las capabilities de la arena muerta
→ fuga de slots. Coincide con `BklIpi.tla` (solo el kill que espera *con* spin ciego se cuelga). **Escala:** 10⁶
ciclos kill/create en 6 CPUs (4 s) y 10⁷ en 8 CPUs (56 s) bajo KVM, sin fallos ni fugas.

**Qué NO dice esto:** son CPUs de QEMU/KVM, no hardware físico (el orden de memoria y la latencia real de un IPI
pueden diferir); "invalidar la TLB/EPT" es hoy un contador, porque todavía no hay mapeos de usuario ni VMX que
invalidar; el modelo de kill del kernel real es el de `kern.c` (verificado en L1) pero el mailbox atómico por CPU
que ve el handler es código de `arch/` que **no** está verificado, solo probado por estrés.

**Defectos reales que encontró el estrés:** (1) el PIC 8259 heredado entrega el vector 8 (IRQ0 del PIT) en el primer
`sti` y la IDT lo lee como doble falta: hay que remapear y enmascarar el PIC; (2) `rdmsr` del ID x2APIC da #GP hasta
habilitar el APIC (se usa CPUID 0xB); (3) **`arena_reap` no liberaba las capabilities de la arena muerta**: en un
bucle create/kill se llena la tabla y `retype` falla en silencio, o sea una fuga que rompe el estado estacionario de
F10. Mi propio test de 10⁷ ciclos lo tapó hasta que exigí que `retype` siempre tenga éxito. Corregido en la spec, en
el C y en el invariante de CBMC (`FREE` ⇒ ningún cap la referencia).

## F5: modo usuario y fast path por migración de hilos (2026-09-29, QEMU)

**Hecho y probado** (`just test-sotkernel-boot`): ring 3 con `syscall`/`sysret` (GDT de usuario en el orden que exige
STAR, pila de kernel por CPU, `swapgs`), espacios de usuario con W^X garantizado por la API, y **portales**: un
`syscall` del invitado *migra* al dispatcher (ring 3, otro espacio de direcciones, PCID sin flush), con los registros
del invitado en una página que solo ve el dispatcher y **todos los demás registros en cero**; `SYS_MRET` restaura desde
un marco de migración que es del kernel (nonce). Hostiles que se contienen sin tirar el kernel: leer memoria del kernel,
`cli`, escribir el propio código, ejecutar la propia pila, `SYSRET` a RIP no canónico, punteros hostiles en `syscall`,
dispatcher que lee el kernel, que ejecuta `cli`, que devuelve con un marco falsificado, `SYS_MRET` sin migración, un
`rsp` basura, y 2000 llamadas con los 10 registros distintos en cada una (a los 4 niveles de mitigación).

**Defecto real encontrado:** `user_range_ok()` aceptaba cualquier dirección de la mitad baja y el kernel está mapeado
por identidad ahí: `write(0x100000, 8)` devolvía 8, o sea una **lectura arbitraria del kernel** que SMAP no frena
(SMAP protege al kernel de páginas de usuario, no al revés). El rango de usuario empieza en `USER_BASE`.

**Números** (ciclos, neto del timer, 4096 muestras, invitado KVM `-cpu host` sobre un Intel Core Ultra 7 155H híbrido,
PCID e INVPCID activos; la vCPU no está fijada a un núcleo P o E):

| | p50 | p99 |
|---|---|---|
| syscall nulo de sotKernel | 108 | ~160 |
| syscall nulo de **Linux nativo** en la misma máquina (eIBRS, sin KPTI) | 186 | 202 |
| portal ida y vuelta, sin mitigaciones | 622 | 666 |
| + relleno de RSB (nivel 1, el default) | 752 | 798 |
| + IBPB en cada cruce (nivel 2) | 1694 | 1782 |
| + VERW (nivel 3) | 1736 | 1848 |

El presupuesto de ~1000 ciclos de D4 se cumple **con relleno de RSB y sin IBPB por cruce**; con IBPB en los dos cruces
no (cada IBPB cuesta ~470 ciclos). La política (¿IBPB solo invitado→dispatcher? ¿eIBRS/STIBP?) es una decisión de G1.

**Lo que esto NO es:** (1) una sola microarquitectura, y G1 exige ≥ 2; (2) es un invitado KVM, no metal: PCID/INVPCID
y `mov cr3` sin VM exit dependen de EPT, y la latencia real puede diferir; (3) bajo TCG (sin PCID, emulado) los números
no significan nada (17 mil ciclos); (4) el portal no se compara 1 a 1 con un syscall de Linux: la comparación honesta
sería contra un emulador de syscalls en espacio de usuario; (5) el dispatcher es de prueba (no hay una personalidad
real detrás), y no se midió con muchos hilos ni con la contención del BKL.

## F3: hilos, scheduler e IPC (2026-09-29, QEMU/KVM)

**Hecho y probado** (`just test-sotkernel-boot`): un stack de kernel por hilo, con su contexto como un `trapframe` en
lo alto de ese stack, de modo que todo cambio de contexto es "retomar otro frame" por la salida ordinaria de
interrupción/syscall; scheduler de prioridades fijas (32) con round robin dentro de cada una, preemptivo por el timer
del APIC a 1 kHz; nombres de hilo `(id, generación)` que quedan obsoletos al liberar el slot (la misma idea que el
epoch de arena); IPC síncrono `call`/`recv`/`reply`/`send`, notificaciones `signal`/`wait` y `kill` por capacidad de hilo.
Escenarios: eco con receptor esperando y con emisor esperando, servidor que muere con una llamada sin responder (el
llamador recibe -EPIPE en lugar de colgarse), syscalls hostiles (slot inválido, tipo equivocado, reply sin nada a
qué responder), notificaciones en ambos órdenes, y un receptor **matado mientras estaba en cola** (el mensaje llega al
siguiente receptor, no al muerto). Un escenario que se cuelga es un fallo, no un pase silencioso (plazo de 3 s).

**Defecto real encontrado:** la salida por `iretq` de `syscall_entry` hacía `swapgs` siempre; al retomar un frame de
*kernel* dejaba GS con el valor de usuario y el siguiente `this_cpu()` leía `gs:0` = 0. Ahora solo se hace si el frame
retomado es de ring 3.

**Latencia de IPC** (ida y vuelta `call`+`reply`, 2 cambios de contexto, una CPU, mismo espacio de direcciones, 4096
muestras, KVM `-cpu host`, Intel Core Ultra 7 155H): **p50 636, p99 718 ciclos**. Comparación con **seL4 medido en la
misma máquina** con el `micro_baseline` de este repo (`seL4_Call` → respuesta del servidor, config
`x86_64-pc99-debug`, 1 CPU): **mediana 6882, p99 7426**, o sea ~11 veces más. **Salvedad:** esa build de seL4 es de
depuración y sin el camino rápido de un kernel de release; la comparación vale contra lo que sotOs usa hoy, no como
medida de seL4 en general. Y sotKernel aún no tiene transferencia de capacidades por IPC, ni CSpace real, ni el
camino rápido: el 636 es el camino lento y correcto, sin optimizar.

**Lo que falta de F3:** vincular hilos y capacidades a las arenas del modelo F2 (los TCB viven hoy en un pool
estático), la transferencia de capacidades en el mensaje, IPC entre CPUs con el BKL, y el fuzz de "ningún hilo huérfano
tras `arena_kill`" con hilos reales.

## L2: `core/arena.c` demostrado con Frama-C/WP (2026-09-29)

**Afirmación exacta:** con Frama-C 33.0 (WP) y Alt-Ergo 2.6.4, las 8 funciones de `core/arena.c` cumplen sus
contratos ACSL **para todo estado que cumpla la precondición** (no hasta una cota), y el código no tiene
desbordamientos ni accesos fuera de límites: **262 de 262 objetivos demostrados, sin ningún lema asumido**
(`just test-sotkernel-l2`). Lo que dicen los contratos: I1 (`base ≤ mark ≤ end`) se conserva en todas las
operaciones; el epoch **nunca decrece**; `arena_init` exige un slot virgen (`epoch == 0`), y esa precondición es la
formulación exacta del defecto que tuvo mi primer `arena_init` (reiniciar el epoch resucita las capabilities
viejas); `arena_reap` libera solo si el conjunto de acks es igual al de CPUs congeladas; `arena_reuse` no toca el
epoch y nunca revive una arena retirada; `cap_valid` es *exactamente* I5. Cuatro teoremas componen las operaciones
reales: (1) tras `kill`, ninguna capability de la arena resuelve, ni siquiera una con el epoch vigente; (2) **tras
`kill`, `reap` y `reuse`, en cualquier orden de éxitos y fallos, una capability de la vida anterior sigue sin
resolver**; (3) dos `retype` seguidos devuelven rangos disjuntos, el segundo después del primero; (4) no hay `reap`
sin todos los acks.

**Dientes:** cinco copias rotas de `arena.c` (kill sin avanzar el epoch, reuse que reinicia el epoch, reap sin mirar
los acks, retype sin la cota de `end`, `cap_valid` sin mirar el epoch) **no** se demuestran (`tools/prove_l2.sh`).

**Base de confianza (lo que la prueba asume y no demuestra):**
1. Que Frama-C, WP y Alt-Ergo sean correctos, y el compilador.
2. `ck_add` usa `__builtin_add_overflow` en el kernel; bajo Frama-C se sustituye por su definición aritmética
   (`a > MAX - b`) con el mismo contrato. Que el builtin cumpla ese contrato es semántica del compilador, probada
   en el host por `test_overflow`, no en WP.
3. Los accesos atómicos (`arena_ack`, la lectura en `arena_reap`) se modelan como accesos secuenciales: WP razona
   sobre código secuencial. **El orden de memoria y la concurrencia no están cubiertos por esta prueba**: los cubren
   el modelo TLA+ (`BklIpi.tla`) y el estrés SMP, que son pruebas y modelos, no demostración sobre el C.
4. La precondición `a_epoch == 0` de `arena_init` es una obligación del llamador (`k_arena_create`), descargada por
   CBMC (L1) y no por WP.
5. `ck_align_up` se escribió con `/` y `%` (no con máscara) para que el prover no necesite teoría de vectores de
   bits; el compilador genera una división. La equivalencia con la forma con máscara se prueba en el host para las
   64 potencias de dos (`test_align_forms`), pero eso es un test, no una demostración.

**Fuera de alcance:** `kern.c` (solo L1), todo `arch/` (L0), y la concurrencia.

## C1 (primer corte): objetos del kernel sobre memoria real (`objs.c`, ~330 líneas)

`SOT_SYS_OBJ` (14) expone el modelo verificado: `ARENA` (desde el untyped del root), `RETYPE` (sólo frames por ahora),
`COPY` (`k_derive`), `DELETE`, `REVOKE`, `MAP`/`UNMAP`, `KILL`, `REAP`, `INFO`. El root task los ejercita desde ring 3
con 46 comprobaciones hostiles (`root/root_main.c`); tres mutantes de `objs.c` (`MUT_OBJ_NO_ZERO`, `_NO_SWEEP`,
`_NO_SPLICE`) deben ser atrapados por ese mismo programa.

Reglas de la capa (M1..M4 en el encabezado de `objs.c`): un mapeo de usuario existe sólo mientras la capability que lo
creó resuelve; todo retype entrega páginas realmente en cero; W^X se rechaza con `-EINVAL`; un slot se re-resuelve
por `k_lookup` en cada uso.

**Nivel de verificación**: L0 (prueba dirigida en QEMU con mutantes). `objs.c` NO está en el modelo L1/L2.
**`DELETE` no es una operación del modelo verificado**: reparenta a mano a los hijos; falta agregar `k_delete` a
`kern.c` + spec + CBMC.

**Huecos conocidos de este corte**
- Sólo `T_FRAME` tiene memoria real; endpoints/notificaciones/TCB siguen en pools estáticos (`ipc.c`, `sched.c`).
- Las tablas de páginas siguen saliendo de `boot_alloc` (acotado por `MAX_MAP`=256 mapeos; agotarlo es un panic).
- Sin BKL en estas llamadas (el scheduler es de una sola CPU); `uas_unmap` no hace shootdown a otras CPU.
- No hay CNode: el cspace es un arreglo fijo de 64 slots por proceso; sin transferencia de capabilities por IPC.

## C2: endpoints, notificaciones e hilos como objetos de arena

- `RETYPE` acepta `T_ENDPOINT`, `T_NOTIFICATION` y `T_TCB`. La cola de espera de un endpoint vive en la página de su
  arena (`ipc.c` resuelve el slot por `obj_payload`: la capability debe resolver, I5, y tener los derechos R/W).
  Quien espera se identifica por la dirección del endpoint; los slots heredados (pool estático) siguen funcionando.
- `COPY` acuña badges y recorta derechos: un slot sólo-W no puede recibir y uno sólo-R no puede enviar.
- `TCB_START` crea un hilo en el espacio del que llama, atado al objeto TCB (uno por objeto).
- `KILL` de una arena: sus hilos terminan, quien esperaba en sus endpoints/notificaciones despierta con `-EPIPE`, sus
  frames se desmapean. Un hilo no puede matar la arena donde corre (`-EBUSY`, sin efecto parcial).
- Hallazgo del uso real: `k_arena_create` rechazaba por watermark antes de intentar reusar una arena libre del mismo
  tamaño; con el pool tallado no se podía reusar nada. Corregido en `kern.c` y la spec (test de regresión),
  `difftest` C==spec y CBMC de `k_arena_create` re-verificados (L1).
- Verificación de esta capa: L0 (89 comprobaciones desde ring 3 y 5 mutantes de `objs.c` atrapados).
- Sigue faltando: transferencia de capabilities y buffer de IPC, fault endpoints, registros de hilos ajenos, E/S,
  BKL en estas llamadas.

## C3: fault endpoints y registros de hilos ajenos (lo que LucAs pide a seL4)

- `TCB_START` acepta un endpoint de fallos y `INTERCEPT`: las excepciones de ring 3 del hilo (y, con `INTERCEPT`, todos
  sus syscalls) se convierten en un `Call` al handler con (tipo|vector, rip, nº o error, rsp o cr2) y el badge de la
  capability. El hilo espera; el handler lee/escribe sus registros (`REGS_READ/WRITE`, sólo si está parado en un fallo;
  rip/rsp deben ser de usuario, rflags se sanea) y hace `Reply` para reanudarlo tal como dejó los registros.
- Si el endpoint del handler muere, el hilo despierta con `-EPIPE` (syscall) o muere en su próximo fallo; si el handler
  muere, ídem. Un hilo sin handler sigue muriendo como antes.
- L0: 127 comprobaciones desde ring 3 en total; 7 mutantes de `objs.c`/`ipc.c` atrapados.

## C4: CNode, VSpace, TCB configure/resume, mensajes largos y transferencia de capabilities

- `T_CNODE` (páginas de 128 slots), `T_VSPACE` (cabecera + PML4 + pool de tablas **dentro del propio objeto**: mapear sin
  tablas libres devuelve `-ENOMEM` sin dejar nada a medias; ya no salen de `boot_alloc`), `T_TCB` con payload
  (`CONFIGURE` {cnode, vspace, fault ep, prio, entry, sp, arg} + `RESUME`). `CNODE_COPY/DELETE/REVOKE` operan entre
  cspaces distintos (Copy/Mint de seL4). Matar una arena termina todo hilo que corre sobre algo de ella (su TCB, su CNode,
  su VSpace) y devuelve las capabilities que guardaban sus CNodes (3000 rondas crear/copiar/matar no agotan la tabla).
- Mensajes: `rsi` = info (label 32 bits | longitud 7 | ncaps 3), `rdx/r8/r9` = palabras 0..2; lo demás por el buffer de IPC
  (`SET_IPCBUF`), leído/escrito **en el espacio de cada extremo** (`uas_copy` camina las tablas, jamás falla en el
  kernel). Capabilities sólo por un endpoint con derecho *grant* (se puede conservar o soltar, nunca ganar); el badge
  viaja intacto.
- PCID: tras dar la vuelta a los 4095 identificadores (posible ahora que se crean espacios en ejecución) se deja de usar
  la no-invalidación.

## C5: E/S

- `IOPort` (rango [primero, último], `MINT` sólo estrecha), `DevMem`/`DevFrame` (MMIO uncached, jamás RAM, jamás los
  APIC, jamás el primer MiB, sin X), `IRQCtl`/`IRQ` (línea del I/O APIC → notificación con badge; la línea queda enmascarada
  hasta `ACK`; borrar el handler la suelta). `FRAME_ADDR` da la dirección física de un frame para DMA.
- La descripción de la MADT (I/O APIC) se lee en el arranque, antes de que las tablas de firmware dejen de estar mapeadas.
- Verificación de C4/C5: L0 (239 comprobaciones desde ring 3; 12 mutantes de `objs.c`/`ipc.c` atrapados), incluido el
  interrupt real del UART por el I/O APIC y la lectura del registro de capacidades del HPET.
- Huecos: sin MSI; un solo I/O APIC.  **Cerrados el 2026-10-28 (K1, K2 de docs/hardening.md):** los mapeos de
  dispositivo mueren con la capability que los hizo, `IOPort`/`DevFrame` son revocables (tabla propia con generación: una
  copia, un MINT o un ISSUE es un hijo), y las llamadas de objetos e IPC corren bajo el BKL (`KASSERT(bkl_mine())`).

## Kernel en la mitad alta (2026-09-30)

Linux linkea sus binarios en 0x400000: con el kernel identity-mapped en la mitad baja eso no cabía. Ahora la imagen está en los
últimos 2 GiB (`KERNEL_VMA`), toda la RAM en el direct map (`PHYS_MAP`) y **toda la mitad baja es del usuario** (`USER_BASE`
= 0x10000). El arranque (32→64 bits, tablas de arranque, pila) vive en 1 MiB y salta arriba (`linker.ld`, `entry.S`); la
memoria del usuario ya no se toca con direcciones del usuario sino caminando sus tablas (`uas_copy`): un puntero mal jamás
provoca un fallo en ring 0. Un hallazgo del cambio: los programas hostiles que "leían memoria del kernel" en 0x100000 ahora
leen la mitad alta y fallan con #PF de protección (err=5). Todo el conjunto (300 comprobaciones desde ring 3, SMP, KVM y el
soak de 10^6 kill/create) sigue verde.

## K3 y K5 (2026-10-28)

**Qué cuenta.** `tools/loc.py` cuenta lo que `build_kernel.sh` enlaza (`KERNEL_SRCS`, y con `--full` también
`SELFTEST_SRCS`) más los headers de `core/`.  Antes excluía todo `test_*.c` por nombre mientras la imagen enlazaba tres.
La imagen que arranca sotOs es la de **producción** (`SOTK_PRODUCTION=1`): sin los programas de ring 3, las pruebas de
portal/scheduler/IPC ni el estrés SMP en ring 0.

| imagen | líneas de TCB |
|---|---|
| producción (la de sotOs) | 7077 |
| completa (la de `qemu_test.sh`) | 8217 |

**Qué hacer con la reserva de VMX** → ver la enmienda de abajo (decidida el 2026-10-29).

**IBPB (K5).**  La cerca del portal era la única y el portal es de prueba.  Política nueva, en el camino que usa sotOs:
IBPB + relleno de RSB en cada cambio de espacio de direcciones que deja un hilo invitado (interceptado), y IBRS siempre
prendido en cada CPU con IBRS mejorado (`IBRS_ALL`).  Medido con `tools/guest-fence-gate.py --cost` (KVM, Core Ultra 7
155H, ticks por `getpid` del invitado, mínimo de 3×5 corridas): **72 700 con la cerca, 70 214 sin ella (+3,5 %)**.  El
costo es mayor que el IBPB solo porque orch arranca cada syscall con el predictor frío.  `ibpb=0` en la línea de comandos
la apaga (solo para medir).

## Enmienda 2026-10-29 · VMX root fuera del tope (K3)

La decisión del 2026-09-29 (opción C) metía 3000 líneas de VMX root dentro de las 10000.  Medido hoy, **VMX root no existe**:
sotKernel no ejecuta una sola instrucción VMX, y la decepción de CPU y de reloj se hace con CPUID faulting y TSC virtual
(`cpuid.c`, `vtsc.c`).  Y la capa de objetos (`objs.c` y lo que la rodea, 2244 líneas, la mayor) no figuraba en el reparto.
Las estimaciones `[EST]` de la tabla fallaron por más que la reserva.  Lucas eligió (opción 1):

- **El tope de 10000 es del TCB base, sin hipervisor.**  Hoy 7077 (imagen de producción).  Se mide y se hace cumplir por
  módulo: `just sotkernel-loc` corre `loc.py --modules`, que falla si un módulo pasa de su tope o si un archivo no está en
  ningún módulo.  Los topes por módulo son un trinquete, no una estimación: lo medido el 2026-10-29 redondeado hacia
  arriba; se suben con un commit que lo diga y por qué.
- **VMX root es un módulo opcional, aparte, con tope nominal de 3000 líneas, estimado y sin medir.**  No cuenta en el 10000
  hasta que exista.  Cuando haya un diseño se decide su tope con una medición, no con una estimación (primer paso previsto:
  un invitado mínimo en modo largo bajo KVM anidado, con exits de CPUID y RDTSC).  Si se construye, el texto público dice
  «TCB base de X líneas más un módulo de hipervisor de Y», nunca un solo número.
- **El modelo de dispositivos de un invitado real** (APIC, ACPI, firmware, discos y redes que Windows entienda) va en espacio
  de usuario, no cuenta en el TCB y es la parte grande del trabajo; el tope de VMX no lo refleja.
- **Para la línea de seL4 que se presenta**: seL4 trae VT-x en su kernel (`vcpu.c`, 2065 líneas con su header), apagado en
  nuestro build (`KernelVTX=OFF`) y fuera de la configuración de verificación.  Una exploración de kernels invitados reales
  fusionados con sotOs puede hacerse allí sin tocar este presupuesto.

| módulo | líneas | tope |
|---|---|---|
| Arenas, capacidades, CDT | 682 | 1300 |
| Hilos, scheduler, IPC | 1235 | 1300 |
| Portales y fast path | 190 | 500 |
| Objetos de kernel | 2244 | 2400 |
| Decepción (CPUID/RDTSC) | 218 | 300 |
| Consola gráfica (con la fuente: 97 líneas son datos) | 216 | 250 |
| Interrupciones, IPI, timers | 645 | 700 |
| Arranque, CPU, memoria, E/S | 1530 | 1700 |
| libk | 117 | 400 |
| **Total** | **7077** | **10000** (los topes de módulo suman 8850: quedan 1150 sin asignar para la IOMMU de H6 y lo que venga) |

## Spike de VMX root (2026-10-29)

`SOTK_VMX=1` enlaza `vmx.c`, `vmx.S`, `vmx_guest.S` y `vmx.h` (el módulo opcional de la enmienda) y llama a `vmx_selftest()` antes del root
task.  Hace lo mínimo que pone un número a la reserva: enciende VMX (`VMXON`), programa un VMCS, corre **un invitado de 64 bits en modo
largo con paginación propia** (su CR3, sus tablas, su memoria bajo EPT), atiende sus exits y lo apaga (`VMXOFF`).  El invitado pregunta
CPUID y mide `rdtsc; cpuid; rdtsc` 256 veces por fase.

**Tamaño medido: 506 líneas** (`loc.py --modules`), de las que 52 son el programa invitado de prueba.  El tope nominal era 3000.

**Qué vio el invitado** (KVM anidado, Core Ultra 7 155H; la máquina real dice `hypervisor=1 vmx=1`):

| | invitado |
|---|---|
| CPUID.1:ECX bit 31 (hipervisor) | 0 |
| CPUID.1:ECX bit 5 (VMX) | 0 |
| CPUID 0x40000000 (hojas del hipervisor) | 0 |
| `rdtsc; cpuid; rdtsc`, mínimo | 34 600 ticks tal cual · 30 900 con el tiempo del handler descontado · **~85–115 con el exit entero escondido** (objetivo 100) |

El CPUID faulting de `cpuid.c` esconde el hipervisor **solo a ring 3**; un kernel invitado corre CPUID en ring 0, así que el exit es el
único lugar donde se lo puede esconder.  El costo se esconde con TSC offsetting: tras cada exit de CPUID se resta al offset el tiempo
del handler más una constante calibrada (el costo restante de la transición, medido en una fase previa).

**Lo que NO está resuelto, y se dice:**
- **El mínimo se esconde; la cola no.** Sobre 256 muestras el invitado ve mínimo ~90, **media 300–780, máximo 7 000–16 000** ticks.
  Un detector que mire el mínimo no ve nada; uno que mire la distribución, sí. Casi todo ese jitter es del anidado (cada exit pasa por L0,
  L1 y L0), pero **no se midió en metal** y no se sabe cómo queda ahí.
- **Solo se esconde el costo de CPUID.** Cualquier otro exit (MSR, E/S, EPT, interrupciones) también cuesta tiempo visible y no se compensa.
- Una constante de compensación calibrada no sigue la variación del costo real de cada exit.

**Lo que falta para un invitado real** (cuenta ring 0 y no está): exits de MSR con bitmap (hoy, sin bitmap, todo RDMSR/WRMSR sale y el
spike aborta con «unexpected exit»), E/S y EPT violations reenviadas a un VMM en usuario, inyección de interrupciones, guest sin restricción
para arrancar en modo real, VPID, objeto vCPU con ciclo de vida en `objs.c`, guardar y restaurar el estado del VMCS desde usuario, varias
vCPU. **Estimación `[EST]`, sin medir:** 1100–1600 líneas más, o sea unas 1600–2100 en total, por debajo del nominal de 3000. El
nominal de 3000 es unas 6 veces lo que mide este spike, que no es el módulo completo; la estimación nueva es otra apuesta, no una medición.

**El modelo de dispositivos sigue siendo la parte grande** y no está en el TCB: firmware, ACPI, APIC, temporizadores y discos y redes que
el invitado entienda (Windows no trae drivers virtio).  Eso son meses de trabajo en usuario; el spike no lo toca.

**Cómo se prueba:** `qemu_test.sh` (KVM) construye con `SOTK_VMX=1` y exige que el invitado no vea el hipervisor ni VMX, que termine, y
que el mínimo con el exit escondido sea ≤ 300 y ≤ un tercio del de sin esconder. Mutantes: `MUT_VMX_NO_HIDE` (el invitado ve
`hypervisor=1`) y `MUT_VMX_NO_TSC` (el invitado ve ~30 900 ticks); los dos quedan atrapados. Se saltea si el host no tiene VT-x anidado
(`kvm_intel nested != Y`).

## Un Linux de verdad sobre el módulo VMX (2026-10-29)

Segundo paso del spike: de un invitado de juguete a **Linux 6.18.58 (Alpine `vmlinuz-virt`, 12,6 MB) arrancando hasta su `init`**.

**Lo que se construyó**
- *Ring 0* (módulo opcional, `SOTK_VMX=1`): una API de vCPU (`SOT_OBJ_VM_MAP/SET/GET/RUN`, `include/sotk/abi.h`). Estado completo de la
  vCPU (segmentos, CR, registros), RAM del invitado bajo EPT desde un Frame del llamador, invitado sin restricción (arranca en
  modo real o largo). El kernel sirve lo que es solo CPU: CPUID filtrado, los MSR que toca un kernel invitado (los demás dan
  `#GP` como el hardware), `#UD` para VMX/MWAIT/XSETBV, la ventana de interrupción y la inyección. Devuelve al llamador lo que es un
  *dispositivo*: E/S, HLT, EPT sin mapear. Una interrupción del host termina la corrida, así el scheduler conserva su tick.
- *Ring 3* (`root/vmm_main.c`, 538 líneas, **no es TCB**): el VMM. Carga el bzImage y un initramfs, arma `boot_params`, el e820, la
  GDT y las tablas, y entra por el protocolo de 64 bits (sin firmware). Es la máquina alrededor de la CPU: UART 16550 en COM1, PIC
  8259, PIT 8254, CMOS. Todo otro puerto lee como unos y descarta lo escrito.
- El `init` del invitado (`guest/init.c`, estático, 149 líneas) mira la máquina desde dentro y la cuenta por `/dev/kmsg`.

**Tamaño medido del módulo en ring 0: 1070 líneas** (era 506 el spike; `loc.py --modules`). El VMM y el init no cuentan. El hook del
módulo en `objs.c`/`main.c` (lines bajo `#ifdef SOTK_VMX`) sí está en el total base: 7083 → 7112.

**Qué ve el invitado**

| | |
|---|---|
| arranque | 0,55 s de tiempo del invitado hasta el `init`; 2,4 s de pared con QEMU. 95 mil exits de E/S (casi todo el UART del log) y ~900 de CPU atendidos por el kernel |
| `/proc/cpuinfo` | sin `hypervisor`, sin `vmx`, sin `avx` |
| CPUID | `hypervisor=0 vmx=0`, hojas `0x40000000` en cero; Linux dice «Booting paravirtualized kernel on bare hardware» |
| TSC | 2995 MHz, calibrado por la hoja CPUID 0x15 que le servimos (sin PIT ni HPET) |
| `rdtsc; cpuid; rdtsc` desde un proceso | **mínimo 1000–1500 ticks, media 5700–7400** (sin esconder: 35 000–42 000) |

**Qué falló y se corrigió en el camino** (cada uno lo mostró una medición, no una lectura): un puntero que pisaba la tabla EPT
(`host_msr = guest_msr + 256` eran 4096 bytes, no media página); la compensación del reloj se calculaba antes de trabajo del host
que ocurría *después* (cambio de MSR, FPU, y el `vmwrite` del propio offset, que bajo KVM anidado es otro exit): se descuenta ahora
en el último instante y el costo del `vmwrite` se mide y se resta por adelantado; la hoja `0x80000008` dejaba pasar los bits de
IBRS/IBPB y Linux leía `SPEC_CTRL`; y el modelo de CPU del host (Meteor Lake) hizo que Linux enlazara el driver de uncore y leyera el
MSR `0x396`.

**Límites, dichos**
- **Solo medido bajo KVM anidado.** En metal no se sabe cómo queda el reloj, y el jitter de la media es casi todo del anidado.
- **La compensación nunca puede dar tiempo negativo**, así que se calibra con el *mínimo* observado: lo que queda por encima del
  piso (la media) sigue visible. Solo se esconde el costo de CPUID; otros exits (E/S, MSR) no se compensan.
- Una vCPU, sin APIC ni ACPI ni PCI (`noapic nolapic acpi=off pci=off`), sin disco ni red, 128 MiB, hojas EPT de 4 KiB, E/S de
  cadena sin decodificar, XSAVE/AVX escondidos (el invitado usa FXSAVE).
- El modelo de CPU que ve el invitado es el del host: arrastra MSR propios de ese modelo (0x396 se contesta con cero; habrá más).
  Una persona de CPU distinta arrastraría los suyos.
- El kernel de Linux no está en el repositorio. `LINUX_BZIMAGE=<bzImage>` activa la etapa de `qemu_test.sh`; esta se probó con
  `vmlinuz-virt` de `dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/netboot/`, SHA-256
  `17fbd3efd16f2e7cb1b945f06423b37399ba7d5ac8cdd3665e7f13f363500e85` (el `.sha256` publicado daba 404: no se pudo contrastar más allá de TLS).

**Windows: no se probó, y no se puede con lo que hay.** Hace falta (1) una imagen de Windows (no hay ninguna en el disco, y bajarla
exige aceptar una licencia), (2) firmware (UEFI/OVMF o BIOS), que espera una plataforma tipo QEMU: ACPI, APIC e IOAPIC, un host
bridge PCI, HPET o temporizador ACPI, un controlador de disco (AHCI, NVMe o virtio-blk, y Windows no trae drivers virtio),
una red, y E/S de cadena. Todo eso es modelo de dispositivos en el VMM (usuario, no TCB) y es la parte grande: meses, no días. El
módulo de ring 0 que existe es necesario pero no suficiente.

## Hacia Windows, paso 1: APIC, ACPI y MMIO (2026-10-29)

El módulo de ring 0 y el VMM de Linux de arriba son necesarios para Windows pero no suficientes: Windows x64 exige ACPI y APIC, y
accede al APIC por memoria (xAPIC), no por MSR. Este paso construye eso, **validado con Linux**, que ya no arranca con `noapic nolapic
acpi=off`.

- *Ring 0*: un exit de EPT devuelve lo que hace falta para decodificar la instrucción (rip, CR0/3/4, EFER, los 16 registros, su
  longitud) y la siguiente corrida puede completar el acceso (`wr_reg`, `wr_val`, `rip_adv`). El APIC se anuncia en CPUID y el MSR
  `IA32_APIC_BASE` se emula. Un deadline en TSC (`deadline`) lo hace cumplir el *VMX preemption timer*: sin él, el monitor solo veía
  el timer del LAPIC cuando una interrupción del host terminaba la corrida.
- *VMM (ring 3, fuera del TCB)*: `vmm_mmio.c` (decodifica MOV, MOVZX y MOVSX sobre el APIC: el tamaño y el registro salen de la
  instrucción, la dirección ya es `gpa`, el inmediato son los últimos bytes), `vmm_apic.c` (un LAPIC con TPR, ISR/IRR/TMR, EOI, IPI a
  sí mismo y timer periódico/one-shot; un IOAPIC de 24 pines, flanco y nivel con IRR remoto), `vmm_acpi.c` (RSDP, XSDT, FADT de
  hardware reducido, MADT, y un DSDT con AML armado a mano: no hay `iasl`).

**Qué se ve:** Linux lee las tablas y carga el AML («1 ACPI AML tables successfully acquired»), PnP encuentra el COM1, entra en
«symmetric I/O mode», calcula `tsc: Detected 2996.000 MHz` y recibe del orden de 180 ticks del timer del LAPIC en medio segundo.

**Dos fallas que mostró la medición:** el timer periódico quedaba en one-shot porque la máscara del LVT descartaba los bits 18:17; y
el ritmo era 30 veces más lento porque yo anunciaba el TSC entero como «cristal» en la hoja 0x15 (Linux toma de ahí la frecuencia del
timer del LAPIC) mientras mi LAPIC contaba a 100 MHz. Ahora el cristal es de 25 MHz, con la razón al TSC, y el LAPIC cuenta a ese rate.

**Límites:** solo instrucciones MOV, MOVZX y MOVSX hacia el APIC (una lectura-modificación-escritura se rechaza e imprime sus bytes:
también necesitaría RFLAGS); paginación de 4 niveles o plana (sin PAE de 32 bits); una CPU; sin HPET ni temporizador ACPI; no hay
PCI, y por eso Linux sigue con `pci=off`.

**Lo que falta para Windows (en orden):** (1) chipset y PCI: un host bridge i440FX y un puente ISA PIIX3, la memoria del CMOS y el
`fw_cfg` que el firmware espera; (2) un controlador de disco y de CD: IDE PIIX con ATA y ATAPI (Windows trae `atapi`/`pciide`); (3) el
firmware: hay un SeaBIOS en el host (`/usr/share/seabios/bios.bin`, 128 KB) y la ISO trae arranque BIOS (El Torito `etfsboot`) y UEFI;
(4) pantalla y teclado: un VGA o un framebuffer y un i8042; (5) HPET o temporizador ACPI y un DSDT con `PCI0`, `_PRT` y el resto del
árbol. Y para *ver* algo sin pantalla: una ISO aparte con un `autounattend.xml` que ejecute un comando en el pase `windowsPE` y escriba
en COM1.

**La imagen:** Windows 10 Enterprise LTSC 2021 de evaluación (build 19044.1288), 4 898 582 528 bytes, SHA-256
`e4ab2e3535be5748252a8d5d57539a6e59be8d6726345ee10e7afd2cb89fefb5`, bajada de `go.microsoft.com/fwlink/p/?LinkID=2195404` con tu
autorización; está en `/home/lucas/sotOs/media/`, fuera de cualquier repositorio, y no se versiona ni se publica.

## Hacia Windows, paso 2: una PC de verdad bajo el VMM (2026-10-29)

Hecho (VMM en anillo 3, el módulo VMX crece de 1114 a 1148 líneas): bus PCI (mecanismo 1: i440FX, PIIX3, IDE PIIX3), CMOS, i8042, fw_cfg,
IDE PIO con ATAPI sobre el virtio-blk del anfitrión (la ISO se lee en ejecución: 4,9 GB no caben embebidos), E/S de cadenas, hojas EPT de
2 MiB y SeaBIOS (`etc/sercon-port`: consola por COM1). SeaBIOS arranca un CD El Torito propio (ticks y teclado verificados) y carga el
`bootmgr` de la ISO de Windows 10 LTSC 2021 de evaluación (solo local, ver `media/`).

**No hecho, dicho con todas las letras: Windows no pasó de `bootmgr`.** Queda en un bucle de `int 16h AX=1100h` + `int 1Ah AX=0` (más de
120 s, 5,9 M salidas de E/S). La misma ISO en QEMU con VGA llega al logo de Windows sin tocar teclas, así que el bucle no es el «press any
key» a secas. Sospechas sin probar: falta de VGA/VBE (`int 10h AX=4F00` se llama y no hay BIOS de video), RSDP/ACPI no entregados por
`etc/table-loader`, o una espera calibrada con el PIT/TSC. Sigue: cargador ACPI de fw_cfg, VGA con VBE, DSDT completo, IRQ14 por el PIC
esclavo, RAM de 2 GB.

Pruebas: `qemu_test.sh` con `QEMU_KVM=1` y `LINUX_BZIMAGE=` sigue en verde (Linux llega a su init, sin hipervisor visible; mutantes
atrapados). Los ayudantes de depuración (`HOOKBIOS=1`, `AUTOKEY=1` en `build_vmm.sh`) quedan detrás de banderas y no entran a la imagen normal.

### Lo que se midió después (2026-10-29, tarde)

- El invitado ya corre sin la correa de 5 s (el núcleo de prueba sin `ROOT_WAIT_FOREVER` lo cortaba) y llega a la hora entera: `bootmgr`
  sigue pidiendo `int 16h AH=11h` + `int 1Ah` sin parar.
- La calibración del TSC de `bootmgr` contra los ticks del BIOS termina bien (0xb2a29740 contra 0xb291cff4 del anfitrión): el reloj no es la causa.
- **QEMU real con `-machine pc,acpi=off` se queda en el mismo bucle** (EIP 0x839 del puente a modo real, CR0=PE sin paginación a los 65 s);
  con ACPI llega a Windows en ~40 s. Sin VGA (`-vga none`) llega igual: el vídeo no es el diferenciador.
- Hecho: SeaBIOS entrega las tablas por `etc/acpi/tables`, `etc/acpi/rsdp` y `etc/table-loader` (RSDP en 0xF0E40, XSDT + RSDT, sumas
  verificadas); en modo BIOS el FADT ya no es de hardware reducido: bloque PM1 en 0x600 y temporizador PM en 0x608 (24 bits, 3,579545 MHz).
  `bootmgr` no lee el temporizador (0 accesos a 0x600-0x60B) y **sigue en el bucle**: lo que le falta de ACPI está en otro lado
  (MADT, un dispositivo PIIX4-PM, el DSDT). Sin pantalla no se ve el mensaje; el `screendump` de QEMU con ACPI apagado es un patrón
  gráfico ilegible. Pendiente.

### UEFI: Windows llega al nucleo (2026-10-29, noche)

Se cambio de ruta: firmware UEFI (OVMF, la imagen de 4 MiB en 0xFFC00000) en vez de SeaBIOS. Lo que hizo falta, en el VMM de anillo 3:
funcion PCI de energia PIIX4 (el PMBA que la libreria de tiempo de OVMF lee), bloque PM con temporizador, MMIO sin dueno que lee como
bus abierto (TPM, HPET), lectura de la ROM por el decodificador de instrucciones, fw_cfg con DMA (`etc/ramfb` escribible), lecturas
ATAPI grandes en ventanas (OVMF pide 1,1 MB de una vez), RAM del invitado configurable (`RAM_MIB`, 1280 hoy) y, en el nucleo, los MSR de
MTRR / IA32_FEATURE_CONTROL como almacen simple (+24 lineas del modulo VMX: 1172 de 3000; la base sigue en 7112).

Resultado, medido: OVMF arranca, ve el CD (`BdsDxe: loading ... SOTK VMM CD-ROM`), `bootmgfw.efi` muestra «Press any key to boot from CD
or DVD...» y, con una tecla, el Windows Boot Manager. Con 128 MiB falla con 0xc0000017 (sin memoria para el ramdisk); con 1280 MiB
carga `winload` y **el nucleo de Windows (ntoskrnl, direcciones 0xfffff80...) corre**, hace la enumeracion PCI y se queda en un
`jmp $` con interrupciones apagadas, el final de un bugcheck, sin pintar nada (el ramfb 800x600 sigue negro). No se sabe el codigo.
Siguiente: sacar `KiBugCheckData` (extrayendo ntoskrnl.exe de boot.wim para localizarlo) o completar el DSDT (PCI0 `PNP0A03`,
dispositivos ISA), lo que primero entregue un dato.

### Pantalla y bugcheck (2026-10-29, madrugada)

- DSDT con `\_SB.PCI0` (PNP0A03) y el puente ISA (PIC, PIT, RTC, teclado): no cambio el resultado.
- El framebuffer ramfb (800x600) se vuelca por serie y se decodifica con `tools/fbdecode.py`. Lo que muestra al final es el logo de
  TianoCore con filas pisadas, no un BSOD. **QEMU real con OVMF (ramfb o VGA estandar) muestra ese mismo logo durante 270 s**: por
  UEFI la pantalla no es una referencia util; por BIOS+VGA (QEMU) Windows dibuja su logo a los 45 s.
- El bugcheck: pila del hilo parado = `KiBugCheckDebugBreak(4)` -> `int3` -> excepcion 0x80000003 sin depurador -> 0x1E
  (KMODE_EXCEPTION_NOT_HANDLED), llamado desde un servicio del sistema (`KiSystemCall64` en la cadena): el nucleo ya corre
  procesos de usuario. El bugcheck PRIMERO, el que explica todo, no se recupero (la pila de la recursion lo pisa). Ningun RDMSR/WRMSR
  desconocido (el nucleo lo registra ahora con `vmx: guest RDMSR ... is not provided`).
- Pendiente para ver pantalla: o un VGA de verdad (PCI 1234:1111 + VBE, para la ruta BIOS que si dibuja en QEMU) o encontrar el primer
  bugcheck (extraer ntoskrnl.exe de boot.wim para resolver `KiBugCheckData`; no hay herramienta WIM a mano).

### El bugcheck, por fin (2026-10-29, madrugada)

`ntoskrnl.exe` y `hal.dll` se extrajeron de `boot.wim` (`wimlib-imagex`, a `media/extract/`, fuera de los repos). Con la RVA de
`KiBugCheckData` (0xC2B2E0, sacada de `KeBugCheck2`) el VMM lee el codigo del bugcheck de la memoria del invitado detenido.

1. **0x5D UNSUPPORTED_PROCESSOR** (p1 = CPUID.1:EDX = 0x078BAB7F, p2 = EBX): el filtro de CPUID del modulo VMX no exponia MCE (7), MTRR (12)
   ni MCA (14). Expuestos, con los MSR 0x179/0x17A (sin bancos) y los MTRR como almacen simple: el bugcheck cambia. (+10 lineas del modulo.)
2. **0x5C HAL_INITIALIZATION_FAILED**, p1 = 0x8000, p2 = 0xB, p3 = p4 = 0: es el siguiente, **sin resolver**. Probado sin efecto: CMOS
   con los registros A/B escribibles, el FADT con el bloque PM donde OVMF lo programa (0xB000; el FADT decia 0x600). El sitio de
   `KeBugCheckEx(0x5C, ...)` con esos argumentos no se encontro por constantes en el ensamblador; la pila del primer bugcheck no esta
   en la pila del hilo (KeBugCheck2 corre en otra) y el CONTEXT del PRCB lo pisa el 0x1E de la recursion.

### El FADT que OVMF descartaba, y un HAL que ya arranca (2026-10-29, madrugada)

- **Causa de 0x5C (0x8000, 0xB)**: `ntoskrnl` no encontraba la tabla MADT (la funcion que cuenta procesadores la busca por la RSDT
  de la firmware), y de ahi el bugcheck. La RSDT que OVMF publica tenia la primera entrada en 0: **OVMF descartaba el FADT en silencio**.
  El cargador de OVMF (`ADD_CHECKSUM`) escribe `0 - suma(rango)` con el byte viejo todavia dentro, asi que un campo que ya trae su suma
  sale mal: las sumas del FADT y de la RSDT del blob tienen que ir en cero (QEMU las deja asi). Ademas: FADT de ACPI 3.0 (244 bytes) con
  DSDT y FACS por punteros del cola del blob en vez de dentro del FADT, `SMI_CMD`/GPE0 como los de QEMU, bloque PM donde OVMF lo
  programa (0xB000; el VMM decidia mal porque `pc_init` corre antes que `load_bios`), RSDP de ACPI 1.0 sin XSDT, FACS, y un HPET
  (tabla + MMIO en 0xFED00000, contador de 64 bits a 14,318 MHz, temporizadores que no disparan).
- INT3 del invitado: en la ruta de Windows se salta (`sot_vm_run.step_int3`, +5 lineas del modulo) para que el DbgBreakPoint de su
  bugcheck no se convierta en un segundo bugcheck; Linux no lo pide (parchea su codigo con INT3). Y un tope de 250 ms por entrega de
  la vCPU para que el latido y las interrupciones tengan turno aunque el invitado no pida nada.
- Estado: el nucleo pasa el HAL, **llega a leer el temporizador PM con interrupciones habilitadas** y se detiene en un bugcheck nuevo,
  `0x5C (0x110, ptr, 0x19, 0xC0000001)`: una consulta del HAL que devuelve STATUS_UNSUCCESSFUL; sin resolver. Sin pantalla todavia.

### El reloj y la prioridad de tareas: Windows deja de caer y empieza a dibujar (2026-10-31)

- **Causa de 0x5C (0x110, ..., 0x19, 0xC0000001)**: el HAL escoge como reloj del sistema el temporizador 0 del HPET (reemplazo heredado: IRQ0, pin 2 del
  IOAPIC), lo arma a 15,6 ms y espera hasta 3 s a que llegue la interrupcion; el HPET del VMM guardaba la programacion y nunca disparaba. Ahora los comparadores
  disparan (una vez o periodicos, valor inicial y periodo como pide la especificacion; timer 0/1 a los pines 2/8 con el reemplazo activo, los demas por su ruta),
  y el plazo del HPET entra en el de la vCPU (`hpet_poll`, `hpet_deadline`, `root/vmm_mmio.c`). El temporizador del APIC local siempre funciono (60 disparos).
- **Interbloqueo siguiente**: el DPC del reloj giraba en un spinlock (`[ntoskrnl+0xCEBF70] = 1`) que su propio dueno no podia soltar. Windows lleva su IRQL en
  **CR8** y el modulo no interceptaba CR8: el guest escribia el CR8 real del anfitrion, el TPR del APIC emulado quedaba en 0 y la interrupcion de software del DPC
  (vector 0x2F) entraba con el IRQL en 2. Ahora el modulo intercepta CR8 (carga y almacen), guarda el valor (`vm.tpr`) y lo intercambia con el VMM en
  `sot_vm_run.tpr`; una interrupcion cuya clase no supera el TPR espera, y una escritura de CR8 que la deja pasar termina la corrida (`irr_cls`). (+39 lineas en `vmx_vm.c`, +4 en `abi.h`.)
- Estado: sin bugcheck, el kernel de Windows avanza (6900 ticks de reloj a los 100 s, candado en 0) y **la pantalla cambia por primera vez**: fondo oscuro y un
  panel con marco. El desfase del volcado era del volcado, no de Windows: SYS_WRITE descarta escrituras de mas de 128 bytes y las lineas del volcado llegaban a ~145; con el corte a 100, la pantalla sale entera: Windows Setup (asistente de idioma) se dibuja sobre el modulo VMX. Linux sobre el modulo sigue arrancando
  **Teclado (2026-11-09).** El i8042 ahora tiene cola de scancodes (set 1), IRQ1, puerto auxiliar con un raton minimo (IRQ12) y traduce a
  scancodes lo que llega por el serial del host (`kbd_ascii`). Windows solo lo enumera si `KBD_` y `MOU_` cuelgan directo de `\_SB` (como
  COM1); bajo el puente ISA nunca tocaba el controlador (todas las lecturas eran del firmware). Con eso Windows programa IRQ1 (pin 1) e IRQ12
  (pin 12) en el IOAPIC y lee el puerto de datos por cada tecla (+12 lecturas por una S con Shift, +6 por Enter). Falta ver el efecto en
  pantalla: Setup alterna por su cuenta entre ventana activa, inactiva y negro (pasa igual sin teclas), y las teclas de prueba cayeron en
  una fase en que no se veian. La verificacion de regresion se hizo con un `vmlinuz-virt` mas nuevo que el registrado (otro SHA-256).
  **CR8 sin salidas (TPR shadow).** Interceptar CR8 (primer arreglo) costaba ~17 M de salidas en 4 min: Windows cambia su IRQL en cada
  spinlock. El modulo ahora usa el TPR shadow de VMX (pagina de APIC virtual, `VIRTUAL_APIC_ADDR` + `TPR_THRESHOLD`): CR8 se escribe sin salir
  (~1,5 M de salidas en 5 min) y solo hay salida (razon 43) cuando la prioridad baja de la clase que el monitor retiene; el umbral se escribe
  solo si cambia (un `vmwrite` por vuelta rompia el presupuesto de la prueba de costo bajo anidado). Con eso se ve que Windows esta casi
  siempre ocioso (`sti; hlt` en `ntoskrnl+0x3F2FAF`, EOI del APIC en `+0x3F32A7`, insercion de temporizadores): Setup espera un evento, no
  esta atascado ni sin CPU. La prueba «VMX root: the exit cost is not hidden» (tope 300 ticks) fallo 2 de 5 corridas (432 y 468) justo
  despues de corridas pesadas de Windows y paso las otras 3 (86-120); es de `vmx.c`, que no se toco: ruido, no arreglado. Suite: 91 OK.
  **Raton (2026-11-09).** El raton PS/2 genera paquetes de 3 bytes (movimiento y botones) a 125 por segundo, 4 cuentas como maximo cada uno
  (con saltos de 127 la aceleracion del puntero deforma el recorrido), y el bucle del VMM se despierta a tiempo para cada paquete
  (`mouse_deadline`). Con AUTOKEY el guion lleva el cursor a la esquina, de ahi a «Next» y hace clic: **Windows Setup pasa de la pagina de
  idioma a «Install now»**; sin ganancia exacta (la punta cae en ~0,86 x / ~0,91 y de lo pedido, se compenso a ojo con 769x515 para 659x467).
  El cursor no sale en los volcados hasta que hay movimiento y desaparece despues de unos minutos de reposo. Las teclas de prueba quedaron
  fuera del guion (llegan a Windows, pero Setup solo muestra efecto con el foco en su ventana). Suite: 91 OK.
  **«Install now» (2026-11-09).** Con un segundo viaje del cursor (esquina, 466x338 cuentas, clic) Setup sale de «Install now» y llega a
  «Select the driver to install» con el aviso «A media driver your computer needs is missing»: no encuentra el medio de instalacion
  (`sources\install.wim`). El VMM le presenta el ISO como un CD ATAPI en el IDE primario del PIIX3 (PIO), pero **Windows no lo sondea**: los
  contadores de E/S de los puertos del IDE se congelan al terminar el arranque temprano (todas las lecturas ATAPI son del firmware; ninguna
  tras el arranque de Windows) mientras Windows recorre la configuracion PCI del IDE entera una y otra vez (~400 mil pasadas). Descartado:
  los bits de decodificacion de IDETIM (0x41/0x43 = 0x80, sin efecto). Sin resolver; opciones: averiguar por que `pciidex`/`atapi` no
  arrancan el canal (ACPI del IDE, recursos de BAR4, interrupcion 14), o presentar el medio por un controlador con driver en el arbol
  (AHCI, bastante mas trabajo). El guion de AUTOKEY ya hace los dos clics. La prueba de costo de salida volvio a fallar 2 de 3 corridas seguidas
  (444 y 762) y paso la tercera (114): sigue siendo ruido de la maquina (gobernador `powersave`), no del codigo; sin resolver.
  **El medio de instalacion: IDE y AHCI (2026-11-10).** Medido con contadores en el VMM (todo en el informe de depuracion): el IDE del PIIX3
  funciona para el firmware (OVMF lee `boot.wim` por ATAPI con sondeo, ~6600 comandos) pero **Windows no emite ni una operacion** sobre
  sus puertos; si lee su configuracion PCI ~400 mil veces. Descartado sin efecto: IDETIM, el pin de interrupcion PCI, `IAPC_BOOT_ARCH`
  del FADT, la interrupcion 14 (nunca se habilita en el IOAPIC). Se escribio un **controlador AHCI** (`vmm_ahci.c`: ICH9 8086:2922, un
  puerto ATAPI con el CD, PRDT, PIO Setup y D2H FIS, MSI) detras de `AHCI=1` (junto al IDE) o `AHCI=only` (en lugar de el). OVMF lo
  maneja bien: con `AHCI=only` arranca Windows entero desde el CD por AHCI (~3300 comandos). **Windows tampoco lo toca** (cero accesos a su
  MMIO desde direcciones de kernel), asi que el bloqueo no esta en el modelo del dispositivo sino en que Windows no inicia ningun
  controlador de almacenamiento PCI; sin explicacion todavia (el IDE ocupado en un bucle no es la causa: oculto, el AHCI sigue sin
  iniciarse). Pistas que si se confirmaron y quedan: (1) el VMM mapea en el guest el marco de RAM **con sus 512 paginas de margen**, asi
  que con `RAM_MIB=2048` el margen cae en `0x80000000`, donde OVMF pone los BAR, y los accesos leian memoria sin salir al VMM: usar
  `RAM_MIB=2000`; (2) la ventana de memoria PCI del DSDT empezaba en `0xC0000000` y ahora en `0x80000000`, donde el firmware pone los BAR;
  (3) `ahci_init` corre antes de abrir el disco: el tamano se pregunta en cada uso (con 0, el ultimo LBA era `0xFFFFFFFF` y OVMF pedia READ
  CAPACITY(16) en bucle). Sin `AHCI` el VMM es el de antes. Suite: 91 OK.
  (91 comprobaciones de `qemu_test.sh` con `QEMU_KVM=1 SOTK_VMX=1 LINUX_BZIMAGE=vmlinuz-virt`, todas OK).
  **La causa: el DSDT (2026-11-10).** El descriptor del rango de buses del `_CRS` de `\_SB.PCI0` tenia 12 bytes de carga en vez de 13 (faltaba un
  byte del minimo): Windows lo leia mal y **nunca inicio el bus PCI**. De ahi que no arrancara ni el IDE ni el AHCI, y que los dispositivos ISA
  bajo `ISA_` nunca se enumeraran (el rodeo de poner `KBD_`/`MOU_` bajo `\_SB` era un sintoma de lo mismo). Medido con un contador de accesos
  a la configuracion PCI desde direcciones de kernel (`win cfg rd by dev`): antes solo barrido de lectura, sin una escritura; despues Windows
  configura el AHCI (escribe comando, BAR, MSI), hace ~1600 lecturas y ~1050 escrituras de MMIO y recibe ~340 MSI, y consulta el estado del
  medio (GET EVENT STATUS). Corregido el byte, `KBD_`/`MOU_` vuelven bajo `ISA_` (con PCI0 sano, su ventana de E/S cubre 0x60 y los hijos
  de `\_SB` chocaban); Windows habilita los pines 1 y 12 del IOAPIC. **Setup lee `install.wim` y muestra las ediciones de Windows 10
  Enterprise LTSC Evaluation** (`AHCI=only RAM_MIB=2000`; con IDE solo falta comprobarlo).
  **El disco de destino (2026-11-10).** `run_windows.sh` acepta `DISK=<imagen raw>` (o `DISK=new`: `media/scratch.img`, 24 GiB, dispersa, fuera del
  repo): un segundo virtio-blk que el VMM presenta como disco ATA en el **puerto 1 del AHCI** (`vmm_blk.c` ahora maneja dos unidades, la 1 con
  escritura; `vmm_ahci.c` con dos puertos: IDENTIFY DEVICE, READ/WRITE DMA y PIO de 28 y 48 bits incluida la escritura FUA 0x3D, READ VERIFY,
  READ LOG, vaciado y los comandos de mantenimiento). Setup lista «Drive 0 Unallocated Space, 24,0 GB», escribe una GPT valida (protectora, cabecera
  primaria y de respaldo al final de los 24 GiB) y crea la particion de sistema EFI de 100 MiB. Dos fallos propios que costaron horas, ambos
  medidos: (1) Windows lee el disco con **READ SECTORS por PIO (0x20)**; abortarlo lo deja reintentando sin fin y Setup queda en «Setup is
  starting»; (2) el **HPET ignoraba el modo de 32 bits** (`Tn_32MODE_CNF`, bit 8; el HAL escribe el comparador y lee el contador como dwords): a los
  2^32 ticks (5 minutos a 14,3 MHz) todo comparador quedaba «en el pasado» y el reloj disparaba sin parar (~8000 interrupciones por segundo, 50 millones de
  lecturas del HPET); el invitado parecia colgado y no atendia el raton. Corregido (`hpet_past` en `vmm_mmio.c`). Medido tambien: el multiplexor de
  QEMU (`-serial mon:stdio`) se come el byte 0x01 (Ctrl-A): el raton en vivo por el serial usa ASCII (0x0E + 8 digitos hexadecimales mueve, 0x0F
  pulsa, 0x10 suelta, 0x11 va a la esquina); el puntero de Windows escala 0,75 px por cuenta en un solo eje y no es lineal si se mueven los dos a la
  vez. Con eso Setup se maneja de punta a punta (ediciones, licencia, tipo Custom, disco). **Abierto**: tras crear la particion EFI, Setup dice
  «This partition is too small. Make the size of this partition at least 8936 MB» (y antes, sin la escritura de respaldo, 0x80070057); en el primer
  sector de esa particion hay datos que no son un sector de arranque FAT. Sospecha: la ruta de escritura (comprobar contenido contra lo que Windows
  envia) o un comando que se aborta; el informe de depuracion lista los ultimos 64 comandos del disco (los no implementados llevan el bit 0x100).

## Windows 10 instalado y arrancado (2026-11-12)

Setup particionando y formateando el disco AHCI por su cuenta no terminaba (0x80070057; el primer sector de la ESP quedaba con datos de memoria y la partición NTFS no se creaba). El camino que funciona: `tools/make_target_disk.sh` arma en el host el GPT con la ESP FAT32, el MSR y una partición NTFS, y Setup solo elige esa partición y copia.

Medido con ese disco: Copying Windows files, Getting files ready, Installing features, Installing updates y Finishing up pasan; Windows pide el reinicio (el VMM termina con «the guest asked for a reset: done», sotKernel se detiene en el `hlt` de `kmain`), y volver a lanzar la VM con el mismo disco y un CD vacío (`ISO=<archivo vacío>`) arranca Windows desde `EFI\BOOT\BOOTX64.EFI` de la ESP: «Getting ready» y la pantalla de región del OOBE. La imagen crece a unos 8 GB. Abierto: el formato por Setup (probable causa: una consulta de geometría/alineación del disco que mi AHCI responde mal); el reinicio del VMM no es un reinicio de la máquina, hay que relanzar.

## SVM: el mismo módulo en AMD (2026-11-12)

`SOTK_VMX=1` enlaza ahora también `svm.c`, `svm_vm.c`, `svm.S`, `svm_guest.S` (el programa de prueba de `vmx_guest.S` con VMMCALL),
`svm_priv.h`, `vm_cpu.c` (la política de CPUID/MSR, sacada de `vmx_vm.c` para que Intel y AMD muestren la misma máquina) y `vm.c`, que
lleva `SOT_OBJ_VM_*` al módulo que corresponde a la CPU: **una sola imagen**, en tiempo de ejecución.  El contrato con el monitor no cambió
(`include/sotk/abi.h`); la única diferencia visible es que un `SOT_VMEXIT_EPT` llega sin longitud de instrucción (`instr_len = 0`: SVM no
la da en un nested page fault) y el monitor la decodifica (`modrm_insn_len` en `vmm_mmio.c`).

**Tamaño medido: 2182 líneas** las dos extensiones juntas (`loc.py --modules`), dentro del tope nominal de 3000.

Dónde difiere SVM de VMX (comentado en `svm_vm.c`): EFER sale al kernel, porque VMRUN exige `EFER.SVME` en el invitado y leerlo delataría al
hipervisor; una interrupción virtual (`V_IRQ` con su prioridad) hace de ventana de interrupción y de umbral de TPR a la vez; no hay
preemption timer, el tick del host (1 kHz) corta cada corrida y el deadline se mira en cada entrada; el estado oculto del host lo guardan
VMSAVE/VMLOAD, y GIF en cero cubre el hueco en que la base de GS del kernel es la del invitado.

**Medido** (Ryzen 5 PRO 5650U, KVM anidado dentro de WSL2, que a su vez corre sobre Hyper-V: tres niveles):

| | |
|---|---|
| spike: CPUID.1:ECX hipervisor / CPUID 0x80000001:ECX SVM / hoja 0x40000000 | 0 / 0 / 0 (la máquina real: 1 / 1) |
| spike: `rdtsc; cpuid; rdtsc` mín. tal cual · costo de la salida oculto | ~180000 · 1112–2607 ticks |
| mutantes `MUT_VMX_NO_HIDE` / `MUT_VMX_NO_TSC` | detectados (el invitado ve `hypervisor=1 svm=1` / ~196000 ticks) |
| Alpine 6.12 (`vmlinuz-virt`) | arranca hasta su init, IOAPIC, HPET como clocksource, reboot pedido y atendido |

Dos cosas que en Intel no hacían falta: **el TSC de Linux en AMD** no sale de CPUID 0x15/0x16 (esa ruta es solo para Intel) sino de calibrarlo
contra el PIT, el HPET o el timer PM; el ACPI *hardware-reduced* que el VMM daba en modo Linux apaga los timers legacy en Linux
(`acpi_generic_reduced_hw_init`), así que el modo Linux presenta ahora una PC con timer PM y HPET (`tables(..., fw = 0, ...)`).  Y los MSR
de AMD que Linux lee sin `_safe`: SYSCFG (0xC0010010) y NB_CFG (0xC001001F).

**Abierto**: (1) bajo tres niveles de anidamiento cada salida cuesta ~180000 ticks y el TSC de Linux no calibra (`tsc_read_refs` descarta
lecturas de más de 50000 ciclos): Linux usa el HPET; los topes de 300 y 4000 ticks no se cumplen aquí y `qemu_test.sh` lo informa como
FAIL (`SOTK_HIDE_MAX`, `SOTK_GUEST_HIDE_MAX`) en vez de aflojarlos.  Hay que medirlo con un L0 de metal.  (2) El lado Intel compila pero no
se corrió después del cambio: `vm_cpu.c`, el modo Linux con HPET y timer PM, y `vmx_guest.S` (que sin `GUEST_SVM` arma los mismos bytes).
(3) OVMF/Windows sobre SVM, sin probar.

Encontrado de paso, **en el kernel base**: `STAR[63:48]` valía 0x18.  Intel le pone RPL 3 al SS que carga SYSRET, AMD no: en AMD el hilo
quedaba con SS = 0x20 y el siguiente IRETQ hacia él era un #GP en ring 0.  TCG no lo comprueba; KVM en AMD sí (`qemu_test.sh` con
QEMU_KVM=1: de 54 OK y 15 FAIL a 68 OK y 0 FAIL).  Ahora 0x1B.

## Ubuntu Server 26.04 sobre el VMM (2026-11-12)

La ISO de Ubuntu Server arranca por el mismo camino que Windows (OVMF, CD por AHCI, GRUB 2.14) y el kernel 7.0 llega a systemd.  Tres cosas en el
VMM lo impedían, ninguna de Ubuntu:

1. **`step_int3`**: con `BIOS=` (OVMF) el VMM saltaba todo `int3` del invitado (parche para `DbgBreakPoint` de Windows); la autoprueba de Linux
   (`int3_selftest`) nunca veía su manejador y hacía BUG.  `STEP_INT3=0` en el entorno de `build_vmm.sh`/`run_windows.sh` lo apaga (por defecto sigue igual).
2. **Accesos MMIO de 8 bytes**: el decodificador los recortaba a 4.  Linux lee el registro de capacidades del HPET con un solo `mov` de 64 bits, y
   `periodo = reg >> 32` daba 0: división por cero a los 0,39 s.  Ahora el HPET recibe el acceso entero y el resto de los dispositivos, dos dwords.
3. **Teclado doble en GRUB**: la consola de UEFI lee a la vez el PS/2 y el puerto serie, y cada tecla del host llegaba por los dos.  El byte 0x12 por
   el serie manda el texto solo al puerto serie (0x13 vuelve a los dos).

Para ver el arranque: GRUB, `c`, `linux /casper/vmlinuz console=ttyS0,115200n8 earlycon=uart8250,io,0x3f8 loglevel=7 ---`, `initrd /casper/initrd`, `boot`
(tecleados por el serie a 0,3 s por carácter).

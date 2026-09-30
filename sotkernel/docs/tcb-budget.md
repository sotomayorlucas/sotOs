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

> TCB de ~10 mil líneas de C. La lógica de capacidades y arenas tiene modelo ejecutable, fuzzing
> diferencial y verificación acotada (L1/L2); el resto (arranque, VMX, ensamblador) se valida por
> prueba y fuzzing, no por demostración.

Sin esa aclaración, "verificado formalmente" sobreafirma.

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

`core/` tiene 1372 líneas de TCB (`arena`, `kern`, `overflow`, `kassert`, `bootalloc`, `kprintf` y `arch/x86_64/`: entrada, GDT/TSS/IDT, paginación W^X, TSC, memoria). F2 hosted con L1 (CBMC) hecho para `core/kern.c`; F1 arranca en QEMU. Del módulo "Arranque y CPU" (tope 1800) van ~870 líneas usadas y faltan SMP, x2APIC y el resto del arranque real. El presupuesto se re-mide en cada commit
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

# sotKernel · presupuesto de TCB

**Meta fijada por Lucas: ~5000 líneas de C, C puro, legible y auditable al estilo OpenBSD,
verificado formalmente.**  Este documento dice qué cabe en 5000 y qué no, con las cifras marcadas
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

**Conclusión honesta: con VMX dentro, 5000 no cierra.** Sale entre un 8 % y un 28 % por encima
incluso con estimaciones optimistas, y el arranque (1100) es el módulo más difícil de comprimir
sin perder soporte de hardware real. seL4, que sí está verificado, ronda las 10 mil líneas de C sin
un hipervisor `[VERIFICAR]`; que 5000 con capacidades, SMP, portales y VMX sea posible depende de
recortar alcance, no de escribir más apretado.

## Decisión que hay que tomar (F0)

**Opción A · recomendada. Dos presupuestos, un solo Ring 0.**
- **Núcleo ≤ 5000 líneas**, sin VMX: capacidades, arenas, hilos, IPC, portales, arranque. Es lo que
  se verifica al máximo nivel alcanzable (ver escalera abajo) y lo que el paper puede llamar "el
  kernel".
- **Módulo VMX ≤ 2500 líneas**, con auditoría y pruebas propias (`vmcs_validate`, fuzzing
  diferencial, kvm-unit-tests), sin la misma garantía formal.
- **Advertencia que hay que escribir en el paper:** ambos corren en Ring 0 y ambos están en la TCB.
  El límite entre los dos es de verificación, no de aislamiento por hardware. Decir "TCB de 5000
  líneas" sin esa frase sería sobreafirmar.

**Opción B. Todo ≤ 5000.** Exige sacar cosas: SMP fuera de v1 (un solo CPU: desaparecen I6, el
mailbox de IPI y ~500 líneas), arranque solo por UEFI-stub con tablas mínimas, y VMX reducido a
un único modo (V-split, D3c). Es coherente con el objetivo pero deja de servir para el hardware y
los modos que el roadmap pide en F6–F7.

**Opción C. Todo ≤ 10000, verificación por módulos.** Realista para seL4-scale pero no es lo que
pediste.

Mi recomendación es **A**, con la frase del párrafo anterior en cualquier texto público.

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

`core/` tiene 163 líneas (`arena`, `overflow`, `kassert`). El presupuesto se re-mide en cada commit
con `just sotkernel-loc`; pasar de 5000 hace fallar el recipe.

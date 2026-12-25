# sotKernel

Microkernel de ciberengaño y ejecución contenida, en C puro bajo disciplina OpenBSD, que
es el kernel por defecto de sotOs desde que reemplazó a seL4.  Qué está hecho y qué sigue:
`docs/roadmap.md`; diseños abiertos: `docs/smp-design.md` y `docs/vm-integration-design.md`.

| Dónde | Qué |
|---|---|
| `docs/tcb-budget.md` | presupuesto de TCB (≤ 10000 líneas, opción C) y verificación por módulo |
| `docs/threat-model.md` | qué puede medir el malware, respuestas y residuales |
| `docs/vm-exits.md` | las salidas del invitado en Intel y en AMD, fila por fila: qué es igual, qué es decisión y qué no está explicado |
| `spec/arena_spec.py` | spec ejecutable de untyped/retype/caps/epoch/kill-reap + fuzzer + mutaciones |
| `spec/BklIpi.tla` | protocolo BKL / IPI / ack (regla I6), con defectos que **deben** fallar |
| `core/` | el kernel (hoy: arenas, capacidades con derivación/revocación, sleepers, run queue, kill/reap con mailboxes); sin malloc ni recursión; compilable hosted |
| `spec/difftest.py` | fuzzer **diferencial**: la spec y el C deben coincidir en cada paso; 4 variantes rotas del C deben detectarse |
| `tools/check_core.sh` | sin símbolos libc/malloc, sin VLAs, sin recursión directa (probado contra su propio defecto) |
| `core/arch/x86_64/` | F1: entrada PVH→modo largo, GDT/TSS/IDT con IST, paginación W^X + auditor, TSC, mapa de memoria |
| `tools/qemu_test.sh` | arranca el kernel bajo QEMU y exige salida y código correctos; dos kernels rotos deben morir |
| `tools/loc.py` | cuenta las líneas de TCB con una regla fija |

```sh
just test-sotkernel        # spec + TLA+ + núcleo bajo ASan/UBSan + presupuesto
just test-sotkernel-boot   # F1: arranca en QEMU (TCG y KVM)
just test-sotkernel-cbmc   # L1 con CBMC (~20 min)
just sotkernel-loc         # cuántas líneas tiene la TCB hoy
```

## Reglas del proyecto

- KNF / style(9); sin VLAs, sin `alloca`, sin recursión sin cota en Ring 0; aritmética de tamaños
  con `__builtin_*_overflow` (`core/overflow.h`).
- `KASSERT` no se compila fuera: en producción es `panic`.
- Sin asignación dinámica en Ring 0 después del arranque.
- **Un invariante sin dientes no cuenta**: toda propiedad se prueba también contra el defecto que
  debería detectar (mutaciones en `spec/`, configuraciones de defecto en TLA+, variantes rotas en
  los tests de C).
- Nada de "verificado formalmente" sin nivel (L0/L1/L2, ver `docs/tcb-budget.md`) ni cotas.

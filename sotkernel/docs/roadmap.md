# sotKernel · hoja de ruta

**Dos documentos distintos.** El roadmap técnico original (rev. 2, fases F0–F10, gates G1/G2,
apéndices A–D) lo escribió Lucas y se mantiene fuera de este repositorio; `README.md` y
`tcb-budget.md` citan sus fases. Este archivo no es una copia de aquel: es **lo que el código
dice que está hecho y lo que sigue**, escrito el 2026-12-19 a partir del árbol y de `git log`.
Si los dos difieren, el original manda sobre la intención y este sobre el estado.

## Hecho

Cada línea remite a dónde se comprueba.

| Qué | Dónde se ve |
| --- | --- |
| Arenas, capacidades, épocas, `retype` desde untyped | `core/arena.c`, `core/kern.c`; `just test-sotkernel-core`, `test-sotkernel-diff` (C contra especificación, 6 mutantes) |
| Especificación ejecutable y modelo TLA+ del cerrojo, IPI y acuses | `spec/`; `just test-sotkernel-spec`, `test-sotkernel-tla` |
| L1 (CBMC) y L2 (Frama-C/WP) sobre el núcleo de arenas | `just test-sotkernel-cbmc`, `test-sotkernel-l2` |
| Arranque PVH y Multiboot2, paginación W^X auditada, varias CPU en línea | `just test-sotkernel-boot` |
| Hilos, planificador por prioridades, IPC con badges, notificaciones, portales | `core/arch/x86_64/{sched,ipc,portal}.c` |
| Syscalls de invitado como fallos, `SOT_REPLY_SYSRET`, página compartida del marco de fallo | `syscall.c`, `objs.c`; medido en `tcb-budget.md` |
| CPUID con trampa y TSC virtual por hilo | `cpuid.c`, `vtsc.c` |
| sotKernel es el kernel por defecto de sotOs | `CMakeLists.txt`; `CHANGELOG.md` |
| API nativa (`libsot`, `sotrt`) | `include/sot`, `rt/`; `docs/native-api-design.md` |
| Módulo de VM en Intel y AMD; Linux arranca hasta su init; Windows Setup particiona un disco | `core/arch/x86_64/{vmx,svm}*`, `root/vmm_*`; commits `K3 ·` |
| Presupuesto: 7194 de 10000 líneas; módulo de VM 2182 de 3000, aparte | `just sotkernel-loc` |

## Abierto

En orden de dependencia. Los dos primeros tienen diseño propio.

1. **Hilos de usuario en varias CPU.** Hoy las CPU secundarias quedan en `hlt`.
   → `smp-design.md` (pasos S1–S5).
2. **El hipervisor dentro de sotOs.** Hoy es una tarea raíz de prueba con una VM global.
   → `vm-integration-design.md` (pasos V1–V7).
3. **User space sin la capa de compatibilidad seL4** (`sotkernel/compat`). `CHANGELOG.md` lo
   nombra como el paso siguiente de la migración; `migration-design.md` tiene el plan.
4. **Pruebas de host del modelo de dispositivos del VMM.** Casi todo se ejercita solo
   arrancando un invitado. Es el paso V3 del diseño del hipervisor.
5. **Windows instalado y arrancando** sobre el módulo de VM. Setup llega a particionar.
6. **Verificación en AMD.** `svm*.c` compila en cualquier máquina y solo se ejecuta donde hay
   SVM anidado.
7. **Hardware físico.** `baremetal.md` registra lo probado; nada con varias CPU más allá del
   arranque.

## Lo que este archivo no puede decir

Las fechas, el orden de prioridades y los gates G1/G2 son del roadmap original. Cuando se
decida dónde vive, enlazarlo aquí.

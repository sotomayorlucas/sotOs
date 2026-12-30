# sotOs · resumen de arquitectura

Una página. El documento completo, con diagramas, es
[sotos-arquitectura.pdf](sotos-arquitectura.pdf) (fuente: `sotos-arquitectura.tex`). Este
resumen describe el árbol al 2026-12-19; el prototipo STO sobre seL4 con que empezó el
proyecto está en el historial de git y en `docs/archive/`.

## Qué es

Un sistema operativo de engaño. Ejecuta programas que no son de confianza (un intruso por
SSH, una muestra de malware, un binario de Linux o de Windows) y decide, por caja y en cada
llamada, si lo que el programa ve es el estado real o uno fabricado. El programa no recibe
ninguna señal de que eso cambió.

## Capas

| Capa | Qué es | Dónde |
| --- | --- | --- |
| Hardware | x86_64 · QEMU/KVM (PVH) o UEFI + GRUB | — |
| **sotKernel** | microkernel de capacidades, anillo 0, 7194 líneas de un tope de 10000 | `sotkernel/core` |
| Servicios | root, procd, sto, anomaly, sotinit/sotcron, net-synth | `src/` |
| **orch** | dueño de las sotBoxes; un proceso que aloja LucAs, daVE, sotFS y sotNet | `src/orch` |
| sotBoxes | hasta 16 cajas con código no confiable | — |
| Operador | sotShell, sotctl; en el host, sothostd y el SIEM | `src/sotshell`, `host/` |

## Las ideas que sostienen el resto

- **Una syscall de invitado es un mensaje.** El kernel no interpreta las llamadas de una
  caja: las entrega como fallo al endpoint de orch, y orch responde con el resultado. Por eso
  la misma caja puede hablar Linux (LucAs, 258 casos de despacho) o Windows NT (daVE).
- **Revocación por épocas.** Cada caja tiene su arena. Matar la arena invalida todas sus
  capacidades sin buscarlas: cada una lleva la época y se compara al usarla.
- **Tiers.** Tier 0 ve el estado real. Tier 1 cree que escribe y no escribe. Tier 2 lee
  señuelos, escribe en una capa propia de su sesión y su red va a un Internet sintético.
  Subir de tier es cambiar un puntero; no hay transición automática hacia abajo.
- **La decisión no la toma quien ejecuta.** LucAs emite eventos; anomaly, otro proceso,
  puntúa y contesta el tier.
- **Coherencia del engaño.** CPUID, TSC, `/proc`, DMI, `uname` y la lista de paquetes salen de
  una misma persona. Mentir en una superficie y decir la verdad en otra es lo que delata.

## Componentes

| Componente | Responsabilidad |
| --- | --- |
| LucAs | ABI de Linux: VFS, memoria, procesos, señales, red, personas |
| daVE | ABI de NT: cargador PE, `ntdll` sintético, objetos |
| sotFS | sistema de archivos como grafo con reglas de reescritura y WAL |
| sotNet / net-synth | pila TCP/IP con huella de Linux; servidor del Internet sintético |
| sto | transacciones optimistas con deshacer, usadas por el plano de gestión |
| sotguard / sottrace | correlación de eventos; registro con cadena de integridad |
| sotHyper | hipervisor: módulo VMX/SVM del kernel y su VMM. El módulo va en la imagen, **apagado hasta que alguien pida una VM**; nada de sotOs la pide todavía |

## Qué no hace todavía

- Los hilos de usuario corren en una sola CPU, aunque el kernel arranca varias
  (`sotkernel/docs/smp-design.md`).
- El hipervisor es un programa de prueba aparte, con una VM y una vCPU
  (`sotkernel/docs/vm-integration-design.md`).
- `MAP_SHARED` escribible entre dos procesos devuelve `-ENOSYS`
  ([04-mmap-compartido.md](04-mmap-compartido.md)).
- Una caída con una sesión abierta deja bloques de sotFS sin dueño
  ([05-sotfs-bloques-huerfanos.md](05-sotfs-bloques-huerfanos.md)).
- No hay `copy-on-write` real en `fork`.

## Dónde seguir

| Para | Leer |
| --- | --- |
| El modelo de amenazas | [01-threat-model.md](01-threat-model.md), `sotkernel/docs/threat-model.md` |
| STO | [02-sto-design.md](02-sto-design.md) |
| Qué está validado hoy | [../status/current.md](../status/current.md) |
| El presupuesto de TCB y los niveles de verificación | `sotkernel/docs/tcb-budget.md` |
| Lo que sigue | `sotkernel/docs/roadmap.md` |

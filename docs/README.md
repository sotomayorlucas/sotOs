# Documentación de sotOs

Este índice distingue instrucciones vigentes, referencia del sistema y
resultados de ejecuciones identificadas. Los certificados de versiones previas
describen su propio corte de código y entorno.

| Necesito… | Punto de entrada |
| --- | --- |
| Saber qué falta, en qué orden y qué hay que decidir | [Guía de desarrollo](guia-de-desarrollo.md) |
| Compilar, ejecutar y contribuir | [Contribuir](../CONTRIBUTING.md) y [onboarding](development/onboarding.md) |
| Preparar la demostración | [Runbook de la demo](arsenal-demo-runbook.md) |
| Ver qué está validado ahora | [Estado actual](status/current.md) |
| Entender componentes y fronteras | [Arquitectura del sistema, con diagramas (PDF)](architecture/sotos-arquitectura.pdf), [resumen de una página](architecture/00-overview.md), [amenazas](architecture/01-threat-model.md), [dependencias IPC](ipc-dependency-audit.md) |
| Encontrar código y herramientas | [Mapa del repositorio](reference/repository-layout.md) |
| Encontrar pruebas host | [Carpetas, comandos y alcance](../tests/host/README.md) |
| Aplicar el estilo de código | [Convenciones y formateador](development/style.md) |
| Entender sotShell | [Módulos de la consola](../src/sotshell/README.md) |
| Entender el orquestador | [Módulos y frontera de archivos](../src/orch/README.md) |
| Entender LucAs | [Lectura del subsistema](../src/lucas/README.md) |
| Revisar una afirmación | [Mapa de evidencia](evidence-map.md), [gates](gate-inventory.md) y [reportes](evidence/status.md) |
| Consultar problemas conocidos | [Estado de pendientes](status/current.md#pendientes-abiertos) y [detalle histórico](known-gaps.md) |
| Trabajar en el paper | [Catálogo de publicaciones](papers/README.md) |
| Consultar decisiones | [ADRs](decisions/README.md) |
| Revisar modelos formales | [TLA+ e Isabelle](../formal/README.md) |
| Seguir el emprolijamiento | [Estado del trabajo](status/repository-cleanup.md) y [plan](plans/repository-cleanup.md) |

## Lecturas específicas

- [Diseño STO](architecture/02-sto-design.md) y [extensiones de capabilities](architecture/03-cap-extensions.md).
- Diseños de trabajo abierto, cada uno en pasos con criterio comprobable: [`MAP_SHARED` escribible entre procesos](architecture/04-mmap-compartido.md),
  [bloques sin dueño en sotFS](architecture/05-sotfs-bloques-huerfanos.md),
  [el hipervisor dentro de sotOs](../sotkernel/docs/vm-integration-design.md) e
  [hilos de usuario en varias CPU](../sotkernel/docs/smp-design.md) y
  [el plan de invitados híbridos](../sotkernel/docs/hybrid-guest-plan.md) (Linux propio y Windows
  real), con sus decisiones abiertas en el [ADR 0009](decisions/0009-hybrid-guests.md).
- sotLinux: una distribución propia cuyo primer entregable es el kernel invitado de las etapas de
  sotHyper. Vive en un repositorio aparte; lo que sotOs decidió sobre ella está en el
  [ADR 0012](decisions/0012-sotlinux.md).
- [Timers y parking](timer-and-parking-design.md).
- [Wine](wine-spike.md): alcance y evidencia histórica de compatibilidad.
- [Capturas](assets/captures/README.md): fuentes y reproducción de las figuras existentes.
- [Terminología](terminology.md): nombres actuales y relación con nombres históricos.

Una guía explica cómo operar el árbol actual. Un ADR registra una decisión.
Un reporte de evidencia identifica una ejecución y sus límites. Un paper
construye un argumento con esas fuentes. Al actualizar documentación se conserva
esa distinción y se evita copiar cifras de estado en varias entradas.

# sotOs

**State Of Truth OS** es un prototipo de sistema operativo sobre sotKernel, un kernel propio, para
estudiar ejecución aislada y engaño defensivo. Ejecuta binarios Linux mediante
LucAs, una capa de compatibilidad de ABI, y ofrece al operador una vista de las
acciones y recursos de cada sesión.

El proyecto combina C, interfaces explícitas de capabilities y servicios
nativos. El alcance demostrado corresponde a escenarios y configuraciones
concretos; los componentes propios y el kernel tienen sus propios
límites de validación.

[Estado actual](docs/status/current.md) · [Documentación](docs/README.md) ·
[Contribuir](CONTRIBUTING.md) · [Paper](docs/papers/README.md) ·
[Plan de refactorización](docs/plans/repository-cleanup.md)

## Preparar y ejecutar

Se desarrolla en Linux y WSL2, con CMake, Ninja, `just` y QEMU. Bootstrap
materializa las dependencias fijadas en `deps.lock` y aplica los parches del
proyecto.

```sh
just doctor
just bootstrap
just configure
just build
just run-demo
```

`run-demo` abre la consola del operador. El [runbook](docs/arsenal-demo-runbook.md)
explica `watch`, el cliente SSH y la correlación de ambos lados de la demo.
El escenario validado en la PC del viaje usa KVM anidado y 4096 MiB. Consultar
el [onboarding](docs/development/onboarding.md) para preparar la toolchain y resolver problemas
del entorno.

## Componentes

| Componente | Responsabilidad |
| --- | --- |
| sotKernel y root | Substrato de capabilities, arranque y delegación de recursos |
| orch y procd | Ejecución de sotBoxes, ciclo de vida y contabilidad de procesos |
| LucAs | ABI Linux, carga ELF, memoria, señales y VFS del guest |
| sotFS, sotNet y net-synth | Filesystem, red y respuestas de sesiones |
| sotguard, anomaly y sottrace | Política, detección y registro de observaciones |
| sotShell y sotctl | Control y observación desde el lado del operador |
| Wayland | Compositor y clientes gráficos de los escenarios de compatibilidad |

Una sotBox ejecuta un programa guest. Sus políticas de tier pueden permitir,
silenciar o aislar operaciones según el backend y el contexto de sesión.
El [modelo de amenazas](docs/architecture/01-threat-model.md), la
[arquitectura](docs/architecture/00-overview.md) y el
[mapa del árbol](docs/reference/repository-layout.md) explican las fronteras
con más precisión. Algunas piezas de esta tabla son bibliotecas enlazadas en
orch; sus nombres no implican procesos aislados independientes.

## Validación y límites

```sh
just test
just repo-check
```

La batería host y el build forman parte de CI. Los escenarios que arrancan
sotOs necesitan validación guest y conservan sus capturas. El
[inventario de gates](docs/gate-inventory.md) identifica esas pruebas; el
[mapa de evidencia](docs/evidence-map.md) enlaza las afirmaciones a sus fuentes.

El [estado actual](docs/status/current.md) reúne los pendientes y los últimos
resultados. Los reportes históricos de compatibilidad, rendimiento y endurance
conservan su fecha, configuración y alcance. Los modelos de
[TLA+ e Isabelle](formal/README.md) tampoco equivalen a una prueba integral del
sistema. Las [capturas disponibles](docs/assets/captures/README.md) incluyen su
procedencia.

## Documentación y publicaciones

- [Índice documental](docs/README.md): rutas de lectura por necesidad.
- [Decisiones de arquitectura](docs/decisions/README.md): motivos y consecuencias.
- [Publicaciones](docs/papers/README.md): paper principal y nueve artículos de
  componentes/verificación, con una fuente editable por publicación.
- [Estado de la limpieza](docs/status/repository-cleanup.md): ejecución del plan
  de organización y refactorización.
- [Historial](CHANGELOG.md) y [descripción extensa archivada](docs/archive/README-2026-09-05.md.txt):
  referencias de etapas anteriores, separadas de las instrucciones actuales.

## Licencia

El código propio se distribuye bajo [MIT](LICENSE), copyright BASE4 Security.
Los componentes importados conservan sus licencias y procedencia.

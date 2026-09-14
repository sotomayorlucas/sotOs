# Pruebas host

| Carpeta | Responsabilidad | Ejemplo desde la raíz |
| --- | --- | --- |
| `sotshell/` | Módulos C reales de la consola, corpus y fronteras IPC | `just test-sotshell-unit` |
| `orch/` | Archivos del operador, respuestas IPC y carga/instalación de programas | `just test-orch-unit` |
| `gate_runtime/` | Supervisión, campañas, cancelación y combo con fixtures | `just test-gate-runtime` |
| `serial/` | Framing, ausencia/presencia y verificación de evidencia SSH | `just test-serial-normalize`, `just test-demo-ssh-evidence` |
| `fingerprints/` | Parsers IP/TCP/TLS con paquetes sintéticos | `python3 tests/host/fingerprints/test_tcpfp.py` |
| `source/` | Contratos del código C, fixtures y estructura de gates | `just test-wait4-reap`, `just test-sotbox-lifecycle-trace` |
| `evidence/` | Integridad o estructura de reportes y capturas retenidos | `just test-reap-resource-artifact` |
| `repository/` | Inventario, formato, citas documentales y marcadores | `just test-repo-inventory`, `just test-doc-gate-refs` |
| `packaging/` | Round-trip del empaquetador de sysroot | `just test-sysroot-pack` |

Los nombres de las recetas `just test-*` se conservan. Los tests Python
trasladados calculan explícitamente la raíz del repositorio y la ubicación de
la herramienta productiva. Sus imports no dependen de estar junto al ejecutable
en `tools/`; se pueden invocar por ruta absoluta desde otro directorio.

`just test` selecciona 51 suites, incluida la frontera de archivos de orch. No ejecuta todas las carpetas
de esta tabla: algunas comprobaciones de evidencia y preflight se invocan
aparte. El inventario de gates declara esos alcances; las pruebas que extraen
C textual siguen identificadas como tales y aún necesitan trabajo posterior.

La [mudanza del 2026-09-06](../../docs/evidence/organize-tree-2026-09-06.md)
conserva la comparación de 37 pruebas antes/después y registra dos fallos
previos fuera de la batería general. El
[mapa de rutas](../../docs/reference/relocations-host-tests-2026-09-06.json)
resuelve las invocaciones históricas que aparecían bajo `tools/`.

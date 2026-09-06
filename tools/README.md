# Herramientas del host

Este directorio contiene implementaciones operativas. Las pruebas host
trasladadas están en [`tests/host/`](../tests/host/README.md); los nombres de sus
recetas `just test-*` siguen vigentes.

| Carpeta | Uso |
| --- | --- |
| [`build/`](build/README.md) | Generación y configuración de escenarios de build |
| [`run/`](run/README.md) | QEMU, supervisión de procesos y evidencia por ejecución |
| [`repo/`](repo/README.md) | Inventario, reglas de organización y formato |
| [`eval/`](eval/README.md) | Campañas de evaluación con metodología y capturas propias |
| `captures/` | Producción de las figuras y grabaciones de documentación |
| `host/` | Configuración del host para KVM |
| `lib/` | Helpers Bash compartidos por los gates |
| `fidelity/` | Baterías de fidelidad de la consola guest |

Los gates y parsers sueltos todavía conservan sus rutas operativas. Su próxima
mudanza requiere revisar imports, comandos publicados y propiedad de procesos;
no todos tienen adoptado el supervisor común. `cmake-tool`, cuando existe, es
un enlace del bootstrap hacia seL4 y no una herramienta propia para reorganizar.

Consultar comandos y alcance en el [inventario de gates](../docs/gate-inventory.md).
Los outputs de trabajo van en `tmp/`, los entregables en `output/` y las
ejecuciones retenidas en `evidence/`; estar ignorado por Git no vuelve un
archivo descartable.

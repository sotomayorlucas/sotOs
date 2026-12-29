# Contribuir a sotOs

El sistema está escrito principalmente en C y usa sotKernel (su API nativa, libsot), CMake/Ninja y `just`.
Las dependencias externas están fijadas en `deps.lock`; bootstrap prepara sus
fuentes de musl y lwIP y las demás dependencias.

## Preparar y comprobar el entorno

```sh
just doctor
just bootstrap
just configure
just build
```

Ejecutar en Linux o dentro de una distribución WSL2 con la toolchain instalada.
Bootstrap puede instalar paquetes del host; su salida describe lo que falta.
El [onboarding](docs/development/onboarding.md) amplía la preparación. Para la consola y el
escenario SSH, usar el [runbook](docs/arsenal-demo-runbook.md).

## Elegir dónde trabajar

Qué sigue, en qué orden y cuándo se da por hecho: [guía de desarrollo](docs/guia-de-desarrollo.md).

Consultar el [mapa actual](docs/reference/repository-layout.md), la interfaz
del componente y sus pruebas antes de editar. El árbol de destino del
[plan de refactorización](docs/plans/repository-cleanup.md) se migra por lotes;
una ubicación propuesta no sustituye todavía a su ruta actual.

```sh
just repo-check
just repo-inventory
python3 tools/repo/inventory.py --json --references src/sotshell/main.c
```

Los scripts enumeran entradas con Git y no atraviesan dependencias o caches.
Para añadir un componente, actualizar su clasificación en
`tools/repo/layout.json`. Los imports conservan estilo y licencia upstream.

Los gates que necesitan un comando al principio de la demo usan escenarios de
build, sin editar fuentes. `just demo-scenarios` los enumera; el
[contrato de build](tools/build/README.md) explica la selección y sus metadatos.
Los ocho gates migrados al [runner común](tools/run/README.md) imprimen una
carpeta de evidencia por ejecución; los que piden un disco nuevo conservan el
anterior. Endurance retiene cada arranque y bare metal comparte su bloqueo con
la campaña anidada. Combo conserva los logs en vivo y sus comprobaciones de
operador/SSH dentro del mismo ciclo de supervisión.

## Preparar un cambio revisable

Cada cambio explica el problema, el comportamiento resultante y cómo se
validó. Separar movimientos de archivos, formato y cambios funcionales. Los
comentarios deben describir contratos e invariantes vigentes; la investigación
histórica pertenece a una nota enlazada. Mantener constantes los formatos IPC,
las identidades, el ownership de recursos y los marcadores consumidos por gates
durante una refactorización mecánica.

La [convención C](docs/development/style.md) fija clang-format 18.1.8 y una lista
explícita de archivos adoptados. `just format-check` comprueba ese piloto;
los demás módulos conservan el estilo local hasta su lote. Los helpers
compartidos deben expresar una responsabilidad concreta y evitar copiar
políticas con diferencias sutiles entre procesos o tiers.

Un pendiente en el código se escribe `TODO(etiqueta): qué falta` (o `FIXME:`,
`XXX:`, `HACK:`), con los dos puntos. Es la única forma que cuenta
`just tidy`: la palabra suelta no sirve de regla en un árbol con comentarios
en español, donde «TODO» también es «todo». Agregar uno sube la línea base del
gate y pide un motivo en el commit.

## Validar

```sh
just test-repo-inventory
just format-check
just test-sotshell-unit
just test-gate-runtime
just test
git diff --check
```

`just test` ejecuta la batería host registrada. La CI actual compila y ejecuta
tests host; no arranca los gates KVM. Un cambio que afecta ejecución guest
requiere su gate en un host apto y un bundle con configuración y serial crudo.
El [inventario de gates](docs/gate-inventory.md) y los reportes indican el
alcance de cada prueba. INCONCLUSIVE no es un test aprobado.

Para documentación, comprobar enlaces y referencias; para publicaciones,
compilar y revisar todas las páginas. Las instrucciones por artículo están
en el [catálogo](docs/papers/README.md). Un lint documental no demuestra que
haya ocurrido una ejecución.

## Conservar resultados

`evidence/` conserva capturas y snapshots locales; `output/` guarda entregables.
Estar fuera de Git no los hace descartables. Registrar hashes y fuentes en los
reportes. No incluir dependencias materializadas ni productos de build en un
commit. No descartar cambios de otro trabajo para obtener un árbol limpio.

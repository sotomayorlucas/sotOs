# Mapa del repositorio

Este mapa describe las ubicaciones actuales. El [plan de limpieza](../plans/repository-cleanup.md#4-árbol-de-destino)
contiene el destino gradual; sus carpetas propuestas no se deben confundir con
módulos ya trasladados.

| Directorio actual | Responsabilidad | Tratamiento |
| --- | --- | --- |
| `src/root`, `src/orch` | Arranque, delegación, ejecución de sotBoxes y despacho | Código propio; cambios de contratos requieren gates guest |
| `src/lucas` | ABI Linux, VFS, memoria y ciclo de vida guest | Biblioteca enlazada; interfaz y estado en headers públicos/privados |
| `src/procd`, `src/sto`, `src/anomaly`, `src/net-synth`, `src/sotinit`, `src/sotcron` | Procesos de servicio e integración | Algunos también producen bibliotecas; consultar su CMake |
| `src/sotfs`, `src/sotnet`, `src/sotguard`, `src/sottrace` | Filesystem, red, política y observación | Bibliotecas; la carpeta no implica aislamiento en un proceso distinto |
| `src/libsot`, `src/sotabi`, `src/sotcrt`, `src/sotlibc`, `src/sotos`, `src/vdso` | Soporte, ABI, runtime y reloj | Código propio; preservar interfaces y requisitos de plataforma |
| `src/sotshell`, `src/sotctl` | Consolas y control operativo | Programas nativos |
| `src/wayland-*` | Compositor y clientes de demostración | Protocolo, render y buffers |
| `include/` | Interfaces compartidas | Inventariar consumidores antes de mover o privatizar |
| `src/test/` | Mezcla actual de tests host, programas guest y paquetes | Separar por el manifiesto; no formatear todos sus headers/bibliotecas |
| `tests/host/` | Pruebas host agrupadas por función | [Mapa y comandos](../../tests/host/README.md); algunas extraen C textual y aún necesitan estabilizarse |
| `src/bench/`, `tools/eval/` | Workloads y campañas | Conservar protocolo y metadatos de resultados |
| `tools/`, `scripts/` | Build, runners, gates y análisis | Entradas actuales estables durante las mudanzas |
| `src/bearssl`, `src/net-synth/sntrup761` | Código importado/adaptadores | Excluido del formato de código propio |
| `external/`, `.sel4_cache/`, `projects/` | Dependencias y layout seL4 materializados | Bootstrap y `deps.lock`; no recorrer en el inventario propio |
| `patches/`, `deploy/`, `formal/` | Upstream, despliegue y modelos | Cada uno conserva su fuente, alcance y validación |
| `docs/` | Guías, decisiones, papers y reportes | [Índice](../README.md) |

Desde el 2026-09-06, las guías de demo viven en `docs/operations/` y el
onboarding en `docs/development/`. Sus entradas publicadas en la raíz son
enlaces breves. Las capturas están reunidas en `docs/assets/`; el paper
principal, en `docs/papers/overview/`, y sus borradores previos en
`docs/papers/archive/`. El [manifiesto de 32 traslados](relocations-2026-09-06.json)
registra rutas y hashes previos; las imágenes, grabaciones y borradores
archivados mantienen esos mismos bytes.

Las 37 pruebas Python antes dispersas en `tools/` y `tools/repo/` viven ahora
en `tests/host/{serial,fingerprints,evidence,source,repository,packaging}/`.
Las recetas `just test-*` conservan sus nombres. El
[mapa de pruebas trasladadas](relocations-host-tests-2026-09-06.json) identifica
origen, destino y hashes para resolver menciones históricas. Los gates Bash y
las implementaciones productivas todavía mantienen sus entradas operativas.

## Inventario y mapa de destinos

```sh
just repo-check
just repo-inventory
python3 tools/repo/inventory.py --json > evidence/repository-inventory.json
python3 tools/repo/inventory.py --json --references src/orch/main.c
```

El JSON incluye cada archivo, si ya está seguido por Git, categoría, origen y
familia de destino. La clasificación es explícita en
[`layout.json`](../../tools/repo/layout.json). Las familias preparan una mudanza;
no garantizan que sus dependencias ya estén desacopladas. La búsqueda de
referencias es literal, por lo que debe complementarse con CMake, generadores
y pruebas al cambiar rutas.

## Salidas y retención

| Ubicación | Qué guarda | Política |
| --- | --- | --- |
| `build/`, `build-*/` | Imágenes y productos de compilación | Regenerables; no modificar sus reglas generadas como solución permanente |
| `tmp/` | Archivos temporales del trabajo | Retirar por tarea y ruta exacta, sin atravesar enlaces |
| `output/` | Entregables preparados, incluidos PDF y sus fuentes | Conservar hasta archivar la entrega; no se presupone que todo es descartable |
| `evidence/` | Serial, clientes, hashes y snapshots de trabajo | Retención independiente de Git; ignorado no significa descartable |
| `docs/evidence/` | Reportes versionados e identificación de capturas | Mantener enlaces, hashes y alcance |
| `docs/papers/*.pdf` | Publicaciones históricas versionadas | Conservar como entregas antes de migrar a su archivo |

`repo-check` avisa si aparece una raíz local desconocida. Su salida no elimina
nada ni recomienda quitarla sin conocer su origen. Las dependencias y los
enlaces de bootstrap tienen ubicaciones reconocidas; no se mueven por estética.

Los scripts temporales de trabajos cerrados se retiran por lista exacta después
de guardar un ZIP y verificar cada entrada contra su hash. Las cachés Python
del código host propio son regenerables; quedan excluidas dependencias,
entornos virtuales, imágenes guest, PDF y evidencia retenida. El
[reporte de esta limpieza](../evidence/organize-tree-2026-09-06.md) identifica
el archivo de recuperación y qué se retiró realmente.

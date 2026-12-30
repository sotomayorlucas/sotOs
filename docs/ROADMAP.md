# Hoja de versiones

"Clementina" es el nombre en clave de la 1.0. Lo que hay hoy es anterior.

| Versión | Objetivo | Estado |
|---|---|---|
| **v0.1** | Consolidación, historial, documentación y reproducibilidad | hecha |
| **v0.1.1** | Track 0: contratos IPC y cápsulas | hecha |
| **v0.2** | nanoVM gobernada por Mercury y escritorio interactivo | pendiente |
| **v0.3** | Persistencia, recuperación y auditoría reproducible | pendiente |
| **v0.4** | Portabilidad RISC-V y consolidación experimental | pendiente |
| **v0.5** | Resultados formales iniciales y material docente | pendiente |
| **v1.0 Clementina** | Distribución estable, documentada y reproducible | pendiente |

## Qué contiene cada una

**v0.1.** El corte vertical: escritorio, consola, red → Mercury → sotBox Linux,
Shadow Twin. El árbol anterior de sotOs queda en el tag `archive/pre-clementina`.

**v0.1.1 · Track 0.** Lo que tocan todos los PDs, antes de trabajar en paralelo:
anillos de un solo escritor (P-04) y cápsulas firmadas con una clave por enlace
(P-05). Desde acá los contratos de `core/ipc_contracts/` y el formato de las
cápsulas se consideran congelados.

**v0.2 · dos carriles.**

- *Ejecución real:* sotHyper detrás de Mercury (P-09) y más LucAs (P-03).
  Toca `execution/` y `system/`.
- *Escritorio usable:* puntero, varias ventanas, mover; `wayland_bridge` con un
  cliente Wayland real (P-10, parte de P-07). Toca `userland/` y
  `drivers/virtio_input/`.

**v0.3 · persistencia y auditoría.** sotFS como PD sobre virtio-blk (P-11) y
Shadow Twin completo: timeouts, comparación de respuestas, minimización y
`.mrepro` persistidos (P-06). Toca `core/sotfs/` y `mercury/shadow_twin/`.

**v0.4.** El corte vertical en `qemu_virt_riscv64` (P-08) y mediciones.

**v0.5.** Primeros resultados formales: el reconocedor generado (P-02), el SDF
(P-12), contratos con estado (P-13), y el problema de x7 en LucAs (P-01).

Fuera hasta nuevo aviso: daVE, y el perfil deception completo (personas, red
sintética), que dependen de sotHyper detrás de Mercury y de sotFS.

## Cómo se trabaja en paralelo

1. Un carril por directorio y por rama; los contratos compartidos no se tocan
   dentro de un carril.
2. Los PDs nuevos se prueban primero en un perfil SDF propio
   (`system/profiles/`) y recién después entran a `system/clementina.system`.
3. Nada entra a `main` sin `make test` en verde: invariantes del SDF, pruebas
   de host, `tests/langsec.sh` y el corte vertical en QEMU.

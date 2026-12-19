---
name: sotos-verify
description: Escalera de verificación de sotOs y sotHyper: qué comprobaciones corren, cuánto tardan, cuáles exige cada ruta tocada y cómo se lee su resultado. Úsala antes de dar por bueno un cambio, al verificar el trabajo de otro agente o cuando se pide "verificar", "correr los gates" o "comprobar que no rompí nada".
---

# Verificar un cambio en sotOs

Todas las órdenes se corren desde la raíz del repositorio. Guarda la salida en un archivo y
mira el código de salida: la última línea de una receta no siempre es el veredicto.

## Escalones

| Escalón | Qué corre | Tarda |
| --- | --- | --- |
| **T0** dirigido | las recetas `test-…` de lo que tocaste · `just tidy` · `just repo-check` | 1–2 min |
| **T1** host | `just test` · `just test-sotkernel` · `just tidy` · `just tidy-selftest` · `just repo-check` | ~15 min |
| **T2** imagen | T1 · `just build` · `just test-sotkernel-boot` · el gate de arranque de la zona tocada | +10–20 min |
| **T3** largo | `just test-sotkernel-cbmc` (~20 min) · `just test-sotkernel-l2` (~3 min, Frama-C) · `just verify` y `just verify-cspace` (TLA+) · oráculos y campañas | horas |

`just test` es la batería de host (lista en la receta `test` del `justfile`): módulos puros
compilados bajo ASan/UBSan y contratos del repositorio. `just test-sotkernel` es la
especificación ejecutable, TLA+ del protocolo BKL/IPI, el núcleo bajo sanitizadores, la
prueba diferencial C contra especificación con sus mutantes, y el presupuesto de líneas.

## Qué escalón exige cada cambio

| Tocaste | Mínimo | Además |
| --- | --- | --- |
| `docs/`, comentarios | T0 | `just test-doc-gate-refs`; si es `.tex`, compilar con `pdflatex` y mirar la página |
| `tools/`, `tests/host/` | T0 | la autoprueba de la herramienta, si tiene (`just tidy-selftest`) |
| `src/` lógica pura con prueba de host | T1 | — |
| `src/lucas`, `src/orch`, `src/sotfs`, `src/sotnet`, `src/procd`, `src/sto` (entra en la imagen) | T2 | un gate de arranque: `just demo-ssh` para red, sesión o tiers; `just gate-fs` para sotFS; el `gate-…` que nombre la zona |
| `sotkernel/core/` | T2 | `just sotkernel-loc`; si tocaste `arena.c`/`kern.c`, T3 (`test-sotkernel-cbmc`, `test-sotkernel-l2`) |
| `sotkernel/core/arch/x86_64/{vmx,svm,vm}*`, `sotkernel/root/vmm_*` | T2 | ver `.claude/skills/sothyper/SKILL.md` |
| `sotkernel/spec/`, `formal/` | T1 | el modelo tocado con su configuración de defecto, que debe fallar |
| `host/sothostd` | T0 | `just test-sothostd` |

Si la zona no tiene gate de arranque propio, dilo: «compila y pasa host; ningún arranque
ejercita este camino».

## Cómo se lee un resultado

- **PASS / FAIL / INCONCLUSIVE.** Los gates de arranque distinguen los tres. Un código de
  salida 2 o la palabra `INCONCLUSIVE` significa que el gate no pudo evaluar (el invitado no
  llegó al punto de la prueba, el canal estaba dañado, se agotó el plazo). No es un aprobado
  ni un fallo del cambio: se informa tal cual.
- **`SKIP` no es `OK`.** `test-sotkernel-boot` omite las etapas del hipervisor donde no hay
  virtualización anidada del fabricante, y la del Linux invitado si `LINUX_BZIMAGE` no está
  definido. Lista qué se omitió.
- **Los mutantes cuentan.** Las líneas «broken … : caught» son la mitad de la prueba. Un
  mutante «not caught» es un fallo aunque todo lo demás pase.
- **Un resultado vale para la imagen que lo produjo.** Después de cambiar código que entra en
  la imagen, `just build` antes de cualquier gate de arranque; `build/images/PROVENANCE` dice
  de qué commit salió.
- **Un fallo que no se repite no desaparece.** Córrelo tres veces y reporta la cuenta.

## Fallos previos

Para saber si un fallo es del cambio: `git stash`, corre la misma comprobación, `git stash
pop`. Si también falla sin el cambio, es previo: se informa aparte y no se le carga al cambio.

## Lo que no se hace para pasar

Bajar `TODO_BASELINE`, subir un tope de `sotkernel/tools/loc.py`, alargar un plazo, relajar
`SOTK_HIDE_MAX`, añadir una exclusión a `tools/tidy-gate.sh` o a `tools/repo/layout.json`
para un archivo que no se quiso clasificar, o marcar una prueba como omitida. Si el cambio
solo pasa así, el cambio no pasa.

## Entorno

- `just doctor` dice qué herramienta falta.
- **Una herramienta ausente es «no evaluado», no un fallo del cambio.** `just test-sotkernel-tla`,
  `just verify` y `just verify-cspace` necesitan `~/.local/share/tla2tools.jar`; sin él dicen
  «sin java o tla2tools.jar». En ese caso corre el resto de `test-sotkernel` receta por receta
  (`test-sotkernel-spec`, `test-sotkernel-core`, `test-sotkernel-diff`, `sotkernel-loc`) e
  informa TLA+ como no evaluado. Un cambio que toque un modelo TLA+ no se puede aprobar así.
- `just format-check` exige clang-format 18.1.8 exacto; con otra versión no evalúa. Se
  informa como no evaluado, no se «arregla» reformateando.
- Las herramientas del kernel escriben en `/tmp/sotk-*`. Dos corridas a la vez se pisan.

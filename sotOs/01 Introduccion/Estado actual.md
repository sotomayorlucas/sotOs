---
tipo: hito
area: introduccion
tags: [hito, estado]
estado: completo
---

# Estado actual

## Oráculo de daVE (`virtual.c`)

El oráculo es la suite `ntdll` de Wine corriendo sobre **daVE** (el emulador NT). Cada aserción que falla es un *hallazgo*; lo que se asegura es que la medición sea confiable y no empeore.

| Métrica | Valor |
|---|---|
| Syscalls despachadas | ~10 700 (piso 9500) |
| Aserciones que fallan | **62** (tope 545) |
| Aserciones ejecutadas | ~4 550 |

### Desglose de los 62 fallos (todos *esperados*)

| Grupo | Fallos | Naturaleza |
|---|---|---|
| Stack guard (`1100-1236`) | 42 | `todo_wine` — Wine también los falla |
| `AT_ROUND_TO_PAGE` (`1608`, `1788`) | 2 | `todo_wine` |
| `version.dll` / `kernel32.dll` | ~20 | intencional — daVE solo presenta `ntdll` |

No queda trabajo "real" pendiente en `virtual.c`: lo restante es paridad con Wine (`todo_wine`) o la ausencia deliberada de DLLs.

## Migración a sotKernel (2026-10-01)

sotOs corre sobre **sotKernel** con una API nativa; ya no usa seL4. Hecho en esta tanda, con los gates de humo en verde tras cada paso: memoria de invitados, root y orch sobre libsot; IPC nativo; E/S nativa; runtime propio (`sotrt`/`sotsys`); build propio; y se borraron `vendor`, `compat`, `kernel/` y los parches de seL4.

**Falta:** repetir el barrido de 30 gates sobre el último commit y hacer el merge; re-fijar musl y lwIP a upstream; el marco de fallo compartido; limpiar menciones a seL4 en documentos. Detalle en [[sotKernel y libsot]].

## Historial reciente de la sesión

El oráculo pasó de **91 → 62 fallos** en una sola tanda de trabajo sobre daVE:

- `RtlGetEnabledExtendedFeatures` como export nativo (XState).
- `NtMapViewOfSectionEx` coloca la vista en `MEM_ADDRESS_REQUIREMENTS`.
- `RtlFindExportedRoutineByName` como export nativo.
- **vspace del hijo** separado (antes el hijo compartía el vspace del padre).
- **Coalesce de placeholders**: `PRESERVE` carvea desde hueco, `COALESCE` funde (no libera), `REPLACE` alinea a página.

Ver [[08 daVE/oracle|Oráculo de daVE]] y [[08 daVE/vm-vad|vm · VAD]].

## Líneas de trabajo del repo

- **`main` / estable:** `v1.4.0-labyrinth-validation` — probado para *engañar, contener y resistir* bajo una batería adversarial de cinco partes.
- **`demo/arsenal`** (rama activa de daVE): el trabajo de esta sesión.
- **`v1.5`**: arnés de resistencia 24 h sobre KVM real.
- **`v2.x`**: línea de compatibilidad (software real sin modificar sobre un compositor Wayland nativo).

Ver [[Milestones (Hitos)]] y [[09 Validacion/Gates|Gates]].

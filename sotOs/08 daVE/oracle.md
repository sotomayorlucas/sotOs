---
tipo: hito
area: dave
tags: [dave, validacion, oracle]
estado: completo
---

# oracle · el oráculo de Wine

El **oráculo** es la suite `ntdll` de Wine corriendo sobre daVE. Cada aserción que falla es un *hallazgo*; el gate asegura que la medición sea confiable y no empeore.

## Los archivos de la suite

`sync.c`, `virtual.c`, `info.c`, `reg.c`, `om.c`, `file.c`, `error.c`, `large_int.c`, `string.c`, `rtlstr.c`, `path.c`, `env.c`, `time.c`, `directory.c`.

## Las cuatro métricas del gate (`tools/dave-gate.sh`)

| Métrica | Tipo | Qué asegura |
|---|---|---|
| Syscalls despachadas | **piso** (9500) | la caja corrió de verdad |
| Línea más alta alcanzada | **piso** | el alcance no se redujo |
| Aserciones que fallan | **tope** (545) | cada una es un hallazgo |
| Aserciones ejecutadas | **piso** | la suite llegó al final |

> Un tope que **baja** puede ser estado que se filtró; un piso que **no** sube puede ser una mejora que rompió el alcance. Los dos van juntos — *cero fallos es ≤ tope*, pero el piso de syscalls premia que la suite **corrió de verdad** hasta el final.

## El estado (esta sesión)

**62 fallos**, todos *esperados*:

| Grupo | Fallos | Naturaleza |
|---|---|---|
| Stack guard (`virtual.c:1100-1236`) | 42 | `todo_wine` — Wine también los falla |
| `AT_ROUND_TO_PAGE` (`1608`, `1788`) | 2 | `todo_wine` |
| `version.dll` / `kernel32.dll` | ~20 | intencional — daVE solo presenta `ntdll` |

### El historial de la sesión

`91 → 88 → 82 → 79 → 76 → 74 → 71 → 66 → 62`. Los saltos:

- **`88 → 82`** — XState (`RtlGetEnabledExtendedFeatures`), `NtMapViewOfSectionEx` (lo/hi), zero_bits, `INVALID_HANDLE`, ntdll `SizeOfImage`.
- **`82 → 79`** — `RtlFindExportedRoutineByName` + 2 stubs.
- **`76 → 74`** — mapper re-commit + DECOMMIT con hueco + RELEASE size=0.
- **`74 → 71`** — vspace del hijo separado.
- **`71 → 66`** — carve de placeholder.
- **`66 → 62`** — COALESCE funde + REPLACE a página.

## El hallazgo-a-hallazgo

El detalle completo está en `docs/dave-oracle.md` (155 KB). Esta nota es el resumen; aquel es el detalle de cada aserción.

Ver [[01 Introduccion/Estado actual|Estado actual]], [[09 Validacion/Gates|Gates]], [[daVE]].

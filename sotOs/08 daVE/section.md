---
tipo: componente
area: dave
tags: [componente, dave, syscall]
estado: completo
---

# section · secciones y vistas

**`dave/nt/section.c`** implementa la familia de secciones: crear/abrir secciones y mapear/desmapear vistas.

## Qué implementa

| Syscall | Nota |
|---|---|
| `NtCreateSection` / `NtOpenSection` | `sec_of()` resuelve el handle |
| `NtMapViewOfSection` | `nt_map_view` → `nt_map_view_impl(ctx, args, out, lo=0, hi=0)` |
| `NtMapViewOfSectionEx` | `nt_map_view_ex` → parsea `MEM_ADDRESS_REQUIREMENTS` → `nt_map_view_impl(…, lo, hi)` |
| `NtUnmapViewOfSection` | `nt_unmap_view` |
| `NtExtendSection` | `nt_extend_section` |
| `NtQuerySection` | `nt_query_section` (tamaño REDONDEADO, no el pedido) |

## `nt_map_view_impl` — el orden de los chequeos

1. **Proceso** — `dave_nt_process_self(args[1])`; handle 0 → `INVALID_HANDLE`.
2. **Sección** + `protect` válido.
3. **SEC_IMAGE** → `prot = PAGE_EXECUTE_READWRITE` (la imagen lleva código; `n_sec_image` cuenta el RWX).
4. **Base concreta + ventana** → `INVALID_PARAMETER` (contradicción).
5. **`zero_bits` contra la base** — `want_base >> (32 - zb)` → `INVALID_PARAMETER_4` (antes del MAPPED_ALIGNMENT, `virtual.c:1538`).
6. **Base a 64 KiB** → `MAPPED_ALIGNMENT`.
7. **Offset a 64 KiB** → `MAPPED_ALIGNMENT`; `off >= sec_size` → `INVALID_VIEW_SIZE`.
8. `dave_vm_alloc_in(vm, …)` + `dave_vm_mark_view` + `sec_map` + `remote->write` (bytes del archivo).

## `NtMapViewOfSectionEx` — `MEM_ADDRESS_REQUIREMENTS`

`dave_nt_addr_req(c, ext, count, &lo, &hi, &align)` parsea los `MEM_EXTENDED_PARAMETER` (16 bytes: tipo en los 8 bits bajos + unión):

- **Tipo inválido** (0 o `>= DAVE_MEM_EXT_MAX`) → `INVALID_PARAMETER` (no «no lo sé»).
- **Tipo duplicado** → `INVALID_PARAMETER` (el oráculo mide dos `AddressRequirements`).
- **`AttributeFlags`** — 0 se acepta; cualquier flag no modelada (`EC_CODE`, …) → `STATUS_NOT_SUPPORTED` (no `NOT_IMPLEMENTED`, que el oráculo no acepta).
- **`Alignment`** — para una vista de sección → `INVALID_PARAMETER` (la alineación es de `NtAllocateVirtualMemoryEx`, no del mapeo).
- **`HighestEndingAddress`** — `n*PÁGINA - 1`; por encima del máximo de usuario → `INVALID_PARAMETER`.
- **`LowestStartingAddress`** — a granularidad de 64 KiB.

> Una vista de sección con ventana se **coloca** dentro del rango (`dave_vm_alloc_in` con `lo`/`hi`), no se rechaza con `NOT_IMPLEMENTED` — devolver una dirección fuera del rango sería peor que fallar: el programa pidió un límite precisamente porque le importa.

## `nt_unmap_view` — desde CUALQUIER dirección

`dave_vm_view_at(vm, args[1])` busca la vista que **contiene** la dirección, no la que *empieza* en ella. El oráculo desmapea con `base+0x1050` (sin alinear) y espera `SUCCESS` (`info.c:2874`). No queda media vista porque no se suelta un trozo: se suelta la vista entera.

## Las secciones de imagen y el respaldo

- `SEC_IMAGE` → la vista lleva código → RWX (divergencia con filo, contada en `n_sec_image`). Un programa que mapea su propio ntdll, le aplica relocaciones y llama `NtClose` en la copia (`virtual.c:2145`) necesita páginas ejecutables.
- El respaldo (`sec_map`/`sec_unmap`) — las páginas son de la sección; si se niega, el modelo **no se queda la vista** (`n_vm_backend_refused`).
- **El hijo (who==2)** — mapea en su VAD + buffer, sin tocar el respaldo del kernel.

## Dos vistas vivas = inyección

`n_sec_multiview` cuenta dos vistas vivas de la misma sección: la forma de la **inyección** por mapeo compartido (escribir por la propia vista, leer por la ajena).

## API

| Firma | Contrato |
|---|---|
| `uint32_t dave_nt_addr_req(c, ext, count, &lo, &hi, &align)` | parsea `MEM_EXTENDED_PARAMETER` (tipo inválido/duplicado → `INVALID_PARAMETER`; `AttributeFlags` no modeladas → `NOT_SUPPORTED`) |
| `static uint32_t nt_map_view_impl(ctx, args, out, lo, hi)` | el mapeo compartido por `NtMapViewOfSection`/`Ex` |
| `static uint32_t nt_unmap_view(ctx, args, out)` | `dave_vm_view_at` (contiene, no empieza) + `dave_vm_free` |

## Formal

Ver [[11 Formal/VAD|VAD]] (el `dave_vm_alloc_in` con ventana) y [[11 Formal/Mapper|Mapper]] (el `sec_map` de la vista).

Ver [[vm-vad]], [[mapper]], [[vmem]], [[nt-dispatch]].

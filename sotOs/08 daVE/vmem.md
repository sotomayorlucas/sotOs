---
tipo: componente
area: dave
tags: [componente, dave, syscall]
estado: completo
---

# vmem · syscalls de memoria virtual

**`dave/nt/vmem.c`** implementa las `Nt*` de memoria virtual sobre el modelo VAD ([[vm-vad]]) y el mapper ([[mapper]]).

## Qué implementa

| Syscall | Handler | Nota |
|---|---|---|
| `NtAllocateVirtualMemory` | `nt_alloc_vm` → `alloc_vm_in` | sin placeholders ni `AT_ROUND_TO_PAGE` (son de la variante Ex) |
| `NtAllocateVirtualMemoryEx` | `nt_alloc_vm_ex` | placeholders + ventana (`lo`/`hi`/`align`) |
| `NtFreeVirtualMemory` | `nt_free_vm` | release/decommit/preserve/coalesce |
| `NtProtectVirtualMemory` | `nt_protect_vm` | W→X se cuenta |
| `NtQueryVirtualMemory` | `nt_query_vm` | MemoryBasicInformation + region/image/mapped-filename |
| `NtReadVirtualMemory` / `NtWriteVirtualMemory` | `rw_vm` | inyección clásica sobre proceso ajeno |
| `NtLock/UnlockVirtualMemory` | `nt_lock_vm`/`nt_unlock_vm` | |
| `NtGet/ResetWriteWatch` | `nt_get_write_watch`/`nt_reset_write_watch` | |
| `NtFlushInstructionCache` | `nt_flush_icache` | éxito (x86-64 coherente) |

## El chequeo de proceso (`who`)

```c
int dave_nt_process_self(dave_io_ctx_t *c, uint64_t h);
/* 1 = yo, 2 = hijo, 0 = ajeno, -1 = inválido */
```

> [!important] El handle 0 es inválido, no «yo»
> `NtFreeVirtualMemory(NULL, …)` → `INVALID_HANDLE`, no `NOT_IMPLEMENTED` (hallazgo O15). «Ajeno» es un handle válido de OTRO proceso — otra cosa, y se cuenta (`n_cross_process++`).

El **hijo** (`who == 2`) tiene su memoria en un **buffer propio**, no en el vspace: `dave_nt_vm_of(c, who)` / `dave_nt_mem_of(c, who)` seleccionan el VAD/memoria correctos.

## `alloc_vm_in` — el reintento del respaldo

```c
static uint32_t alloc_vm_in(void *ctx, const uint64_t *args, uint64_t *out,
                            uint64_t win_lo, uint64_t win_hi, uint64_t win_align);
```

> **El modelo y el vspace no saben lo mismo.** El modelo dice que un rango está libre; el vspace real puede tener ahí su propia contabilidad. Cuando el respaldo se niega (`c->vmback.commit` falla), la región **NO** se devuelve al modelo — desde el punto de vista del proceso ese espacio ESTÁ ocupado — y se reintenta más arriba (hasta 8 veces). Con base fija no hay dónde reintentar y el fallo es el fallo (`INSUFFICIENT_RESOURCES`).

El `win_lo`/`win_hi`/`win_align` viaja **aparte** de `args`: no es argumento de `NtAllocateVirtualMemory` (es de la variante Ex), y meterlo en un `args` inventado daría a la versión vieja un parámetro que no tiene.

## `nt_free_vm` — el redondeo asimétrico

- `dave_vm_free` devuelve en `base`/`size` el rango **realmente liberado** (redondeado), no el que pidió el cliente.
- El redondeo es **asimétrico**: la base BAJA a página y el tamaño SUBE. `base+0x1001` con `size=0xfff` → `base+0x1000` de `0x1000` (`virtual.c:2236`).
- Si no entra, **no se toca nada**: `base+0x1001` con `0xffff` sube a `0x10000`, se pasa de la reserva → `UNABLE_TO_FREE_VM` dejando los argumentos como estaban (`virtual.c:2227-2228`).

Luego el respaldo: `c->vmback.decommit(pg0, pgn)` — y si no se desmapea, el cspace se agota (un cap por frame, 8192) con el sintoma lejísimo del sitio: «cspace exhausted» dentro de vspace.c.

## `rw_vm` — la inyección

`NtReadVirtualMemory`/`NtWriteVirtualMemory` sobre otro proceso es **la inyección clásica**. La memoria remota (del hijo) es `dave_nt_mem_of(c, who)`; el buffer del llamador es siempre `c->mem`. Lo **transferido** de verdad se escribe (`PARTIAL_COPY` si se corta a la mitad).

## `nt_query_vm` — las clases

- `MemoryBasicInformation` → `dave_vm_query` (el grueso).
- `MemoryRegionInformation` / `MemoryImageInformation` / `MemoryMappedFilenameInformation` → helpers propios.
- Cualquier otra clase → `NOT_IMPLEMENTED` (se dice, no se calla).

## El patrón de error

> Modelo y respaldo cuentan cosas distintas. Cada error de respaldo se **deshace** en el modelo (`dave_vm_free` sobre lo que se acababa de marcar), para que el programa no se quede con regiones que no tienen páginas detrás.

## API (handlers)

| Syscall | Handler | Comportamiento |
|---|---|---|
| `NtAllocateVirtualMemory` | `nt_alloc_vm` → `alloc_vm_in` | sin placeholders ni `AT_ROUND_TO_PAGE` |
| `NtAllocateVirtualMemoryEx` | `nt_alloc_vm_ex` | placeholders + ventana (`win_lo`/`win_hi`/`win_align`) |
| `NtFreeVirtualMemory` | `nt_free_vm` | release/decommit/preserve/coalesce + redondeo asimétrico |
| `NtProtectVirtualMemory` | `nt_protect_vm` | cuenta W→X (`n_wx_transition`) |
| `NtQueryVirtualMemory` | `nt_query_vm` | MemoryBasicInformation + region/image/mapped-filename |
| `NtRead/WriteVirtualMemory` | `rw_vm` | memoria remota (`who==2`) vs. buffer del llamador |
| `NtGet/ResetWriteWatch` | `nt_get_write_watch`/`nt_reset_write_watch` | MEM_WRITE_WATCH |
| `NtFlushInstructionCache` | `nt_flush_icache` | éxito (x86-64 coherente) |

## Formal

Ver [[11 Formal/VAD|VAD]] para las triplas de `dave_vm_alloc_in`/`dave_vm_free` y el invariante `I_vad`.

Ver [[vm-vad]], [[mapper]], [[nt-dispatch]], [[section]].

---
tipo: componente
area: lucas
tags: [componente, lucas, handler]
estado: completo
---

# handlers_mem · memoria virtual

**`handlers_mem.c`** gestiona el heap y los mappings del cliente Linux emulado.

## Qué implementa

`brk`, `mmap` (MAP_ANONYMOUS | MAP_PRIVATE), `mmap2`, `munmap`, `mprotect`, `mremap`.

## Responsabilidades

- **Guard pages** + **jitter de ASLR**.
- **`RLIMIT_DATA`** — límite de datos del proceso.
- **Presupuesto de frames por arena** — evita que un guest agote el arena (cada frame se lleva un cslot de los 8192).
- **Regiones perezosas** (`lazy_regions`) — mmap file-backed que pincha el handle del backend y libera solo si ningún fd lo referencia (el `ld.so` cierra el fd apenas mapea).

## Conceptos

```c
uint64_t lucas_sys_brk(lucas_state_t *st, uint64_t brk);
uint64_t lucas_sys_mmap(lucas_state_t *st, uint64_t addr, uint64_t len, int prot, int flags, ...);
```

`LUCAS_BRK_BASE` — la base del heap del proceso.

## El porqué de las regiones perezosas

> Un `execve` no destruye nada, reusa la ranura. Cada binario dinámico dejaba un handle fijado POR BIBLIOTECA, y a los cuarenta comandos el pool global se acababa: `EMFILE`. Se libera la región solo si NINGÚN fd abierto tiene su handle.

## API (handlers)

| Firma | Contrato |
|---|---|
| `uint64_t lucas_sys_brk(st, brk)` | extiende/encoge el heap (base `LUCAS_BRK_BASE`) |
| `uint64_t lucas_sys_mmap(st, addr, len, prot, flags, ...)` | MAP_ANONYMOUS\|MAP_PRIVATE + guard pages + ASLR |
| `uint64_t lucas_sys_munmap(st, addr, len)` / `lucas_sys_mprotect` / `lucas_sys_mremap` | gestión de mappings |

## Formal

Las regiones perezosas (`lazy_regions`) pinchan el handle del backend y se liberan solo si ningún fd lo referencia — ver la nota [[LucAs]].

Ver [[LucAs]], [[elf_loader]], [[03 Nucleo/orch|arena]].

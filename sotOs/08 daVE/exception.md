---
tipo: componente
area: dave
tags: [componente, dave, syscall]
estado: completo
---

# exception · excepciones

**`dave/nt/except.c`** implementa el manejo de excepciones NT, los **vectored handlers** y las **APCs**.

## Qué implementa

- **`RtlAddVectoredExceptionHandler` / `RtlRemoveVectoredExceptionHandler`** — la lista de handlers vectored (Hito 5).
- **El despacho de excepciones** — un fault se traduce a una excepción NT (`EXCEPTION_BREAKPOINT` `0x80000003` para un `int3`), se recorre la lista de handlers, y si ninguno la maneja vuelve al programa (o lo mata si no hay handler).
- **`dave_apc_queue`** — encolar una APC (la tercera pata de la inyección).

## El porqué (el anti-debug más viejo)

> Un `int3` suelto es el anti-debug más viejo: sin depurador la excepción vuelve al programa, con depurador se la queda él. Un sandbox que mata al proceso en el primer fault produce el **MISMO resultado** que un depurador — o sea que sin esto, daVE es indistinguible de lo que la muestra está buscando.

El gate lo verifica: `daVE/seh: sobrevivi a mi propio int3`.

## Las APCs

```c
typedef struct {
    uint64_t tid;          /* a qué hilo · 0 = ranura libre */
    uint64_t routine;
    uint64_t arg1, arg2, arg3;
} dave_apc_t;
```

> Un APC no corre cuando se encola: corre cuando el hilo entra en una espera **ALERTABLE** (o llama `NtTestAlert`). Esa distinción es el mecanismo entero — el atacante encola y espera a que la víctima se duerma. `QueueUserAPC` sobre un hilo ajeno es el clásico, junto a `CreateRemoteThread` y el mapeo de secciones.

## Los vectored handlers

`RtlAddVectoredExceptionHandler` registra un handler en una lista global; `KiUserExceptionDispatcher` la recorre. Es lo que un anti-análisis usa para su propio SEH.

## API

| Firma | Contrato |
|---|---|
| `static uint32_t nt_add_vectored_exception_handler(ctx, args, out)` | registra un handler vectored |
| `int dave_apc_queue(...)` | encola una APC (corre en espera alertable) |

## Formal

El dispatch de excepción recorre la lista vectored; un `int3` sin depurador vuelve al programa (si no, el sandbox es indistinguible de un depurador).

Ver [[thread]], [[sync]], [[daVE]], [[01 Introduccion/Milestones (Hitos)|Hito 5]].

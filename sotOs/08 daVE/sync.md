---
tipo: componente
area: dave
tags: [componente, dave, syscall]
estado: completo
---

# sync · sincronización

**`dave/nt/sync.c`** implementa los objetos sincronizables NT (Hito 2) y los waits, sobre el store de [[object + om]].

## Qué implementa

| Syscall | Nota |
|---|---|
| `NtCreateEvent` / `NtOpenEvent` | `manual_reset` + `signaled` inicial |
| `NtCreateMutant` / `NtOpenMutant` | con nombre → «¿ya estoy corriendo?» |
| `NtCreateSemaphore` / `NtOpenSemaphore` | `count` + `limit` |
| `NtCreateTimer` / `NtOpenTimer` | `NtSetTimer` (stub) |
| `NtSetEvent` / `NtResetEvent` / `NtPulseEvent` | |
| `NtWaitForSingleObject` / `NtWaitForMultipleObjects` | `dave_wait_check` + `dave_wait_acquire` |
| `NtSignalAndWaitForSingleObject` | stub |
| `NtReleaseMutant` / `NtReleaseSemaphore` | |
| `NtQueryEvent/Mutant/Semaphore/Timer` | |
| `NtDelayExecution` | dormir es de las evasiones más viejas |

## El wait de dos fases

```c
int  dave_wait_check  (dave_nt_obj_t *const *objs, int n, int wait_all, uint64_t tid, int *out_index, int *out_abandoned);
void dave_wait_acquire(dave_nt_objstore_t *s, dave_nt_obj_t *const *objs, int n, int wait_all, uint64_t tid, int index);
uint32_t dave_wait_status(int index, int abandoned);
```

- `check` responde «¿se puede satisfacer?» **sin tocar nada**; `acquire` aplica los efectos **solo** si check dijo sí.
- `out_index` recibe el índice que satisfizo (`WaitAny`) o 0 (`WaitAll`); `out_abandoned` queda en 1 si alguno era un mutant abandonado.
- `dave_wait_status` traduce a `STATUS_WAIT_0` / `STATUS_ABANDONED_WAIT_0` (+ índice).

## Los NTSTATUS de esta capa

```c
#define DAVE_STATUS_WAIT_0             0x00000000u
#define DAVE_STATUS_ABANDONED_WAIT_0   0x00000080u
#define DAVE_STATUS_TIMEOUT            0x00000102u
#define DAVE_STATUS_MUTANT_NOT_OWNED   0xC0000046u
#define DAVE_STATUS_SEMAPHORE_LIMIT_EXCEEDED 0xC0000047u
```

## Los mutants abandonados

`dave_objs_abandon_by_tid(s, tid)` — cuando un hilo muere, todos los mutants que tenía quedan `ABANDONED`. Sin esto, un mutex tomado por un hilo muerto bloquea al proceso para siempre — «el sandbox no la deja correr».

## El mutex con nombre = ransomware commodity

> El mutex con nombre es **EL** patrón del ransomware commodity —«¿ya estoy corriendo en esta máquina?»—. El store es de la MÁQUINA a propósito: un evento/mutex CON NOMBRE existe para todos, y que una segunda caja vea el que dejó la primera es justo lo que hace observable a un ransomware.

## Keyed events (la cita)

Un evento con clave es una **cita** entre dos hilos que llegan con la misma clave por lados opuestos — el mecanismo debajo de las secciones críticas de Windows con contención. `dave_ke_park` / `dave_ke_match` / `dave_ke_take` / `dave_ke_drop` (ver [[object + om]]).

## Conceptos

- **Un mutex con nombre existe PARA LA MÁQUINA** — la muestra que lo abre sabe si ya corre otra copia.
- **Waits alertables** sin APC que entregar → `n_alertable_ignored` (se cuenta, no se calla).
- **`n_poll_miss`** — waits con timeout 0 sin satisfacer: distingue un programa que sondea de uno que espera (sondear en bucle es evasión por temporización).
- **`NtDelayExecution`** — dormir es una de las evasiones más viejas; si era un stub, la suite moría a un cuarto de camino.

## API

| Firma | Contrato |
|---|---|
| `uint32_t dave_event_set(o, &prev)` / `dave_event_reset(o, &prev)` | señaliza/limpia; devuelve el estado ANTERIOR en `*prev` |
| `uint32_t dave_event_pulse(o, &prev)` | señala, libera a los que esperan, vuelve a no-señalado |
| `uint32_t dave_semaphore_release(o, n, &prev)` | suma `n`; pasarse del límite → `SEMAPHORE_LIMIT_EXCEEDED` (no suma nada) |
| `uint32_t dave_mutant_release(o, tid, &prev)` | solo el dueño suelta; decrementa recursión, libera en 0 |
| `int dave_wait_check(objs, n, wait_all, tid, &idx, &ab)` | puro: ¿satisfacible? |
| `void dave_wait_acquire(s, objs, n, wait_all, tid, idx)` | aplica (solo si check==1) |
| `int dave_objs_abandon_by_tid(s, tid)` | marca ABANDONADOS los mutants del hilo muerto |

## Formal

Ver [[11 Formal/Wait|Wait]] para la atomicidad de `WaitAll` y el invariante anti-duplicación.

Ver [[object + om]], [[thread]], [[exception]], [[nt-dispatch]].

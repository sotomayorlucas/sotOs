---
tipo: componente
area: dave
tags: [componente, dave, syscall]
estado: completo
---

# thread · hilos

**`dave/nt/thread.c`** implementa los hilos NT y la **atribución de código a módulo** (la señal de inyección).

## Qué implementa

`NtCreateThreadEx`, `NtOpenThread`, `NtTerminateThread`, `NtQueryInformationThread`, `NtSetInformationThread`, `NtGetContextThread` (stub), `NtResumeThread`, `NtSuspendThread`.

## El modelo de hilo (ver [[object + om]] para el struct completo)

Cada hilo es un objeto esperable — señalado cuando **terminó** — con:

- `thr_owner_proc_id` — el id de **OBJETO** del proceso (no el pid del TEB).
- `thr_stack` (base de la reserva), `thr_stack_top` (el tope, crece hacia ABAJO), `thr_stack_limit` (fondo comprometido = StackLimit del TEB), `thr_guard` (página de guardia).
- `thr_is_main` — el hilo principal no lo crea daVE: su TCB y su pila son los de la caja. Pedir al respaldo que lo pare es tocar un TCB que no conoce.
- `thr_suspend` — cuenta de suspensión (0 = corriendo).
- `thr_ioc_assoc` — el puerto de completado de ESTE hilo.

## La señal de inyección

> Un hilo cuyo `entry` cae **fuera de todo módulo mapeado** no ejecuta código de nadie: ejecuta código que alguien escribió ahí. `n_thread_outside_module` es la firma de `CreateRemoteThread`/mapeo de secciones.

`thr_start` (dónde arrancó) se guarda precisamente porque es el dato con el que se ve esa inyección.

## El stack

El stack se aloca vía `dave_vm_alloc` con los defaults de `SizeOfStackReserve`/`SizeOfStackCommit` del PE (`image_stack_reserve`/`image_stack_commit`). `dave_thr_start` (el respaldo) pone el TCB a correr.

## El TID avanza de `DAVE_NT_ID_STRIDE` en `DAVE_NT_ID_STRIDE`

> `NtOpenThread` redondea hacia abajo el id que recibe; tids consecutivos dejarían tres de cada cuatro hilos inalcanzables.

## Los hilos no sobreviven a su caja

Sin `thr_owner_proc_id`, los hilos sobrevivían a su caja y hacían **pasar** tres aserciones de `NtOpenThread` en el binario siguiente (un falso verde — peor que un rojo).

## API

| Firma | Contrato |
|---|---|
| `static uint32_t nt_create_thread_ex(ctx, args, out)` | aloca stack (`dave_vm_alloc` con defaults del PE) + TCB |
| `static uint32_t nt_open_thread(ctx, args, out)` | `NtOpenThread` redondea hacia abajo el id → tids con `DAVE_NT_ID_STRIDE` |
| `static uint32_t nt_terminate_thread(ctx, args, out)` | suspende el TCB (no toca el principal) |
| `int dave_thr_start(...)` | el respaldo: pone el TCB a correr |

## Formal

El hilo es un objeto esperable (señalado cuando terminó); su ciclo de vida interactúa con [[11 Formal/Wait|Wait]] (mutants abandonados al morir).

Ver [[sync]], [[object + om]], [[proc]], [[nt-dispatch]].

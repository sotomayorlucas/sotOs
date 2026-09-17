# TLC verification status

## STO.tla v2 (OCC core)

**Status: ✓ verified**

- Config: `Clients={c1,c2}, Objects={o1,o2}, MaxTx=3`
- Result: 5,438,083 states generated · 935,137 distinct states · depth 19 · 12s
- Invariants checked: `TypeOK`, `OnlyOwnerMutates`, `NoLostUpdate`
- No violations.

## STO.tla v3 (OCC + cap_ext)

**Status: partial · time-bounded exploration without violations**

- Attempted configs:
  | Config | Distinct states | Result |
  |---|---|---|
  | `MaxTx=2, MaxCaps=3, Objects={o1,o2}` | 54M+ (killed at 11min, queue still growing) | no violations seen |
  | `MaxTx=2, MaxCaps=2, Objects={o1,o2}` (with `InvocationsBounded` ≤ 5) | running >30min, killed | no violations seen |
  | `MaxTx=2, MaxCaps=2, Objects={o1}` (with `InvocationsBounded` ≤ 5) | running, killed | no violations seen |

- Invariants checked: above 3 plus `NoEffectsFromAborted`, `CommitOnlyVisibility`
- Constraint `InvocationsBounded == Len(invocations) <= 5` added because the `invocations` sequence grows unbounded with each `Invoke`/`InvokeFails`, producing an infinite state space.

## Honest caveat

TLC against v3 on this host machine does not terminate in reasonable wall time for any non-trivial configuration. The state space explosion comes from:

1. The `invocations` sequence is monotonically growing; every `Invoke` produces a new distinct state via `Append`.
2. `tx_phase` snapshots in each invocation entry add per-element variance.
3. Even bounded by `InvocationsBounded`, the interleavings of `Begin`/`Wrap`/`Invoke`/`Commit`/`Rollback` across 2 clients × 2 caps × 2 objects produce a deep state graph.

## What we can claim

- **v2 fully model-checked** at meaningful scale (1M distinct states).
- **v3 partially explored** at smaller scales without invariant violations.
- The early-development bug in the original `NoEffectsFromAborted` formulation (without `tx_phase` snapshot) was caught by TLC in **5 states**, demonstrating the spec is debuggable even at this scale.

## What we cannot claim

- **v3 is not exhaustively verified** under MaxTx=2/MaxCaps=2/Objects=2. The paper §7.1 should report this as "TLC explored N states without violations under bounded configurations" and not as "spec proven safe by TLC".

## Path forward

Options for closing this gap:

1. **TLA+ Proof System (TLAPS):** deductive proofs of the invariants, no model checking. Lifts the configuration limit. Effort: substantial.
2. **Refactor spec to bound `invocations`:** e.g. use a fixed-size circular buffer instead of an unbounded `Seq`. Loses some generality but makes TLC tractable.
3. **Simulation mode (`-simulate`):** random sampling instead of exhaustive. Faster but not a proof; useful for confidence-building.
4. **Better hardware:** TLC scales reasonably with cores + memory; a 64-core machine with 64 GB heap likely handles MaxCaps=3 in minutes.

The Isabelle/HOL path (prompt #5 / deepen-4) bypasses this entirely by doing deductive proofs.

---

## CSpaceLifecycle.tla (Teorema 1 · ciclo de vida de reply caps)

**Estado: ✓ verificado para 1a–1d · ✗ contraejemplo abierto en 1e–1f**

Modela los cslots de reply dentro de UNA sotBox: quién los pide a `vka`, quién
los nombra y quién los libera. Cada acción transcribe un sitio del C y lo cita
con archivo:línea; si el C cambia y el modelo no, el modelo miente.

### Configuraciones

| Config | Estados distintos | Profundidad | Tiempo | Resultado |
|---|---|---|---|---|
| `NThreads=2, NVkaSlots=3` | 3.507 | 13 | <1 s | exhaustivo · sin violaciones |
| `NThreads=3, NVkaSlots=4` | 230.771 | 16 | 2 s | exhaustivo · sin violaciones |

Ambas cierran la cola (`0 states left on queue`), así que son verificación
completa del espacio acotado, no exploración interrumpida — a diferencia de
STO.tla v3 más arriba, que nunca terminó.

### Lo que se verifica

- `NoFault` — no se invoca una cap muerta ni nula, no hay doble free de cslot,
  no hay `SaveCaller` sobre un slot ocupado.
- `NoDanglingOwner` — mientras la caja vive, ningún dueño nombra un slot que el
  asignador ya recuperó.
- `StateNamesItsOwnCap` — el campo compartido nombra la cap del park que
  `state` declara.
- `NoUnintendedAlias` — ningún cslot tiene dos dueños, salvo el único caso que
  el C permite a propósito (caja de un hilo).

### Lo que NO se cumple · `just verify-cspace-defects`

Dos contraejemplos, misma causa, **ambos reales**:

- **`ParkedThreadIsWakeable`** (4 estados) · `Clone → ConsolePark → FutexWait`.
  El hilo 1 parkea en `read(fd0)`. El hilo 2 hace `FUTEX_WAIT` y
  `handlers_python.c:147` pisa `state` sin condición. `lucas_console_resume_parked`
  está guardado por `st->state != SOTBOX_STATE_WAITING_FOR_CONSOLE`: el lector de
  stdin no despierta nunca más.
- **`NoOrphanSlot`** (4 estados) · `Clone → IomuxPark → ConsolePark`.
  El park de `poll()` publica su cslot en `waiting_reply_cap`; el park de consola
  lo pisa sin liberarlo. El cslot queda huérfano — fuga hacia `cspace exhausted`
  y un hilo que nadie despierta.

Causa única: `state` y `waiting_reply_cap` son **un campo por sotBox**, pero el
hecho que registran es **por hilo**. `state.h:518-528` ya documenta este mismo
bug para pipes (el deadlock de tar/dpkg) y le dio a pipe campos propios
(`pipe_reply_cap`, `pipe_wait_kind`). Ese arreglo cubrió **uno de cinco**
primitivos: consola, poll/select/epoll, accept y wait4 siguen compartiendo los
campos. El modelo lo encontró sin conocer ese historial.

### Lo que este modelo NO demuestra

`NoFault` se cumple exhaustivamente, así que **el modelo no reproduce la
invocación de cap inválida del caso 537** de la suite gVisor. Eso no la
explica: la descarta de este subsistema. El ciclo de vida de reply caps, tal
como está transcrito acá, no puede producirla — hay que buscarla en otro lado.
Es un resultado negativo, y vale como resultado.

### Espejo ejecutable

`include/orch/cap_invariants.h` + `src/orch/cap_invariants.c` bajan `SendFault`
y `NoOrphanSlot` a chequeos en `orch`, cada uno pegado al `seL4_Send` o a la
escritura que vigila. Reportan y siguen en vez de abortar: un `assert` en el
root server se lleva puesto al supervisor, que es el incidente ya registrado en
`src/test/gvisor-syscalls/SKIP`. El gate exige `sotos_cap_violations() == 0`.

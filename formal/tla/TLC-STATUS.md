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

## STOData.tla (Phase 6: staged contents, all-or-nothing install, UNDO)

**Status: ✓ verified in its bounds** (`tools/sto-data-gate.sh`, ~33 s with the unit test and the mutants)

- Config: `Objects={o1,o2}, Values={1,2}, MaxTx=3, MaxSeq=4, UseCAS=TRUE, RestoreVersion=TRUE`
- Result: 2,763,877 distinct states, exhaustive within those bounds. No violations.
- Invariants checked: `TypeOK`, `StoreEqualsReplay`, `SeqStrictlyIncreasing`, `UndoRestores`, `UndoAtMostOnce`, `NoLostUpdate`.
- **The invariants have teeth.** With the compare-and-swap on versions removed (`STOData-nocas.cfg`, `UseCAS=FALSE`) or with undo not restoring the previous version
  (`STOData-keepver.cfg`, `RestoreVersion=FALSE`) TLC finds a violation of `UndoRestores`; the gate fails if it does not. The second one is the bug that was caught in review: with
  version-CAS and no version restore, undoing in order failed.
- What this is NOT: a proof that `src/sto/registry.c` implements the model. That is covered by `src/test/sto_unit` (ASan+UBSan, a random run against a separately written
  reference model, 2,092,869 checks) and by 9 mutants of `registry.c` that must each fail it. The model is small (2 objects, 2 values, 3 transactions): it argues the DESIGN of undo, not the C.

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

**Estado: ✓ verificado, 1a–1f, y con prueba de que los invariantes tienen filo**

Modela los cslots de reply dentro de UNA sotBox: quién los pide a `vka`, quién
los nombra y quién los libera. Cada acción transcribe un sitio del C y lo cita
con archivo:línea; si el C cambia y el modelo no, el modelo miente.

### Configuraciones

| Config | `WakeGuardIsPerThread` | Estados distintos | Profundidad | Resultado |
|---|---|---|---|---|
| `CSpaceLifecycle.cfg` (2 hilos, 3 cslots) | TRUE | 1.266 | 7 | exhaustivo · sin violaciones |
| `CSpaceLifecycle3.cfg` (3 hilos, 4 cslots) | TRUE | 81.644 | 9 | exhaustivo · sin violaciones |
| `CSpaceLifecycle-regression.cfg` | FALSE | — | 4 | **viola `ParkedThreadIsWakeable`** (a propósito) |

Las dos primeras cierran la cola (`0 states left on queue`), así que son
verificación completa del espacio acotado, no exploración interrumpida — a
diferencia de STO.tla v3 más arriba, que nunca terminó.

### Los seis invariantes

- `NoFault` — no se invoca una cap muerta ni nula, no hay doble free de cslot,
  no hay `SaveCaller` sobre un slot ocupado.
- `NoDanglingOwner` — mientras la caja vive, ningún dueño nombra un slot que el
  asignador ya recuperó.
- `ParkOwnershipIsTyped` — toda entrada de park es dueña de un cslot de `vka`.
  Una sola disciplina de propiedad; ver abajo por qué eso es un resultado.
- `NoUnintendedAlias` — dos entradas de park nunca nombran el mismo cslot.
- `ParkedThreadIsWakeable` — todo hilo parkeado conserva el dueño que lo va a
  despertar, **y la guarda de ese camino está habilitada**.
- `NoOrphanSlot` — todo cslot en `alloc` sigue teniendo dueño.

### Por qué hay un interruptor: `WakeGuardIsPerThread`

Un invariante vacío también se verifica. Escribir uno sin filo *después* de
arreglar el bug es fácil y no se nota, así que "TLC no encontró violaciones" no
prueba nada por sí solo.

`WakeGuardIsPerThread = FALSE` reconstruye el mecanismo anterior dentro del
mismo modelo: la guarda de despertar vuelve a ser `boxState` y la cap vuelve a
salir de `waiting_reply_cap`. Con eso, TLC tiene que reencontrar los
contraejemplos — y los reencuentra:

- `ParkedThreadIsWakeable` · `Clone → ConsolePark → FutexWait` (4 estados)
- `NoOrphanSlot` · `Clone → ConsolePark → ConsolePark` (4 estados)

`just verify-cspace-regression` falla si NO hay violación. Si algún día deja de
detectarla, los invariantes perdieron filo y no hay que creerle al gate verde
hasta arreglarlos.

### Historia · lo que el modelo encontró, en orden

**v1** modelaba el C tal como estaba: `state` y `waiting_reply_cap`, un campo
por sotBox cada uno, como guarda y fuente de la cap de *todos* los caminos de
despertar. Los cuatro invariantes de caps se cumplían; los dos de vivacidad
dieron contraejemplos de cuatro estados, ambos reales:

- El hilo 1 parkea en `read(fd0)`; el hilo 2 hace `FUTEX_WAIT` y
  `handlers_python.c:147` pisa `state` sin condición. `lucas_console_resume_parked`
  está guardado por `st->state != SOTBOX_STATE_WAITING_FOR_CONSOLE`: el lector de
  stdin no despierta nunca más.
- El park de `poll()` publica su cslot en `waiting_reply_cap` y el park de
  consola lo pisa sin liberarlo. El cslot queda huérfano.

Causa única: **un park es un hecho por hilo, guardado en un campo por caja.**
`state.h:518-528` ya documentaba ese mismo bug para pipes — el deadlock de
tar/dpkg — y le había dado a pipe campos propios. Ese arreglo cubrió uno de
cinco primitivos.

**El arreglo** es `src/lucas/parks.c` + `parks[]` en `state.h`: un registro por
hilo con quién parkeó, en qué, con qué cap se lo despierta y si esa cap hay que
liberarla. Los cinco primitivos migraron.

**v2** modeló el arreglo — y encontró un tercer defecto que el arreglo no
cubría: `console_reply_cslot` era **un** slot permanente por caja, así que dos
hilos parkeados en la consola hacían `SaveCaller` sobre el mismo slot y el
segundo destruía la reply cap del primero. El comentario del C decía *"only one
console read is ever outstanding"*; esa era la suposición falsa.

Su otra mitad —*"a fresh cslot per read would exhaust the 768-slot arena
\[because\] the arena vka's cspace_free is a no-op"*— también había caducado:
`arena_cspace_free` (`src/orch/arena.c:44`) borra la cap y devuelve el offset a
una free-list LIFO. El propio `arena.c` dice que el no-op era la implementación
vieja. Así que la consola pasó a pedir un cslot por park, igual que
poll/select, y la mezcla de dos disciplinas de propiedad desapareció.

### Lo que este modelo NO demuestra

`NoFault` se cumple exhaustivamente, así que **el modelo no reproduce la
invocación de cap inválida del caso 537** de la suite gVisor. Eso no la
explica: la descarta de este subsistema. Es un resultado negativo, y vale como
resultado — ocho hipótesis anteriores sobre ese bug salieron de leer código y
las ocho fueron erróneas.

### Espejo ejecutable

`include/orch/cap_invariants.h` + `src/orch/cap_invariants.c` bajan `SendFault`
y `NoOrphanSlot` a chequeos en `orch`, cada uno pegado al `sot_Send` o a la
escritura que vigila. Reportan y siguen en vez de abortar: un `assert` en el
root server se lleva puesto al supervisor, que es el incidente ya registrado en
`src/test/gvisor-syscalls/SKIP`. El gate exige `sotos_cap_violations() == 0`.

Los contadores de actividad (`alloc`/`release`/`check`) no son decoración: la
primera corrida reportó 26 violaciones y las 26 eran cobertura incompleta —
tres de siete caminos de park instrumentados. Sin ellos, "cero violaciones" es
indistinguible de "el instrumento nunca corrió".

---

## ThreadFacts.tla (la familia, no un subsistema)

**Estado: ✓ verificado · y falla en 3 estados con el patrón roto**

| Config | `FactIsPerAgent` | Estados distintos | Resultado |
|---|---|---|---|
| `ThreadFacts.cfg` | TRUE | 33 | exhaustivo · sin violaciones |
| `ThreadFacts-defect.cfg` | FALSE | — | **viola `WaiterStaysAttendable`** en 3 estados |

`CSpaceLifecycle.tla` modela un subsistema. Este modela el **patrón**, y existe
por una razón medible: el patrón apareció cinco veces en un día, y solo las dos
primeras las encontró un model checker.

| campo | el hecho es de | lo encontró | costo |
|---|---|---|---|
| `state` + `waiting_reply_cap` | cada hilo | TLC | 4 estados, <1 s |
| `console_reply_cslot` | cada lector | TLC | 4 estados, <1 s |
| `signal_mask` | cada hilo | un contador del serial | 2 corridas de ~50 min |
| clave de `fasync` | cada archivo | 3 tests de gVisor | 2 corridas de ~50 min |
| `exited` | **dos cosas distintas** | un `printf` en la guarda | 1 corrida + 3 sondas |

Las tres últimas son la misma forma que las dos primeras. Si el modelo hubiera
hablado del patrón en vez de un subsistema, habrían salido de una corrida de dos
segundos. Eso es lo que este archivo intenta arreglar para la sexta vez.

El contraejemplo con `FactIsPerAgent = FALSE` es `Register, Register`: el agente
1 registra su hecho, el agente 2 registra y pisa el campo compartido, y ya nadie
puede encontrar al 1. No importa si "el hecho" es un estado de park, una máscara
de señales, un cslot de reply, una clave de tabla o un flag de exit — es la misma
traza.

### Cómo usarlo para un subsistema nuevo

No hay que reescribir el modelo: hay que preguntarse si el campo que se está por
agregar guarda un hecho que en Linux vive en `task_struct` (por hilo) o en
`signal_struct` (por proceso), y si la guarda que lo lee pertenece al mismo
nivel. Si las respuestas no coinciden, el contraejemplo de arriba ya está
esperando.

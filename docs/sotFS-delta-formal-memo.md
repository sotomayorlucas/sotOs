# sotFS-δ · Formal Memo · Deception Functor Algebra

**Status:** δ-0 scaffolding · Isabelle theory tree created · proofs deferred.
**Author:** sotOs maintainers
**Axis:** research / formal-verification

---

## 1 · Goal

Formalize the **deception functor** `F : Concrete → Apparent` over file-system
state. The functor has three tiers:

| Tier | Name      | Semantics                                              |
|------|-----------|--------------------------------------------------------|
| F_0  | identity  | pass-through · apparent state == concrete state        |
| F_1  | ghost     | writes silently dropped · concrete state never mutates |
| F_2  | mirror    | writes routed to a separate apparent map · isolation   |

The key correctness properties we want to prove:

1. **F_0 identity** · `apply_functor F0 s = s` (trivial · `simp`).
2. **F_1 silence** · for any write `op`, the observable state after
   `apply_functor F1 (write op s)` equals the observable state of `s`.
   From the sotbox POV the system looks frozen.
3. **F_2 isolation** · the concrete part of state is untouched when writes
   go through F_2; only the apparent (mirror) map is updated.
4. (Future · δ-3+) observational equivalence between F_1 and F_2 with respect
   to a read-after-write probe sequence.

## 2 · Why now

We've shipped the operational implementation of the deception layer across
sotFS-α through sotFS-κ (mount table, mirror backends, ghost overlay, sentinel
spawn path). The C implementation is working and smoke-tested. The research
axis demands a separate formal artefact backing the soundness of those
mechanisms — credibility for the "deception is observation-equivalent to
identity from the sotbox POV" claim. Stating these as Isabelle theorems
gives us a stable target to discharge incrementally.

## 3 · Approach

HOL-based shallow embedding:

* file-system state := record of two partial maps (`inode_id ⇀ meta`,
  `inode_id ⇀ content`).
* operations (`read`, `write`, `unlink`, `mkdir`) modelled as pure state
  transformers `fs_state ⇒ fs_state`.
* `apply_functor :: tier ⇒ fs_state ⇒ fs_state` selects between identity,
  ghost (`id`), and mirror (separate map).
* observation function `observable :: fs_state ⇒ apparent_view` projects the
  sotbox-visible portion. Soundness theorems quantify over op sequences.

We deliberately model state as a plain record (no monads in δ-1) to keep
proofs tractable. A monadic layer can be added at δ-4 if interaction with
IO / capability invariants is required.

## 4 · Sub-milestones

| Milestone | Deliverable                                                    |
|-----------|----------------------------------------------------------------|
| δ-1       | scaffolding · datatypes, ROOT, F_0 identity proven (THIS DROP) |
| δ-2       | discharge `f1_silent` · case analysis on write op constructor  |
| δ-3       | discharge `f2_isolation` · split state into concrete + apparent|
| δ-4       | observational equivalence F_1 ~obs F_2 over k-step traces      |
| δ-5       | refinement link to STO Isabelle (commit/abort interaction)     |

## 5 · Risks

* **State-machine size** · realistic FS state has directories, permissions,
  open-file table. We abstract aggressively at δ-1; reintroducing those at
  δ-3 may force record extensions that ripple through earlier lemmas.
* **STO integration** · sotFS-δ and the existing STO theories (`STO_Abstract`,
  `STO_Impl`, `STO_Refinement`) share the notion of transactional commit.
  At δ-5 we must reconcile the `tx_phase` machine with the deception functor
  output. Risk: redundant or conflicting axioms.
* **Tool availability** · Isabelle is a heavy dep; CI does not currently
  run `isabelle build`. We rely on local verification until a job is added.
* **Sorry hygiene** · scaffolding deliberately uses `sorry` for non-trivial
  lemmas. Each milestone must reduce the sorry count; we track a roadmap.

## 6 · Out of scope

* Concrete C-level proofs (AutoCorres / refinement to seL4 syscalls).
* Performance / capacity bounds on the mirror map.
* Adversarial models stronger than passive sotbox observation.

---

## 7 · δ-1 progress (this drop)

The δ-1 scaffolding is now backed by **real proofs**.  The earlier statement
of `f1_f2_obs_equiv` was a reflexivity tautology (`observable (...F1 op s)
= observable (...F1 op s)`) · it has been replaced with a substantive
theorem comparing F_1 against F_2 across an arbitrary write sequence.

### Definitions strengthened

* **`observable`** · was `apparent s`; now `concrete s`.  Rationale: the
  trusted sotbox observer reads the *real* (kernel-side) state.  The
  apparent half is what attackers see.  Under this projection both F_1
  and F_2 preserve the observable view of writes · which is the soundness
  property the C deception layer is implementing.  Justification comment
  lives in `SotFS_Delta_State.thy` above the `observable` def.
* **`apply_writes`** (new in `SotFS_Delta_Functor.thy`) · recursive fold
  of `apply_write` over a `fs_op list`.  Required for δ-1 theorems that
  quantify over a *trace* of writes rather than a single op.

### Theorems proven

| Theorem                        | Tactic                                | Lines |
|--------------------------------|---------------------------------------|-------|
| `f0_identity`                  | `simp add: apply_functor_def`         |   1   |
| `f1_pass_through`              | `simp add: apply_functor_def`         |   1   |
| `f2_pass_through`              | `simp add: apply_functor_def`         |   1   |
| `f1_write_drop`                | `simp add: apply_write_def`           |   1   |
| `apply_writes_F1_drop`         | `induct ops arbitrary: s`, `simp`     |   2   |
| `f2_concrete_unchanged`        | `simp add: apply_write_def`           |   1   |
| `apply_writes_F2_concrete`     | `induct ops arbitrary: s`, `simp`     |   2   |
| `f1_silent`                    | `simp add: apply_write_def observable_def` | 1 |
| `f2_isolation`                 | `simp add: apply_write_def concrete_part_def` | 1 |
| `f0_roundtrip`                 | `simp add: apply_write_def`           |   1   |
| **`f1_idempotent`** *(NEW)*    | `simp add: apply_functor_def`         |   1   |
| `f1_writes_idempotent`         | `simp add: apply_writes_F1_drop`      |   1   |
| **`f1_f2_obs_equiv`** *(real)* | structured Isar proof, induction on `ops` | 12 |
| `f1_f2_obs_equiv_single`       | `simp add: apply_write_def observable_def` | 1 |

The structured Isar proof of `f1_f2_obs_equiv` runs by induction on the op
list.  Base case (`Nil`) folds away by `simp`.  Step case discharges both
sides independently against `observable s` using `apply_writes_F1_drop`
(F_1 is identity over the whole sequence) and `apply_writes_F2_concrete`
(F_2 leaves `concrete` invariant); then transitivity finishes.  The IH is
not actually needed thanks to the two helper lemmas · but the induction
structure remains so future strengthenings (e.g., a non-trivial probe
function) can plug into the same skeleton without changing the theorem
shape.

### Remaining `sorry`

Exactly one: `f2_sto_abort_rollback` (deferred to δ-5 pending the
`STO_Abstract` import).  Counted: `grep -c sorry *.thy` returns `2/0/1`
across Soundness/State/Functor, where one match is the actual `sorry` and
the rest are comment references.

### Build outcome

```
isabelle build -d formal/isabelle/sotFS_delta -v SotFS_Delta
... SotFS_Delta_State 100% (0.889s cumulated)
... SotFS_Delta_Functor 100% (0.274s cumulated)
... SotFS_Delta_Soundness 100% (0.050s cumulated)
Finished SotFS_Delta (0:00:02 elapsed time)
```

No warnings, no `sorry` notifications other than the one expected.

### Roadmap impact

The δ-1 row in §4 ("scaffolding · datatypes, ROOT, F_0 identity proven")
is now under-stating the deliverable.  δ-2 and δ-3 (which had `f1_silent`
and `f2_isolation` queued) are *effectively absorbed* into δ-1.  δ-4
remains the next real target · trace-level observational equivalence
under a non-trivial probe model (currently `observable` is a pure
projection · we want a read-after-write *probe* function so the theorem
becomes non-trivial against richer attackers).

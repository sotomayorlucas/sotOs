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

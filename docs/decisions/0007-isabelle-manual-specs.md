# 0007 · Manual Isabelle specs, no AutoCorres in v1

**Status:** accepted
**Date:** 2026-05

## Context

Verifying sotOs in Isabelle requires linking the C code in `src/sto/` with the abstract state machine in `STO_Abstract.thy`. seL4's toolchain includes AutoCorres which extracts C code into SIMPL (an imperative language with HOL semantics) automatically. Using AutoCorres would give us a closer correspondence between code and theorem.

## Decision

In v1, we use **manual Isabelle specs** of the registry functions (theory `STO_Impl.thy`) instead of running AutoCorres on the C source.

## Rationale

- **AutoCorres requires version-matched l4v + seL4 commit:** the toolchain is tightly coupled to specific kernel/seL4_libs versions. We'd need to pin our entire stack to match.
- **AutoCorres preprocessing of our C is non-trivial:** function signatures with struct returns and multi-output via pointers require specific patterns that we may not match perfectly without code adaptation.
- **Auditability principle:** the v1 manual specs are ~200 lines of Isabelle that any reviewer can read alongside the C, deciding whether the spec is faithful. AutoCorres-generated specs are hundreds of lines of intermediate representation that nobody really reads.
- **Discipline replaces tooling:** any change to `src/sto/registry.c` ships with a matching change to `STO_Impl.thy` in the same commit. Reviewers verify both.

## Consequences

- Risk of divergence between C and spec. Mitigated by the commit discipline above and by reviewers checking both.
- Less rigor than AutoCorres on paper; the trade-off is honest, the spec is auditable rather than generated.
- v2 may revisit this if we want to claim "extraction-verified correspondence" rather than "manually-aligned correspondence". For now, v1's claim is the latter.

## Action items (closed in v1)

- [x] Write `STO_Impl.thy` with specs for init, begin, find, add_read, add_write, can_commit, commit, abort, wrap, wrapped_find, wrapped_invocable, sweep variants.
- [x] Bridge function `abstract :: impl_registry ⇒ sto_state`.
- [x] First refinement theorems: `abstract_init`, `T2_begin_reduced` (both proved without `sorry`).

## Open items (v1.1 / future)

- [ ] T2 generalized refinement.
- [ ] T3 composition with seL4 CDT.
- [ ] Optionally: experiment with AutoCorres on a stable seL4 release branch to compare effort/value.

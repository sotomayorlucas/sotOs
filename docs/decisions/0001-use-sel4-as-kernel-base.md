# 0001 · Use seL4 as kernel base

**Status:** accepted
**Date:** 2026-05

## Context

Choice between forking a BSD, continuing sotX from scratch, or adopting an existing microkernel.

## Decision

Adopt seL4.

## Rationale

- Capability-based by construction, not retrofitted.
- Formal proofs in Isabelle/HOL we can compose with.
- ~10K LOC kernel, manageable.
- Active academic community.
- Aligned with our TLA+/Isabelle/Verus stack.

## Consequences

- Inherit seL4's design (some choices may constrain us).
- Adopt seL4 build conventions (CMake-based).
- Dual license BSD-2 + GPLv2 to respect.

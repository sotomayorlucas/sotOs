# 0003 · STO as core abstraction

**Status:** accepted
**Date:** 2026-05

## Decision

The research contribution of sotOs is the **Secure Transactional Objects (STO)** abstraction: composing transactions with seL4 capabilities.

## Rationale

- Gap in literature: most capability OS work does not address transactional composition.
- Single, defendable contribution.
- Scope-bounded: keeps us from drifting back into sotX-style sprawl.

## Consequences

- Drivers, FS, networking are scaffold, not contribution.
- Every technical decision is evaluated by "does this advance STO or is it accidental complexity?"

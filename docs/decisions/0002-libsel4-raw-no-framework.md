# 0002 · libsel4 raw, no userland framework

**Status:** accepted
**Date:** 2026-05

## Context

After deciding on seL4 as kernel base, the choice of userland framework remained: Genode (C++), Microkit (C with codegen), CAmkES (C with codegen + ADL), or libsel4 raw (no framework, just kernel bindings + utility libs).

## Decision

We use libsel4 raw plus the standard seL4_libs utility libraries (`libsel4utils`, `libsel4allocman`, `libsel4vka`, `libsel4simple-default`, `libsel4platsupport`, `libsel4muslcsys`, `libsel4debug`). No framework.

## Rationale

- **Auditability is the highest priority.** Every line of our code is hand-written C. The dependencies live in `external/seL4_libs/` as plain C source we can read and review.
- **Genode is C++.** That alone disqualifies it under the auditability constraint.
- **Microkit/CAmkES generate code we did not write.** That generated code is the connective tissue of the system; we want to write it ourselves to know exactly what is happening at the cap-passing layer.
- **The boilerplate cost is real but bounded.** Bootstrap, CSpace setup, and process spawning add maybe 500-800 lines of code to the project. That code is plain C, not magic, and is exactly the kind of code worth auditing.

## Consequences

- More upfront work compared to Microkit/Genode (~weeks of bootstrap before real STO work begins).
- We learn the seL4 model deeply, which pays off in formal proofs later.
- Code that we'd otherwise treat as a black box becomes inspectable.
- Eventual hybrid with Rust is possible: replace specific components with Rust impls behind C-compatible ABIs.

## Alternatives considered

- **Genode:** rejected (C++).
- **Microkit:** rejected (generates code, abstracts the cap model).
- **CAmkES:** rejected (codegen and ADL distance us from the underlying primitives).

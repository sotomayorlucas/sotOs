# 0006 · cap_ext scope: STO objects only in v1

**Status:** accepted
**Date:** 2026-05

## Context

ADR-0003 introduced STO as the research contribution. The "cap_ext" component was described abstractly as "extensions to seL4's capability model that compose with STO". The scope was left intentionally vague.

We now have to make it concrete. Two options:

1. **Universal cap wrapping:** any cap (memory, IRQ, other servers, anything) can be wrapped in a tx. Requires proxying every invocation through the STO server.
2. **STO-object cap wrapping:** only caps to objects managed by the STO server itself can be wrapped. The wrapping is implemented as a CDT derivation; revoke-on-abort is `seL4_CNode_Revoke`.

## Decision

cap_ext v1 = option 2: **STO-object caps only**.

## Rationale

- **Composable with seL4 proofs:** the CDT semantics are already verified in the seL4 proofs. We reuse rather than reinvent.
- **No proxy overhead:** the wrapped cap is a direct seL4 cap, invocation cost is identical to a normal endpoint call.
- **Auditability:** the implementation is a single mint + a single revoke. No proxy state machine.
- **Focused contribution:** the paper claim is "transactional composition with capability revocation", which we can deliver concretely with v1. Universal wrapping is a separate (large) contribution.

## Consequences

- Cannot wrap arbitrary caps. A client that wants transactional access to, say, a memory region, must do so through a STO object that the server brokers.
- The "interesting" workloads have to be expressible as STO objects. This is a real constraint and shapes what demos we build.
- Universal wrapping becomes explicit future work in the paper.

## Future work (v2)

A v2 design with a proxy server can extend cap_ext to arbitrary caps. The proxy intercepts invocations, checks tx state, forwards (or refuses), and on abort closes its endpoint. Trade-offs: extra IPC hop per invocation, larger TCB, harder to verify. Out of scope for v1.

## Alternatives considered

- Universal wrapping: rejected for v1 (scope, complexity).
- Capability templates (compile-time wrapping declarations): rejected as orthogonal — interesting research but not transactional.

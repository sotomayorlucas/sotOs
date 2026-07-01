# 0005 · Use Isabelle/HOL, not Coq, for sotOs proofs

**Status:** accepted
**Date:** 2026-05

## Context

ADR-0001 left open which prover to use to extend seL4 proofs. seL4 is formalized in Isabelle/HOL. We were considering Coq for personal familiarity.

## Decision

Use Isabelle/HOL.

## Rationale

- Direct composition with existing seL4 proofs; no translation needed.
- Toolchain is battle-tested by the seL4 community.
- The research contribution gains credibility appearing in the same formal chain as seL4.

## Consequences

- Learning curve of a few weeks for Isabelle.
- `formal/coq/` folder (if it existed) renames to `formal/isabelle/`. (Already correct from prompt #1.)
- TLA+ stays as our algorithmic source of truth; Isabelle proves properties of the implementation.

## Action items

- [ ] Set up Isabelle/seL4 build environment.
- [ ] First proof attempt: `can_commit` is decidible in bounded time given finite commit_log.

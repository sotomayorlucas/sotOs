# sotOs · Threat model of the STO server

> This covers the transaction server only, and was written when the kernel was seL4; it is sotKernel now, which
> is not formally verified as a whole. The attacker inside a decoy, which is the adversary sotOs exists for, is not
> modelled here yet (5.6 of `docs/guia-de-desarrollo.md`).

## Assets

1. Transactional state held by the STO server.
2. Endpoint badges minted by the STO server.
3. Composition invariants between STO and seL4 caps.

## Adversaries

| Adversary | Capabilities |
|---|---|
| Malicious peer client | Can invoke caps it holds, attempt to forge messages. |
| Compromised driver | Userland privilege, no kernel access. |
| seL4 kernel compromise | Out of scope (TCB assumption from seL4 proofs). |

## Goals

- **Cap unforgeability:** inherited from seL4 (proven).
- **Session isolation:** badge per session ensures client A cannot operate on client B's transactions.
- **Atomicity:** commits are indivisible from observers' point of view.
- **No lost update:** OCC validation rejects stale commits.

## Non-goals (for now)

- Side-channel resistance.
- Confidential computing primitives.
- Post-quantum cap derivation.

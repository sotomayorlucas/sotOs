# Capability extensions (cap_ext)

## Scope (v1)

cap_ext v1 covers transactional wrapping of capabilities to STO objects only. Wrapping arbitrary kernel caps (memory, IRQs, other servers) is future work — see ADR-0006.

## Operations

| Op | Semantics |
|---|---|
| `wrap(tx, obj_id, mode)` | Derive a new cap from obj_id, bound to tx, with visibility mode. |
| `invoke(wrapped_id)` | Use the wrapped cap. Succeeds iff `Invocable(wrapped_id)` per the TLA+ spec. |
| (implicit) revoke-on-abort | When tx aborts or rolls back, all wrapped caps for that tx become unusable. |

## Modes

- **COMMIT_ONLY:** invocable only after tx COMMITTED. If tx aborts, the cap was never observable. Strongest safety: a malicious peer cannot witness side effects of a tx that didn't commit.
- **ACTIVE_OK:** invocable during tx ACTIVE phase as well as after COMMITTED. Useful for staged-then-shared workflows.

Both modes are revoked on abort.

## Implementation

In v1, the implementation is purely software: the STO server maintains a pool of `sto_wrapped_cap_t` entries indexed by `wrapped_id`. Each entry tracks the parent tx, mode, and a `revoked` flag. Invocation goes through the same session endpoint with `STO_OP_INVOKE`; the server checks the entry and refuses if not invocable.

The commit path sweeps only `ACTIVE_OK` caps (`sto_registry_sweep_wrapped_by_mode`), leaving `COMMIT_ONLY` caps `LIVE` — which is exactly when those become invocable. A naive sweep of all caps in commit would have revoked `COMMIT_ONLY` caps at the same moment they became visible, violating `CommitOnlyVisibility`. The TLA+ spec catches that bug if the implementation gets it wrong.

The abort/rollback path sweeps **all** caps for the tx regardless of mode, enforcing `NoEffectsFromAborted`.

In a future iteration (v1.1), the wrapped cap will be a real seL4 cap minted from the parent object's cap with a unique badge, and revoke-on-abort will use `seL4_CNode_Revoke`. The software-only v1 is sufficient to validate the formal spec and demonstrate the protocol; the kernel-backed v1.1 is what gives full performance and the inherited CDT proofs.

## Formal grounding

The TLA+ spec in `formal/tla/STO.tla` (v3) models:

- `Wrap(c, t, o, m)` as the abstract derivation operation.
- `Invocable(k)` as the check the server applies before allowing invocation.
- `RevokeFor(t)` as the atomic sweep modeling `seL4_CNode_Revoke` over the tx's derived subtree.
- Each `Invoke` snapshots `tx_phase` at the moment of the invocation so safety properties refer to "the state at the time of the invocation", not "the current state". Without this snapshot, `NoEffectsFromAborted` is trivially violable by any legitimate invocation followed by `Rollback` — TLC found that contraejemplo within 5 states during development.

The invariants `NoEffectsFromAborted` and `CommitOnlyVisibility` are the safety claims of cap_ext v1. The model checker explores both under `Clients={c1,c2}, Objects={o1,o2}, MaxTx=2, MaxCaps=2`.

## Operational validation

The `sto_cap_revoke` test (`src/test/sto_cap_revoke/main.c`) runs in QEMU and exercises the full flow: `BEGIN → WRAP(ACTIVE_OK) → INVOKE (ok) → ROLLBACK → INVOKE (must fail)`. The expected pass log is:

```
[cap_revoke] tx_id=<n>
[cap_revoke] wrapped_id=<m>
[cap_revoke] sto_cap_revoke · OK · cap revoked on abort
```

## Open questions

- **Granularity of revoke.** Per-tx is current. Per-obj could be useful for partial rollback semantics, but invalidates the "one CDT subtree per tx" mental model.
- **Performance of sweep with large `wrapped_count`.** Currently O(wrapped_count × pool_size). A pool index keyed by tx_id would bring it to O(wrapped_count). Defer until benchmarks show this is a bottleneck.
- **Interaction with persistence.** What does a wrapped cap mean across reboots? In v1, nothing — registry is RAM-only. Persistence is a separate design step.
- **Quota policy.** v1 returns `STO_QUOTA` when limits are hit; the client must rollback and retry. A per-client quota with fairness would prevent one bad actor exhausting the pool.

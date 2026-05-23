# ADR-008 · NBSend over Call for Cross-Process Fire-and-Forget Notifications

## Date
2026-05-23

## Status
Accepted · landed in commit 8bed61a (γ Phase 3-D-1 · phantom → orch callback loop closed)

## Context

The sotNet-γ Phase 3 series scaffolds a sotOs-native "Phantom Internet" server (`src/net-phantom/`) that, on Tier-2 traffic, accepts redirected `sendto` payloads from LUCAS in orch and replies with persona-shaped HTTP/DNS responses for the deceived process to read back.

During Phase 3-D-1 we needed orch to inform net-phantom of a per-sotBox redirect target ("when sotBox N at tier 2 calls `sendto`, route the payload to phantom-persona K"). Initial implementation used `seL4_Call` from orch into net-phantom:

```c
/* in src/orch/sotnet_phantom.c · phantom_record_redirect (ORIGINAL · BROKEN) */
seL4_MessageInfo_t info = seL4_MessageInfo_new(PHANTOM_OP_RECORD_REDIRECT, 0, 0, 3);
seL4_SetMR(0, sotbox_id);
seL4_SetMR(1, persona_id);
seL4_SetMR(2, tier);
seL4_Call(g_phantom_ep, info);   /* ← deadlock here */
```

Two observed failure modes converged on a single root cause:

1. **Simultaneous-block deadlock.** Both orch and net-phantom run as single-threaded seL4 processes. Each one's main loop is a `seL4_Recv` on its server endpoint. When orch issued `seL4_Call` into net-phantom, orch's TCB transitioned to BlockedOnReceive (awaiting reply). net-phantom was not yet inside its `Recv` (it had just finished servicing a prior phantom-data write from a Tier-2 sotBox and was on its way back to the top of the loop). Under the right interleaving, **net-phantom's next operation was itself a `Call` back into orch** (to notify the operator-side STAR registry of the redirect echo). Now orch was blocked on phantom's reply, and phantom was blocked on orch's reply · classic A-waits-B, B-waits-A.

2. **Single-threaded reentrancy hazard.** Even when the deadlock didn't trigger, orch's reentrant entry into its own fault-loop dispatch corrupted message registers · the Call return shadowed the in-flight syscall fault MRs of the sotBox that triggered the redirect in the first place.

Both modes share the same diagnosis · `seL4_Call` is a **synchronous, blocking** rendezvous. In a single-threaded server topology where the callee might in turn need to talk to the caller, Call is structurally wrong.

The redirect-record notification is **fire-and-forget by nature**: orch does not consume any data from net-phantom's response, it only needs to know "the message left the queue". This is exactly what `seL4_NBSend` is designed for.

## Decision

For cross-process notifications where the caller does **not** depend on a reply value, use `seL4_NBSend` (non-blocking send) instead of `seL4_Call`. The current usage sites and the rule going forward:

```c
/* in src/orch/sotnet_phantom.c · phantom_record_redirect (FIXED) */
seL4_MessageInfo_t info = seL4_MessageInfo_new(PHANTOM_OP_RECORD_REDIRECT, 0, 0, 3);
seL4_SetMR(0, sotbox_id);
seL4_SetMR(1, persona_id);
seL4_SetMR(2, tier);
seL4_NBSend(g_phantom_ep, info);
```

Rule of thumb · use NBSend when **all** of the following hold:
- The caller's correctness does not depend on the callee acknowledging.
- The receiver is itself a single-threaded server that may need to talk to the caller later (avoiding the simultaneous-block class entirely).
- A drop is acceptable behaviour (see Consequences) · either because retries happen at a higher layer or because the message is purely informational.

Use `seL4_Call` (or `seL4_Send` + explicit Reply) when the caller needs a return value or when ordering guarantees require ack-before-continue.

## Consequences

**Pros:**
- No deadlock under any interleaving · the sender's TCB never enters the BlockedOnReceive state on the receiver's reply endpoint.
- Async cleanly composes · orch can fire N redirect notifications back-to-back without waiting for net-phantom to drain each one before issuing the next.
- The single-threaded server topology (Path D · ADR-007) becomes usable for chatty cross-server notifications without forcing a thread-per-connection design.

**Cons:**
- **Drops on a non-receiving receiver.** `seL4_NBSend` semantics: if the receiver is not currently in a `Recv` on the addressed endpoint, the message is silently dropped. There is no in-kernel queue (seL4 endpoints are rendezvous-only; the buffered notification primitive is `seL4_Notification`, which carries no payload).
- **Caller cannot detect drops.** NBSend returns void · no status code, no IPC buffer reflection of failure.
- **Drops are timing-dependent.** A receiver that is busy servicing a slow request will miss messages sent during that interval.

The drop problem is real but bounded · for the `RECORD_REDIRECT` notification specifically, the worst-case behaviour is that a single redirect is missed, which means the deceived process sees a tier-0 reply for one `sendto` instead of the persona-shaped reply. The deception still holds (no truth leak); only the per-message fidelity drops.

For the general case, **γ Phase 3-D-2 introduces an explicit application-level queue** in orch (`src/orch/sotnet_phantom.c::phantom_pending_queue`) with bounded retry and dropped-message counters surfaced via `sotinfo`. The queue + retry combination converts the NBSend "drop" failure mode into a "logged drop with telemetry" failure mode, which is the right tradeoff.

## Alternatives considered

### A · Multi-threaded orch
Move orch's fault loop into worker threads (one per sotBox). Calls back from a sibling would land on a different TCB than the one currently dispatching a syscall, so the simultaneous-block class wouldn't exist.

Rejected · multi-threading orch is a substantial complexity bump · it requires lock-protecting the `sotbox_table`, the VFS mount table, the STAR functor dispatch state, and the OCC registry. The current single-threaded invariant is precisely what makes the LUCAS+STAR composition auditable line-by-line (ADR-rationale section in `src/orch/main.c` header). Threading orch is on the long-horizon plan (HORIZON.md · "L9 Concurrency story") and explicitly **not** something to introduce as a side-effect of fixing a notification bug.

### B · Reply-bouncing via dedicated reply EP
Have orch issue `seL4_Send` (one-way, no reply slot consumed) into net-phantom, and net-phantom acknowledges by NBSend-ing into a separate orch-side notification EP that orch polls between fault-loop iterations.

Rejected · the "polls between iterations" step is fragile · orch's fault loop is dispatched by `seL4_Wait` on a shared fault EP with badged endpoints for each sotBox, plus the operator-shell EP. Adding a third polling source either requires another endpoint to multiplex via badge (more allocation, more boilerplate) or a non-blocking probe on a notification (timing-fragile under high syscall load · we'd be checking the notification only when a sotBox just happened to issue a syscall, which decouples acknowledgement from sender progress in surprising ways).

NBSend with a higher-layer queue (the chosen path) achieves the same loss-tolerance without the polling-source-count growth.

### C · Use seL4_Notification instead of an Endpoint
Notifications are buffered (they OR badge bits) so multiple notifications collapse safely into a single delivery.

Rejected for **this specific use case** · the notification primitive carries no payload, only badge bits. `RECORD_REDIRECT` needs to deliver three integers (`sotbox_id`, `persona_id`, `tier`). Encoding three integers into 64 badge bits is technically feasible (e.g., 16 bits each plus a 16-bit sequence counter for de-dup) but fragile against schema evolution · the next field added to the notification (e.g., a persona-class tag, a deadline) would overflow.

Notifications remain the right choice for **pure-signal** events (e.g., "sentinel saw a curvature anomaly, reload rule pack"). For payload-bearing async messages we use NBSend on an endpoint.

## References

- Commit `8bed61a` · `feat(net-phantom): γ Phase 3-D-1 · close phantom→orch callback loop` · the landing.
- `src/orch/sotnet_phantom.c::phantom_record_redirect` · the call site post-fix.
- `src/net-phantom/main.c::dispatch_record_redirect` · the receiver side · note the absence of any reply.
- ADR-007 · `2026-05-22-adr-007-path-d-sibling-spawn.md` · establishes the single-threaded sibling-process topology that this ADR's deadlock arose under.
- seL4 manual §3 (IPC) · NBSend semantics · `seL4 Reference Manual` shipped with `external/kernel/manual/`.
- Forthcoming · γ Phase 3-D-2 commit (queue + retry) · will update this ADR's "Consequences" with the queue policy once landed.

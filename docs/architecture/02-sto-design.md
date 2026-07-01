# STO · Design notes

## Lifecycle

```
   begin()             read*/stage*            commit()
  ─────────►  ACTIVE  ─────────────►  ACTIVE  ─────────►  COMMITTED
                │                                                
                │                  rollback()                   
                └──────────────────────────────────►  ABORTED
```

## Capability semantics

- A `Tx_id` is opaque integer scoped to the session badge. The server's registry indexes transactions by `(badge, tx_id)`.
- Without holding the cap of the session, no `tx_id` is invokable.

## Concurrency

Optimistic concurrency control. Detail in deepen-1 iteration.

## Open questions

- Storage backend granularity (object id is uint64, semantics TBD).
- Persistence of the commit log (RAM-only initially).
- Interaction with TPM-anchored recovery (later).

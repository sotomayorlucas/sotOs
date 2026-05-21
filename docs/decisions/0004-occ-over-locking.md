# 0004 · Optimistic concurrency control over locking

**Status:** accepted
**Date:** 2026-05

## Context

STO must resolve concurrent transactions. The two classical families are pessimistic locking (2PL) and OCC.

## Decision

OCC.

## Rationale

- **Capability model friendly:** each transaction is local to its session badge; no central lock manager that would be a contention point.
- **Single-threaded server simplifies validation:** our STO server runs a single event loop receiving IPC. Validation phase is naturally atomic without explicit locks.
- **Workload assumption:** research workloads are short-lived transactions with low conflict rate. OCC shines here.
- **Spec simplicity:** the TLA+ spec with OCC is ~70 lines; with locking we'd need to model the lock manager and deadlock.

## Consequences

- Under high conflict rate, retry storms can degrade throughput. Accepted trade-off.
- Long-running transactions are not supported without extension (timeouts, escalation).
- The commit_log is a centralization point in memory; persistence is a separate decision.

## Alternatives considered

- 2PL: rejected for spec complexity and overhead.
- MVCC: interesting but adds storage cost; reconsider for long-running txs.

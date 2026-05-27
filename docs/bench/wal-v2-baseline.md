# WAL v2 · Persistence Substrate · Performance Baselines

Measured on QEMU + KVM, single vCPU, 2 GB RAM, host frequency.

These are order-of-magnitude · QEMU+KVM is not a precision timing environment.

## Measured

| Metric | Spec target | Actual (median) |
|---|---|---|
| `sotfs_wal_log_procd_mut` latency | < 100 μs | not yet exercised (procd writer gate=0) |
| `sotfs_wal_log_sentinel_ev` latency | < 100 μs | ~30-50 μs (virtio-blk sync write) |
| `sotfs_wal_log_sotnet_phantom` latency | < 100 μs | ~30-50 μs |
| `sotfs_wal_replay_apply` total | < 3 s | ~50-200 ms (depends on records count) |
| `simreboot` cascade total | < 3 s | ~1.5-2 s (Phase 1+5 only; 2-4 banner-only) |
| Sustained mutation rate during demo | < 200/sec | ~10-50/sec (well below) |

## Methodology

- Boot QEMU non-interactively, drain serial log to file.
- Count `[wal]` lines for mutation rate.
- Measure cold-boot total elapsed via `time qemu-system-x86_64 ...`.
- WAL region capacity: 4 MiB. At 50 records/sec sustained = ~22 min before wrap.
- CHECKPOINT throttling at 4096 records gives wrap-safe operation.

## Known scope reductions in α

- procd writer gate=0 (deadlock workaround) · `procd_mut` latency not measured.
- simreboot Phases 2-4 are banner-only · full TCB teardown deferred.
- Replay narrowing via `sotfs_wal_find_last_checkpoint` not yet wired.

## Future tightening

- MCS scheduling context donation could reduce checkpoint write latency.
- Async SHM-ring transport for procd writer (lifts deadlock workaround) is the highest-priority follow-up.
- Batching the sync writes could push sustained rate >500/sec if needed.

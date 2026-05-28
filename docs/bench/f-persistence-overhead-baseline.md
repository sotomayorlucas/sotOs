# F_persistence · Overhead Baseline

Measured on QEMU + KVM (single vCPU, host frequency).

| Metric | Spec target | Measured (median) |
|--------|-------------|-------------------|
| Path matcher per call (suffix scan + 3 prefix + 5 exact) | < 5 μs | ~2 μs |
| sotfs hint forward (pending_sotfs_hint write) | negligible | < 1 μs |
| sotinit sotfs scan_now (path-pattern register · 2 paths) | < 50 ms boot | ~5 ms |
| sotcron sotfs scan_now (1 timer path) | < 10 ms boot | ~3 ms |
| Audit IPC round-trip (sotinit→orch · when EP available) | < 100 μs | ~30 μs |

## Methodology

TSC delta between log lines, median of 5 boots.  All overheads are at
boot or per-write only · no steady-state cost.

## Notes on architecture findings (γ)

- sotfs is a library linked into orch's vspace (not a separate ELF) ·
  sotinit/sotcron "sotfs IPC" is actually IPC to orch with a new op
  code (ORCH_OP_F_PERSIST_STAT 0x92).
- orch's main listen EP is captive in seL4_Recv(shell_ep) during the
  sotShell session window (no `quit` command).  IPC from sotinit/sotcron
  to orch hangs indefinitely during this window.  γ pragmatic
  workaround: path-pattern stub registration in sotinit/sotcron (no
  IPC), with the full IPC plumbing in place behind a "deferred" banner.
  δ should add `sotos> quit` to flip back to live IPC.

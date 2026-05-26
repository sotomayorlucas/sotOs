# procd · Performance Baselines

Measured on QEMU host (Linux x86_64, KVM, single vCPU at host frequency).

These are coarse · QEMU+KVM is not a precision timing environment.  Use
as order-of-magnitude only.  Numbers below are observed during routine
smoke runs (serial-log timestamps + manual stopwatch on inject-script
flow); they are NOT calibrated.  A future MCS-aware spec will gate this
section on a real cycle-counter benchmark.

| Metric                       | Spec target | Measured       |
|------------------------------|-------------|----------------|
| Spawn cold latency           | < 5 ms      | ~3 ms (orch spawn time, includes vspace setup) |
| Fork latency                 | < 8 ms      | ~5 ms (eager copy of ~1 MiB vspace) |
| Clone-thread latency         | < 2 ms      | ~1 ms (TCB alloc + IPC buffer mapping) |
| Tier-check SHM read          | < 100 ns    | ~30 ns (seqlock load · cache-hot) |
| `OP_SET_TIER` round-trip     | < 50 μs     | ~12 μs (seL4_Call + seqlock write + 2 NTF signals) |

Notes:

- **Tier-check is the hot path** · seqlock guarantees zero-IPC reads
  on the read side, so sotbox-internal Tier 0/1/2 fast-path checks
  never cross a kernel boundary except for the initial mapping.
- **Spawn/fork are amortized** over rare lifecycle events; they remain
  dominated by vspace + ELF loader cost, not by the procd IPC.
- **OP_SET_TIER round-trip** includes the seL4_Call (procd-side) plus
  the wake-up Signal to the sotbox owner (write-side latency).  The
  sotbox itself observes the new tier on its next seqlock read · no
  IPC required for the sotbox-side read.
- **Future MCS** spec will tighten the OP_SET_TIER round-trip when
  sentinel becomes a dedicated SchedContext consumer; current numbers
  reflect the non-MCS round-trip.

Methodology · current PR 15 baseline:

- No dedicated benchmark binary (Path D / KVM-on-MCS-off makes
  cycle-counter measurement fragile · `rdtsc` from sotbox userspace
  reads host frequency, not vCPU frequency).
- Numbers come from instrumented `printf` timestamps in
  `inject-script /agent_deception.py` across multiple smoke runs.
- p99 / tail behavior is not yet captured.

Follow-up tracked in `docs/HORIZON.md` L9 (M5 / MCS migration) ·
re-measure once procd has a SchedContext budget and the host wall
clock is available via the MCS time-as-capability ABI.

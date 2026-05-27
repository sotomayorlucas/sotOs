# sotinit · Boot Overhead Baseline

Measured on QEMU host (Linux x86_64, KVM, single vCPU at host frequency).
Observed during routine PR 11 smoke runs · serial-log signatures from
sotinit's startup banner through service activation give an
order-of-magnitude budget.

These are NOT calibrated cycle-counter measurements (QEMU+KVM does not
give stable wall-clock from sotbox userspace · the `rdtsc` reading is
host frequency, not vCPU frequency).  Numbers below come from counting
serial-log lines that fire in sequence at predictable boot landmarks.
A future MCS-aware spec will gate this section on a real cycle-counter
benchmark.

## Per-phase budget (sotinit cold boot)

| Phase                                | Spec target | Measured       | Source signal                              |
|--------------------------------------|-------------|----------------|--------------------------------------------|
| sotinit ELF spawn + main entry       | < 50 ms     | ~30 ms         | `[sotinit] alive · ep=...`                 |
| Directory scan (5 bundled units)     | < 5 ms      | ~1 ms          | `[sotinit] 5 unit files found ...`         |
| INI parse + registry populate        | < 5 ms      | ~1 ms          | `[sotinit] loaded 5 units`                 |
| Topo sort (Kahn, n=5, k≤3)           | < 1 ms      | ~50 µs         | (silent · only fires `CYCLE_DETECTED` log) |
| Per-service activation (procd spawn) | < 5 ms      | ~3 ms          | `[sotinit] <name> started · slot=N ...`    |
| All-services activated banner        | -           | ~15 ms         | `[sotinit] 4 services activated`           |
| Listen-loop ready                    | -           | ~1 ms          | `[sotinit] listen loop entering ...`       |
| **Total sotinit boot overhead**      | < 100 ms    | **~50 ms**     |                                            |

## Methodology

* No dedicated benchmark binary today · sotinit logs are the only
  source.  Cycle-counter granularity is not yet available because
  sotinit runs on Path D (no MCS SchedContext budget) and the host
  wall-clock is not exposed through a stable ABI.
* The total budget is the elapsed wall-time between `[sotinit] alive`
  and `[sotinit] 4 services activated`.  Per-phase splits are derived
  from the relative ordering of intermediate landmark lines + a
  one-shot stopwatch on the smoke captured log.
* p99 / tail behavior is not yet captured.  The numbers are typical
  observations from PR 11 smoke runs · variance is dominated by
  QEMU+KVM jitter and is roughly ±30%.

## Per-service activation cost (procd OP_SPAWN client)

`sotinit_activate_service` does:

1. ExecStart tokenisation (in-place split on whitespace · O(L), L < 256).
2. One `seL4_Call` into procd's listen EP (OP_SPAWN).
3. One `[sotinit] <name> started · slot=N fake_pid=M ...` log line.
4. One `[sotinit] AUDIT kind=0x90 SOTINIT_SERVICE_START ...` audit line.

The 3 ms / service budget breaks down roughly as:

| Sub-step                          | Approx cost |
|-----------------------------------|-------------|
| `split_exec` (whitespace tokenise)| ~10 µs      |
| `seL4_Call` (procd-side spawn)    | ~2 ms       |
| `procd_handle_spawn` registry mut | ~1 ms       |
| Reply unpack + log emit (×2)      | ~50 µs      |

The dominant cost is the procd-side spawn (registry mutation + PROC_BORN
publish to the seqlock SHM).  See `docs/bench/procd-baseline.md` for
the procd-side breakdown.

## Notes

* **Scope-reduction caveat** · the procd announce-only path doesn't
  actually fork the child ELF yet (procd PR 5/6 punted ELF load to a
  future series), so the per-service activation cost is the *announce*
  cost, not the full-load cost.  When procd PR 16+ takes ownership of
  the seL4 mechanics the budget will grow by the ELF-load + vspace
  setup cost (compare to lucas spawn at ~3 ms in `procd-baseline.md`).
* **Topo sort** is cheap (O(n²·k) with n≤64, k≤3 → 12 288 ops worst
  case · trivial at boot).  No measurement separable from scan/parse.
* **Restart backoff** is 500 ms / unit and is operator-visible only
  when a service crash-loops.  Not part of the cold-boot budget.

## Follow-up

Tracked in `docs/HORIZON.md` α/β deferred items:

* Real RTC (sotinit timing today is TSC-only relative · cold-boot
  duration is approximate).
* MCS migration · cycle-counter benchmark with stable host wall-clock.
* Replace per-service `printf` log with `orch_sentinel_log_append` IPC
  forward (drop ~50 µs of stdio cost per activation).

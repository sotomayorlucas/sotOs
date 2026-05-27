# sotcron · Tick Overhead Baseline

Measured on QEMU host (Linux x86_64, KVM, single vCPU at host frequency).
Observed during routine PR 11 smoke runs · serial-log signatures from
sotcron's polling loop plus the calibrated `g_tsc_per_second` give an
order-of-magnitude budget for the per-tick cost.

These are NOT calibrated cycle-counter measurements (QEMU+KVM does not
give stable wall-clock from sotbox userspace · the `rdtsc` reading is
host frequency, not vCPU frequency).  The calibrated TSC rate also
falls outside the validated range under KVM so sotcron's TSC helper
emits `[sotcron] WARN · calibrated=... out of range · using fallback
2.4 GHz`.  Treat the numbers below as host-side approximations.

## Per-tick budget (sotcron polling loop)

| Operation                                  | Spec target | Measured       | Source signal                                       |
|--------------------------------------------|-------------|----------------|-----------------------------------------------------|
| sotcron ELF spawn + main entry             | < 50 ms     | ~30 ms         | `[sotcron] alive · ep=...`                          |
| TSC calibrate (50 ms sleep + sample)       | -           | ~55 ms         | `[sotcron] tsc_per_second = N (calibrated)`         |
| Timer scan (1 demo timer)                  | < 1 ms      | ~50 µs         | `[sotcron] scan complete · 1 timers loaded`         |
| Polling-loop ready                         | -           | ~1 ms          | `[sotcron] polling loop entering ...`               |
| Per-poll iteration (registry walk + drain) | < 100 µs    | ~10 µs         | (silent · only fires `[sotcron] fire ...` on tick)  |
| Per-fire dispatch (OP_ACTIVATE round-trip) | < 5 ms      | ~3 ms          | `[sotcron] fire <timer> · target=<unit>`            |
| **Total cold-boot overhead**               | < 200 ms    | **~90 ms**     | (from `alive` to `polling loop entering`)           |
| **Steady-state poll cost**                 | < 1% CPU    | **negligible** | 10 µs per iteration · 1 s interval = 10⁻⁵ CPU       |

## Polling iterations / second (back-of-envelope)

The polling loop body is:

```c
while (1) {
    uint64_t now = sotcron_tsc_now();        // ~5 ns rdtsc
    if (now - last_poll >= poll_interval) {
        sotcron_process_timers(now);          // O(N_timers)
        last_poll = now;
    }
    sotcron_drain_ipc(listen_ep);             // 1 seL4_NBRecv
    seL4_Yield();                             // 1 syscall
}
```

| Sub-step                          | Approx cost   |
|-----------------------------------|---------------|
| `rdtsc` + compare                 | ~5 ns         |
| `sotcron_process_timers` (no fire)| ~50 ns / timer|
| `seL4_NBRecv` (no message)        | ~1 µs         |
| `seL4_Yield`                      | ~1 µs         |
| **Per-iteration loop body**       | **~2 µs**     |

Steady-state idle iteration throughput is ~500 k iterations / s on
a single vCPU.  The 1 s poll interval is enforced inside the loop body
(`if now - last_poll >= poll_interval`) · sotcron only walks the timer
registry once per wall-clock second so the actual scheduler walk
contributes < 100 ns of overhead per second.

## Per-fire dispatch cost (sotcron → sotinit `OP_ACTIVATE`)

`sotcron_process_timers` per-fire path:

1. MR pack target_unit (8 words · `memcpy` from `t->target_unit`).
2. One `seL4_Call` into sotinit's listen EP (OP_ACTIVATE).
3. One `[sotcron] fire <timer> · target=<unit>` log line.
4. One `[sotcron] AUDIT kind=0xA0 SOTCRON_FIRE ...` audit line.
5. Recompute `next_fire_tsc`.

| Sub-step                          | Approx cost |
|-----------------------------------|-------------|
| MR pack (memcpy + SetMR ×10)      | ~100 ns     |
| `seL4_Call` (sotinit-side activate)| ~2 ms      |
| `sotinit_handle_activate` lookup  | ~10 µs      |
| Reply unpack + log emit (×2)      | ~50 µs      |
| `compute_next_calendar` (or add)  | ~1 µs       |

Dominated by the `seL4_Call` round-trip.  The recompute step is
trivial for interval timers (single 64-bit add) and bounded by the
calendar walk (≤ 12 months × 31 days × 24 h × 60 min ≈ 535 k slot
checks worst case · still sub-ms).

## Notes

* **TSC fallback under KVM** · `sotcron_tsc_calibrate` emits a WARN
  + fallback to 2.4 GHz when the calibrated rate is out of the
  validated 0.5–6.0 GHz range.  This is observable in the smoke log
  as `[sotcron] WARN · calibrated=... out of range`.  The fire cadence
  is still observable but absolute timing has ~20% drift relative
  to host wall-clock.  Tracked in HORIZON α/β deferred · real RTC.
* **Single-thread service** · sotcron's polling loop and IPC drain
  share one TCB.  Operator queries (`cron list` / `cron now`) are
  serviced in the same loop · they preempt the per-tick walk for
  ~50 µs each and are bounded by the smoke gate.
* **Persistent=true catch-up** is not implemented · timers that
  should have fired during downtime are NOT replayed.  Tracked in
  HORIZON α/β deferred.

## Follow-up

Tracked in `docs/HORIZON.md` α/β deferred items:

* Real RTC (TSC-only relative time today · absolute next_fire_tsc
  values drift relative to host).
* Persistent=true catch-up after downtime (sotcron has no persisted
  last_fire_tsc · simreboot loses fire schedule).
* classic 5-field cron syntax (today: OnCalendar + OnUnitActiveSec only).
* per-user HOME resolution (sotcron runs as root only).
* MCS migration · cycle-counter benchmark with stable host wall-clock.

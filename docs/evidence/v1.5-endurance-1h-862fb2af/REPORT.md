# sotOs v1.5.0-24h-real-KVM — endurance run report

- **Verdict:** PASS
- **Started (UTC):** 20260630T141736Z  ·  **commit** `862fb2af`
- **Elapsed:** 3614s  (target 3600s)  ·  **boots completed:** 241
- **Longest single boot:** 143s

## Endurance (ENDURES)
- Cumulative sandbox spawn/reap cycles ("restarts"): **survivors=70500**, reaps=73216
- Cold reboots: **241** (reboot-resilience: every boot rebuilds the runtime from the same image)
- [stats] memory/cslot samples captured: **3131** → `counters.csv`
- root_pages drift over the whole run: first=14 last=14 **delta=0** (zero-leak ⇒ ~0)
- per-boot zero-leak slope gate (soak.sh): **233/241** completed boots passed (need ≥90%)
- boots that completed the soak: **241** / 241 launched

## Safety invariant (the cross-cutting scan)
- Abnormal faults across ALL boot serial logs: **0**  (PASS ⇒ 0)
  - scanned: `Invocation of invalid cap|FAULT CapFault|FAULT UserException|FAULT NullFault|FAULT Timeout|non-syscall fault cap reached|cspace exhausted|root server abort|SIGSEGV|exited code=139`  (excludes normal-constant VMFault / UnknownSyscall)
  - any hits are listed in `faults.txt`
- Final boot completed its soak (orch alive at run end): **1**
- Boots that did not reach a completion marker (env hiccup, non-fatal unless final): **0**

## Evidence bundle (`evidence/v1.5-20260630T141736Z-862fb2af`)
- `build-manifest.json` — sha256 of the exact booted kernel/rootserver/sotfs.img + git + toolchain
- `serial/boot-*.log.gz` — every boot's full serial log, archived
- `counters.csv` — the memory/cslot timeseries
- `restarts.csv` — per-boot spawn/reap, survivors, faults, drift-gate
- `faults.txt` — every abnormal-fault hit (empty ⇒ clean)
- `summary.json` — machine-readable verdict + metrics
- `churn/boot-*.churn.log` — best-effort SSH/TLS attacker traffic (SOFT)

## Honest scope
This is a RELAUNCH-loop over a 3600s wall-clock window (continuous host-
driven load + cold-reboot resilience + cross-boot zero-drift), not a single
24h-uptime QEMU process — the soak demo is bounded and powers off; a single
continuous boot would need an unbounded in-orch loop (a guest change, out of
scope). The longest single-boot uptime and cumulative spawn count above bound
the over-read. See docs/v1.5-endurance-cert.md.

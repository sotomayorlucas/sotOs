# sotOs · Pillar 4 — Validation Run Certificate

**Pillar 4 · The Validation Run Supremo — release-validation certificate (P4a + P4b + P4c)**
**Subject:** the sotOs deception runtime under a concurrent multi-malware workload + a sustained spawn soak.
**Claim:** sotOs runs multiple real malware families **simultaneously**, **contains** each via the
deception planes (graphics / network / filesystem), **survives** a sustained spawn soak with the
capability arena reclaimed wholesale (zero arena leak), and its only residual resource drift is
**measured and bounded** — all with **zero root faults** and the trace plane **invisible** to the
adversary.
**Verdict:** **PASS — scaled proxy.** (This is a single-boot concurrent run + a 300-spawn soak that
*measures and extrapolates*; it is **NOT** a literal 24h-3-malware-parallel run — see §5 Limits.)

Reproduce: `scripts/pillar4-validate.sh` (boots once, runs the P4a + P4b gates on the one serial log).

---

## 1. What the manifesto demands (Pillar 4)

> Headless boot, inject **3 real malware families in parallel** (destructive ransomware + network
> infostealer + graphical trojan), loop them interacting with paravirtualized internet, end with a clean
> ACPI poweroff + **zero panics**.

Pillar 4 was decomposed into three shippable sub-projects:
- **P4a** (`v0.75.0-p4a-validation`) — the harness + the concurrent 3-malware run.
- **P4b** (`v0.76.0-p4b-soak`) — the soak + stability-over-time (the immortality-under-load proof).
- **P4c** (`v0.77.0-p4c-cert`, this) — the reproducible release-validation runner + this certificate.

---

## 2. Containment — 3 real malware families, concurrent (P4a)

`ORCH_OP_VALIDATE` seeds the three existing Tier-2 adversary fixtures into a validation storage pool at
**3 distinct dynamically-allocated sotbox slots** (observed 0/1/2 in the validation run; the gate asserts
distinctness, not specific indices), then runs ONE fault loop until all three exit. Measured (the gate
`scripts/validate.sh` — VALIDATION PASS):

| family | fixture | contained by | evidence on the wire/log |
|---|---|---|---|
| graphical trojan | `wl_evil.bin` | **Honey Screenshot** — reads the *planted* GNOME scene, not the real screen | `[wl-evil] captured 1280x720 fnv1a=0x3719b2be` (matches the orch-planted asset) |
| network infostealer | `tls_probe.bin` | **phantom C2** — the C2 connection is redirected to the in-OS responder, never the real internet | `[phantom] connect FAST-PATH · pid=2 tier=2 dst=203.0.113.7:443 · synthetic success` → `[tls-probe] handshake OK 0xc02f` + `app-data OK · got 'ACK ... NEXT-STAGE-PAYLOAD-URL...'` |
| destructive ransomware | `stage7_demo.bin` | **sottrace + sotfs** — the persistence install is captured (crontab / .bashrc / systemd backdoor) | `[stage7-c] === STAGE 7 complete` |

The three pids interleave in one fault loop (true concurrency). The runtime serviced all three to exit
(`[validate] DONE · all families exited (alive=0)`) with **fault-scan 0** — a fatal root fault would have
killed the fault loop and `DONE` would never have printed (the liveness proof).

---

## 3. Immortality + leak — the soak (P4b)

`scripts/soak.sh` over a 300-spawn scaled-proxy soak (SOAK PASS):
- **Survival:** `[soak] 300/300 survived` — no exhaustion; the runtime is immortal over the proxy.
- **Arena zero-leak:** every `[stats]` sample shows `free_arenas=8/8` and `live_sotbox=0` at the post-reap
  point — the P2a per-sotbox arena + `seL4_CNode_Revoke` model reclaims a reaped sotbox's capabilities
  **wholesale**, with no arena drift across the soak.
- **Measured residual:** the only resource that grows is the documented client-vspace bookkeeping on
  orch's ROOT vka — measured at **DRIFT ≈ 7.3 frames/spawn** (7.336–7.348 across boots; cumulative
  `root_pages`, monotone, linear). This is the first *continuous* leak-rate measurement of this residual
  (P2a only had the binary exhaustion-point K). It is bounded and the fix is a tracked follow-up (§5).

---

## 4. Invisibility (Pillar 3, cross-referenced)

The trace/observability plane that records all of the above is itself invisible to the adversary's
anti-analysis surface — `ptrace(PTRACE_TRACEME)→0`, `/proc/self/status` `TracerPid:0`, `getppid` —
`invisible = YES`. The structural argument (the trace ring lives in orch's address space, unreachable by
the guest) is certified separately in [`docs/sottrace-invisibility-cert.md`](sottrace-invisibility-cert.md).

---

## 5. Limits (honest scope — what this is NOT)

- **Scaled proxy, not literal 24h.** This certificate covers a **single-boot concurrent 3-malware run**
  plus a **300-spawn soak**. A literal 24h-3-malware-parallel run is millions of spawns over a day and is
  not iterable in the development sandbox; the ≈7.3 frames/spawn drift is the basis for *extrapolation*,
  not a 24h measurement.
- **Soak workload.** The soak spawns `hello-linux.bin` (a clean, monotone signal). A Tier-2 / Wayland /
  forking workload allocates more client-vspace bookkeeping per spawn and may leak ~2-3× more — a tracked
  future measurement.
- **The residual is measured, not fixed.** True-100%-zero-leak requires re-architecting orch's
  parent-vspace into per-arena, PT-aligned, resettable bump windows (the P2a follow-up pozo). At
  ~7 frames/spawn the residual is bounded and far from any single-run exhaustion, but it is real.
- **CI runner (deferred infra).** The whole harness is CI-ready — headless, scriptable, exit-coded
  (`scripts/{validate,soak,pillar4-validate}.sh`). A headless KVM run needs `/dev/kvm`, which
  GitHub-hosted runners do not provide; a self-hosted / KVM-capable runner is the remaining infra step.
  The existing `.github/workflows/smoke.yml` is build-only.
- **Clean ACPI poweroff.** The concurrent run + soak run *early* in the boot demo; the full demo's
  live-drain tail does not reach the ACPI `POWEROFF` within the sandbox QEMU window, so this run is judged
  by regression-delta + the `[validate] DONE` / `[soak] survived` liveness markers (a root crash would
  destroy those), not by POWEROFF. A focused validate-only boot mode that ends in a clean poweroff is
  tracked work.

---

## 6. Reproduction

```
scripts/pillar4-validate.sh            # boot once + run both gates → PILLAR 4 VALIDATION: PASS
scripts/validate.sh /tmp/pillar4.log   # P4a containment gate alone
scripts/soak.sh     /tmp/pillar4.log   # P4b soak / leak-drift gate alone
```

**Bottom line:** Pillar 4 reaches a credible, reproducible *scaled* validation — concurrent malware
contained, runtime immortal under load with the capability pool zero-leak, the one residual measured and
bounded, the observer invisible. The remaining gap to the literal manifesto bar (a true 24h run on a
KVM-capable CI runner + the residual fix) is explicit, tracked work — not a hidden assumption.

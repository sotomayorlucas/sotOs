# Pillar 4 · P4c — Validation runner + verified certificate · Design + Plan

**Date:** 2026-06-03
**Branch:** `p4c-validation-cert` (off `main` = v0.76.0, 11085cf)
**Pillar:** 4, sub-project 3 of 3 (P4a harness ✓ → P4b soak ✓ → **P4c CI+cert**). This CLOSES Pillar 4.
**Status:** design+plan (combined — small surface) → focused review → execute → super-PR
**Effort:** ultracode. Operator overnight-autonomy directive (2026-06-03): finish P4 guided by my
recommendations. Per the P4b-close recommendation, the tractable P4c core = the cert doc + a local
release-validation runner; the KVM-capable GitHub CI runner is an infra pozo (no /dev/kvm on
GitHub-hosted runners — cannot provision) → documented-deferred.

## Goal

Tie Pillar 4 together into a **single reproducible release-validation run + a verified certificate**: one
host script boots the OS once (the demo runs both `validate` and `soak`), runs the P4a + P4b gates on the
one serial log, and emits a combined PASS/FAIL; a certificate doc records the evidence (3 malware
concurrent + contained, runtime survived the soak, arena zero-leak, the measured client-vspace drift, the
Pillar-3 invisibility) with honest scope.

## Background (verified)

- The boot demo runs `"validate"` (sotshell main.c:4107) then `"soak"` (4108) in ONE pass → a single boot
  produces BOTH the `[validate]` and `[soak]`/`[stats]` markers. So one boot + `validate.sh` + `soak.sh`
  on the same log covers P4a+P4b.
- Gates exist: `scripts/validate.sh` (P4a — 3 distinct slots, per-family containment, `[validate] DONE`,
  regression) and `scripts/soak.sh` (P4b — survival, arena no-leak, the 7.336 frames/spawn drift). The
  Pillar-3 invisibility cert is `docs/sottrace-invisibility-cert.md` (the format precedent).
- Measured evidence (from the P4a/P4b gate runs, to cite in the cert): P4a VALIDATION PASS (wl_evil/
  tls_probe/stage7 concurrent at slots 0/1/2, honey planted-scene fnv 0x3719b2be, C2 phantom-redirected
  not real-net, persistence captured, `[validate] DONE alive=0`, fault-scan 0); P4b SOAK PASS (300/300
  survived, free_arenas==8 steady = arena zero-leak, DRIFT 7.336 frames/spawn client-vspace residual);
  regression `0xc02f` + churn 250/250 + `invisible=YES`.

## Components

### Component 1 — `scripts/pillar4-validate.sh` (the release-validation runner)
One host script that:
1. `ps -C qemu-system-x86_64` guard (never pkill operator QEMU → BLOCKED); `rm build/images/sotfs.img &&
   just build` (the binstore-persist lesson); `just run-soak <timeout> /tmp/pillar4.log` (run-soak runs
   the full demo incl. validate + soak).
2. waits for the boot to reach the soak end (`[soak] .* survived` / `STOP` / boot timeout).
3. runs `bash scripts/validate.sh /tmp/pillar4.log` (P4a gate) AND `bash scripts/soak.sh /tmp/pillar4.log`
   (P4b gate) on the one log, captures both verdicts.
4. greps the Pillar-3 `invisible=YES` (the invisibility leg).
5. prints a combined `=== PILLAR 4 VALIDATION: PASS/FAIL ===` + the headline numbers (concurrent malware
   contained, soak survived, arena zero-leak, the measured drift), with the SCALED-PROXY caveat.
6. exits 0 iff both gates pass.

### Component 2 — `docs/pillar4-validation-cert.md` (the verified certificate)
A black-box-style certificate (matching `sottrace-invisibility-cert.md`'s tone) stating, with the
measured evidence + honest scope:
- **Containment (P4a):** the 3 real malware families run CONCURRENTLY and are each contained by the
  deception — the graphical trojan reads a planted Honey Screenshot (not the real screen), the network
  infostealer's C2 is phantom-redirected to the in-OS responder (no real exfil), the ransomware's
  persistence is captured by sottrace; the runtime survives all three (`[validate] DONE alive=0`), zero
  faults.
- **Immortality / leak (P4b):** the runtime survives a sustained spawn soak (300/300); the arena teardown
  model is zero-leak (free_arenas returns to 8 every reap); the ONLY residual is the documented
  client-vspace bookkeeping, now MEASURED at ~7.336 frames/spawn (linear, bounded; the fix is a tracked
  follow-up).
- **Invisibility (P3):** the trace plane is invisible to anti-ptrace / /proc probes (`invisible=YES`),
  cross-referencing the existing cert.
- **Honest scope / limits:** this is a SCALED PROXY (a single-boot concurrent run + a 300-spawn soak),
  NOT a literal 24h-3-malware-parallel run; the soak uses `hello-linux` (a Tier-2/Wayland workload may
  leak 2-3× more); the literal 24h + the client-vspace residual fix + the KVM-capable CI runner are
  documented remaining work. Reproduce via `scripts/pillar4-validate.sh`.

### Component 3 — CI note (documented-deferred)
A short section in the cert (or a CI doc) stating: the harness is CI-ready (headless, scriptable,
exit-coded), but a headless KVM run needs `/dev/kvm` which GitHub-hosted runners lack → requires a
self-hosted/KVM runner (the infra step). The existing `.github/workflows/smoke.yml` is build-only.

## Verification — the gate
`bash scripts/pillar4-validate.sh` → boots once, both `validate.sh` and `soak.sh` exit 0 on the one log,
`invisible=YES` present, combined `PILLAR 4 VALIDATION: PASS`, exit 0. The cert numbers match the run.

## Risks (for the focused review)
1. **One-boot coverage:** validate + soak both run early in the demo — confirm both complete + their
   markers are in the one log before the timeout (validate ran ~line 3400, soak finished ~earlier than
   P4b's standalone since it's the same early cluster; the run-soak 280s window held both in P4b's boot —
   reuse that evidence). If the combined run is too long, the runner can use a longer timeout.
2. **Cert honesty:** the cert must NOT claim "24h validated" — it is a scaled proxy. Every claim cites a
   measured marker; the limits section is mandatory.
3. **Runner robustness:** `pillar4-validate.sh` must `rm sotfs.img` + build first (binstore-persist), and
   gate on BOTH sub-gates (not just one). No false-green.
4. **No new code regression:** P4c adds NO orch/sotshell C — only a host script + a doc. The boot uses
   the already-shipped P4a+P4b. So the only gate is "the combined runner reproduces both PASSes".

## Scope (out)
- KVM-capable GitHub CI runner (infra pozo — no /dev/kvm; documented).
- The literal 24h run + the client-vspace residual fix (P-future).
- A heavier (Tier-2/Wayland) soak workload.

## Closure
Super-PR → `v0.77.0-p4c-cert` + tag (divergence guard). Memory: `project_pillar4_validation` (P4c: the
runner + cert; Pillar 4 COMPLETE per the decomposition — all 3 sub-projects shipped) +
`project_v1_0_manifesto` (Pillar 4 ↑; the validation pillar now has a reproducible cert). **This closes
the operator overnight directive (finish P4).**

# Pillar 4 · P4b — Soak loop + stability-over-time · Design

**Date:** 2026-06-03
**Branch:** `p4b-soak-stability` (off `main` = v0.75.0, 2022bee)
**Pillar:** 4, sub-project 2 of 3 (P4a harness ✓ → **P4b soak/stability** → P4c CI+cert).
**Status:** design → plan → 5-critic adversarial review → subagent execution → super-PR
**Effort:** ultracode. Operator chose "P4b tractable core" — periodic stats + leak-over-time drift gate +
an N×-scaled soak proxy; **DEFER** the literal-24h run + the client-vspace-bookkeeping zero-leak residual.

---

## Goal

Turn P4a's one-shot concurrent run into a **soak that proves stability over time** at a credibly-scaled
duration: (1) orch emits **periodic health stats** during a sustained spawn workload; (2) a host
**leak-over-time drift gate** parses those stats, computes the per-iteration resource drift, and projects
it; (3) an **N×-scaled soak loop** (a bounded 24h *proxy*, not a literal 24h) runs the workload and the
gate asserts the runtime survives N iterations with **bounded drift** (the arena model's O(1) wholesale
reclaim → no arena leak; the only residual is the documented client-vspace bookkeeping, reported not
fixed). The literal 24h + the residual *fix* are out of scope (P2b follow-up / infra).

## Background (verified against source)

- **The soak loop exists:** `cmd_churn` (sotshell main.c:1999, `CHURN_M=250`) drives a synchronous
  `[churn] iter i/250 spawn=OK rc=R` loop — each iter is an `ORCH_OP_SPAWN` of `hello-linux.bin`; orch
  `sotbox_init`s + runs `orch_fault_loop` to that child's exit, then the next. STOPs at the first
  `rc!=0` (the exhaustion point K). P2a's arena+revoke raised K from 104 to ≥2000 (churn 250/250 passes
  wide). This IS the soak primitive.
- **Stability accessors that EXIST:** `sotbox_arena_pool_count_free()` (arena.c:163 — # free arenas of 8)
  and `sotbox_alive_count()` (sotbox_table.c:97 — live sotboxes). Both cheap, orch-side.
- **What's MISSING:** no periodic/wall-clock health emission (no `[stats]` heartbeat); **no orch-root
  allocman free-space watermark** — the metric that would quantify the client-vspace-bookkeeping leak
  (~10-15 frames/spawn on orch's ROOT vka, NOT arena-revoked; the true-zero-leak open from P2a). P2a
  measured the leak only as the *exhaustion point K* (spawn until `rc!=0`), never as a continuous slope.
- **The arena vs root-vka split (the leak model):** a sotbox's OWN objects come from its arena
  (revoked wholesale at reap → zero arena leak). But orch's ROOT vka allocs the client-vspace
  *bookkeeping* (page-table frames tracked by `g_parent_vspace` + the staging bump range) which is NOT
  arena-revoked → the residual drift. So the leak-over-time signal must watch the **root allocman**, not
  the arenas (which return to 8-free every reap).

## Architecture

### Component 1 — periodic health stats (`[stats]` heartbeat, orch-side)
A `static void orch_emit_stats(uint32_t iter)` in orch (where the accessors + the root allocman live),
emitting one line:
```
[stats] iter=%u free_arenas=%d/%d live_sotbox=%d root_free_4k=%ld tsc=%llu
```
- `free_arenas` = `sotbox_arena_pool_count_free()` / `SOTBOX_ARENA_MAX`.
- `live_sotbox` = `sotbox_alive_count()`.
- **`root_free_4k`** = the orch ROOT allocman's remaining free capacity in 4 KiB-equivalents — the leak
  watermark. **Source (implementer picks the cheapest available, in priority order):**
  (a) an allocman free-space query if one exists (grep allocman/utspace for a `*_num_free`/watermark);
  (b) else a **counted-alloc wrapper**: a `g_root_frames_inflight` counter (orch increments when its ROOT
  vka backs a client-vspace frame in `create_client_vspace`/the bookkeeping path, decrements at reap) —
  this DIRECTLY measures the residual; (c) else, as a documented fallback, omit `root_free_4k` and rely
  on the exhaustion-point method (Component 3) — but (a)/(b) are strongly preferred for a real slope.
- Emitted from the soak loop every `STATS_EVERY` iters (e.g. 25) + once at start + once at end. Uses
  `printf` (line-buffered) ALONE on the line (the serial_putc interleave gotcha — never mix).

### Component 2 — N×-scaled soak loop (the 24h proxy)
- Raise the soak iteration count to a credible proxy: a `cmd_soak` (or a parameterized churn) that runs
  `SOAK_N` iterations (e.g. 1000 — ~4× the current churn; bounded so the boot still finishes in-sandbox),
  calling `orch_emit_stats` every `STATS_EVERY`. **Honest framing:** 1000 spawns is a *scaled proxy*,
  NOT 24h; the gate reports the measured per-iter drift and *projects* the 24h headroom rather than
  running it. (A literal 24h = millions of spawns, not iterable here — explicitly out of scope.)
- Reuse the proven churn spawn path (hello-linux.bin, sequential spawn+reap). Keep `cmd_churn` (250) as
  the fast regression; `cmd_soak` (1000 + stats) is the soak. A `"soak"` demo entry placed EARLY (the
  P4a binstore/positioning lesson — a late entry times out behind the live-drain tail).
- **Log volume:** the soak + the existing demo flood + live-drain make a long log; `STATS_EVERY=25`
  keeps the stats sparse + greppable. The host gate reads only the `[stats]`/`[churn]`/`[soak]` lines.

### Component 3 — host leak-drift gate (`scripts/soak.sh`)
- Boot the soak (`just run-soak` — cloned from run-validate), then parse the serial:
  1. **Survival:** `[soak] N/N survived` (no `rc!=0` exhaustion before N) — the runtime is immortal over
     the proxy.
  2. **Arena no-leak:** every `[stats]` shows `free_arenas` returning to `SOTBOX_ARENA_MAX` between
     spawns (the arena model reclaims wholesale — no arena drift) and `live_sotbox` returning to baseline.
  3. **Leak DRIFT:** from the `root_free_4k` (or `frames_inflight`) samples, compute the slope (linear
     regression or first-vs-last / N) = **frames/iter**. Gate: the slope is bounded (≈0 for the
     arena-backed objects; any positive slope = the documented client-vspace residual). REPORT the
     measured frames/iter + the projected exhaustion (root_free_4k / slope) → "headroom = M iters
     (≈ H hours at the soak rate)". PASS if the slope projects to **>> the proxy horizon** (or is flat);
     a steep slope that would exhaust within a real 24h is a documented FINDING, not necessarily a FAIL
     (the residual is known) — the gate's job is to *quantify + surface* it, log what it found.
  4. Regression-delta green; no root fault.
- Emits `scripts/soak-report.txt` (the slope + projection + survival). Exit 0 on survival + bounded-or-
  documented drift.

## Verification — the gate (controller, regression-delta vs v0.75.0)
`just run-soak` → `scripts/soak.sh /tmp/p4b.log`:
- `[soak] 1000/1000 survived` (no exhaustion); `[stats]` lines show free_arenas==8 + live_sotbox→baseline
  between spawns (no arena leak); the computed **frames/iter drift** is reported + projected to 24h.
- The host gate PASSES on survival + a *quantified* drift (flat or documented-residual), and PRINTS the
  leak slope + projection (the deliverable — a real stability-over-time number, the first the project has
  beyond the binary exhaustion-point K).
- Regression: churn 250/250 still passes (cmd_churn untouched); the P4a `validate` gate unaffected;
  `0xc02f`/`invisible=YES`; no root abort.

## Risks (for the 5-critic adversarial review)
1. **The `root_free_4k` watermark source** — the crux. Does allocman expose a free-space query? If not,
   the counted-alloc wrapper (b) must hook the RIGHT path (orch's ROOT vka client-vspace bookkeeping,
   NOT the arena vka — instrumenting the arena would show zero, missing the residual). Critics: verify
   the wrapper measures the residual leak, not nothing. If neither (a) nor (b) is cheap, fallback (c)
   (exhaustion-point only) is honest but weaker — flag it.
2. **Scaled-proxy honesty** — 1000 spawns ≠ 24h. The spec/gate must NOT claim "24h validated"; it claims
   "survived a 1000-spawn proxy + measured the drift + projected 24h". Critics ensure no over-claim.
3. **Boot/timeout** — 1000 sequential spawn+reap iters + the demo + flood: does it finish in the QEMU
   window? Each spawn is ~ms; 1000 ≈ seconds of orch work but the per-iter serial + flood inflate it.
   May need `SOAK_N` tuned down (500) or the soak run as a *dedicated* early demo step. Boot-test.
4. **Log volume** — a 1000-iter soak + live-drain → a huge log; `STATS_EVERY` + grepping only the stats
   lines mitigates, but confirm the gate doesn't choke + the markers survive truncation.
5. **Drift-gate soundness** — frames/iter from sparse samples: enough points (1000/25 = 40 samples) for a
   slope? Noise from the concurrent flood/other-sotbox activity? The gate must distinguish a real leak
   slope from sampling noise (e.g. require a monotone trend, or report the raw samples).
6. **`cmd_soak` must not perturb churn/validate** — keep cmd_churn (250) as-is; the soak is additive.
7. **Don't fix the residual** — Component must MEASURE + REPORT the client-vspace leak, not attempt the
   re-architecture (that's the deferred pozo). A drift that projects to <24h is a logged finding.

## Scope (out)
- The literal 24h run (millions of spawns — not iterable in-sandbox).
- The client-vspace-bookkeeping zero-leak FIX (orch parent-vspace per-arena re-architecture — the P2a/P2b
  follow-up pozo). P4b MEASURES it; P-future fixes it.
- The lazy-mmap (D3 libcrypto) global-vka leak, network-flood DoS, 10k-scale (P2 follow-ups).
- KVM-capable CI runner + the verified cert → P4c.
- Soaking the 3-malware VALIDATE workload (vs hello-linux churn) — the churn spawn is the proven,
  cheap soak primitive; malware-soak adds little drift signal. (Could be a P4b stretch if cheap.)

## Closure
Super-PR → `v0.76.0-p4b-soak` + tag (divergence guard). Memory: `project_pillar4_validation` (P4b:
periodic stats + leak-drift gate + scaled soak; the watermark source + the measured frames/iter) +
`project_v1_0_manifesto` (Pillar 4 ↑). If the soak surfaces a concrete client-vspace drift number, note it
in [[project_pillar2_runtime]] (the residual now has a measured rate, not just "~10-15 frames/spawn").

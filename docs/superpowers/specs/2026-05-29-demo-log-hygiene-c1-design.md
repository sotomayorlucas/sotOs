# Arc C1 · demo log hygiene

> **Status**: Approved design (autonomous — decisions documented here per the operator's standing authorization to run B/C1/C2 straight through).
> **Tag candidate**: `v0.38.0-loghygiene` (confirm at closure).
> **Arc**: C1 of the demo-hardening set (A loader · B reaper · **C1 log hygiene** · C2 demo mode). Addresses demo-feedback items **#2, #5, #6, #8, #12, #13** — all are wording / observability changes to the serial output, no behavioural logic change (the mmap item only coalesces log lines).

## 1 · Goals · Scope · Non-goals

### 1.1 Why

The boot/demo serial output is the product surface in a live demo. Six lines currently mislead or under-explain:

1. **#2** — the STO local-fallback path logs `(local · STO server error)` — it is a *designed* fallback (server returned 0 → use the local tx counter), not an error; "error" reads as a bug.
2. **#13** — planted honey credentials (`/honey-aws-creds`) look like real leaked AWS keys (`AKIA…`/`…EXAMPLEKEY`); a viewer can't tell they are intentional canaries.
3. **#5** — a trust-tier promotion logs `[sentinel] pid=N reply-driven promote Tier 0 → 1` but the *meaning* of the tiers (and that this is a trust transition) isn't spelled out.
4. **#6** — nothing states the **deception policy**: that `/honey-*` + planted creds are fake tripwires and real secrets are untouched. A viewer can't distinguish "the OS is lying on purpose" from "the OS leaked data".
5. **#12** — the Ricci line `[ricci] op=… mean_k=… min_k=…` is raw numbers with no human interpretation of what the curvature means.
6. **#8** — file-backed `mmap` prints **two** lines per call (entry + ok); Python/busybox startup floods the log and buries the interesting events.

### 1.2 Scope

| # | File · line | Change |
|---|---|---|
| #2 | `src/lucas/sto_local.c` (×2) | `(local · STO server error)` → `(local fallback · no STO server reply)` |
| #13 | `src/lucas/backends_sotfs.c` (honey plant) | Make the planted creds unambiguous canaries: a `# SOTOS CANARY — FAKE tripwire credentials, not real secrets` header + `AKIAFAKECANARY…` / `FAKEcanary…` values. **Keep the field names** (`aws_access_key_id` / `aws_secret_access_key`) so the `sotShell·grep aws_access` gate still finds a line. The `sotFS-ζ·plant` gate matches the *value* `AKIA1234567890DEADBEEF` → **update it** to the new canary value in lockstep. |
| #5 | `src/lucas/sentinel.c` + a small tier-label helper | **Add** a companion human line after the existing (gate-matched, kept-as-is) `[sentinel] … reply-driven promote Tier X → Y`: `[trust] pid=N Tier X→Y (untrusted→suspect) · sentinel rule fired`. Additive → no gate breaks. |
| #6 | `src/orch/bootstrap.c` (deception init region) | One-time boot banner: `[deception] policy · /honey-* + planted creds are FAKE canaries (tripwires) · real secrets untouched · ghost/shadow functors serve lies to Tier-2 sotboxes`. |
| #12 | `src/sotfs/ricci.c` (`sotfs_ricci_on_commit`) | Append a human interpretation to the `[ricci]` line: `· <tight cluster / tree-like backbone / fragmenting — bridges forming>` keyed on `mean_k`. |
| #8 | `src/lucas/handlers_mem.c` (file-backed mmap) | Coalesce the per-call entry + ok into **one** line (preserve fd/offset/len/prot/flags + pages/seeded); error-path diagnostics unchanged. Halves mmap log volume. |

### 1.3 Non-goals (→ C2 / later)

- **Phase labels, separate guest-stdout vs system-trace channels, incident summary, sotctl incident command, demo seed, baseline-vs-payload, integrity check, bounded-claims** — all C2 (demo mode). C1 is *only* the per-line wording/volume hygiene.
- **No change to deception behaviour** — the honey content stays a working bait (a Tier-2 read still trips the sentinel); only its *appearance* is made obviously-fake. The `SENTINEL·recon-credread`/sentinel-test gates match the *path* (`/honey-aws-creds`) and stay green; the `sotFS-ζ·plant` gate matches the credential *value* and is updated to the new canary value (§2.1).
- **No new gates required** — these are wording changes; the one body-matching gate (`sotFS-ζ·plant`) is updated in lockstep (§2.1, §4).

---

## 2 · Architecture

All six are localized edits to existing `printf`s plus one tiny helper (`sentinel_tier_name(int)` returning `"untrusted"/"suspect"/"hostile"`), and one boot banner. No data structures, no IPC, no control-flow changes. The mmap change merges two prints into one (drops the standalone entry line, enriches the ok line) so no information is lost.

### 2.1 Gate coupling (verified by grep)

- **#5 — keep, don't replace.** Two gates match the promotion line: `SENTINEL·test·tier1` and `SENTINEL·graded-tier1` (both in `smoke-procd.sh`, pattern `\[sentinel\] pid=[0-9]+ reply-driven promote Tier 0 → 1`). The fix is **additive** — the `[sentinel]` line stays verbatim (both gates keep passing) and a new `[trust]` companion line is emitted after it. No gate edit needed for #5.
- **#13 — one gate matches the value.** `sotFS-ζ·plant` (`smoke-l1-l8.sh:76`) matches the literal `AKIA1234567890DEADBEEF`; the canary rewording **updates that gate** to the new value. A second gate (`sotShell·grep`, l1-l8:110) matches the grep *command echo*, not the body — unaffected (we keep the `aws_access_key_id` field name so the grep still returns a line).
- **#12 — append-safe.** `sotFS-η·ricci` matches `\[ricci\] op=sotfs:.* mean_k=` (the head); the interpretation is appended after `min_k=…`, so the gate still passes.
- **#2 / #6 / #8 — gate-free.** No gate matches the STO-fallback text, the deception banner, or the mmap lines (grep-confirmed).

---

## 3 · Components and ownership

| Unit | File(s) | Item |
|---|---|---|
| STO fallback wording | `src/lucas/sto_local.c` | #2 |
| Canary honey content | `src/lucas/backends_sotfs.c` | #13 |
| Trust-transition line + tier-name helper | `src/lucas/sentinel.c` | #5 |
| Deception policy banner | `src/orch/bootstrap.c` | #6 |
| Ricci human interpretation | `src/sotfs/ricci.c` | #12 |
| mmap log coalescing | `src/lucas/handlers_mem.c` | #8 |
| Gate updates | `scripts/smoke-procd.sh`, `scripts/smoke-l1-l8.sh` | #5 |

---

## 4 · Testing

- **Step 0 (pre-flight grep):** confirm which gates match each changed line (`grep -rn "<old text>" scripts/`). Only the tier-promotion line is gate-matched → update it; the rest are free.
- **Regression-delta on a fresh image:** `SENTINEL·graded-tier1` still PASS under the new `[trust]` wording; `SENTINEL·recon-credread` (matches the `/honey-aws-creds` *path*) still PASS; `RWBIN·*`, `MIGRAR·*`, `REAPER·selftest`, `PROCD·fork·*` unregressed.
- **Eyeball the serial log:** the deception banner appears once at boot; the `[ricci]` line carries an interpretation; mmap emits one line per call; no `(STO server error)` or raw-looking `AKIA…EXAMPLEKEY` string remains.

---

## 5 · Phasing (→ implementation plan)

~2 PRs, stacked, super-PR squashed to main on close:

1. **All six wording/volume edits + gate update** — small, cohesive, one PR (each item is 1–3 lines; the only cross-file coupling is the tier-promotion gate). Build + fresh-image smoke: `SENTINEL·graded-tier1` green under the new wording, no regression.
2. **Closure** — HORIZON (C1 done) + CHANGELOG; tag `v0.38.0-loghygiene`.

---

## 6 · Architectural risks

1. **Breaking a smoke gate by changing a matched line (#5)** — the tier-promotion line is gate-matched. *Mitigation: §2.1 + §4 step 0 — update `smoke-procd.sh` + `smoke-l1-l8.sh` in the same PR; verify `SENTINEL·graded-tier1` green post-change.*
2. **Canary rewording weakening the bait (#13)** — *Mitigation: the bait mechanism keys on the path + read-count, not the body; the body change is cosmetic and the `SENTINEL·recon-credread` gate (path-based) stays green.*
3. **mmap coalescing dropping info needed elsewhere (#8)** — *Mitigation: fold all entry-line fields into the ok line; error paths keep their own lines; no gate matches mmap lines.*

---

## 7 · Self-review · spec coverage

| Requirement (§1.2) | Section |
|---|---|
| #2 STO fallback wording | §1.2, §3 |
| #13 canary honey content | §1.2, §3, §6.2 |
| #5 trust transition + gate update | §1.2, §2.1, §3, §6.1 |
| #6 deception policy banner | §1.2, §3 |
| #12 ricci human interpretation | §1.2, §3 |
| #8 mmap log coalescing | §1.2, §3, §6.3 |
| C2 items deferred | §1.3 |
| closure + tag | §5 |

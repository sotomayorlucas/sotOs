# Arc C1 · demo log hygiene — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development or executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Six serial-output wording/volume edits so the demo reads honestly (STO fallback, canary creds, trust transition, deception policy, ricci interpretation, mmap coalescing).

**Architecture:** Localized `printf` edits + one tier-name helper + one boot banner. No logic/IPC/data-structure changes (mmap edit only merges two log lines). One gate value updated (`sotFS-ζ·plant`); the trust line is additive so its two gates stay green.

**Tech Stack:** C · seL4 · `src/lucas/{sto_local,sentinel,backends_sotfs,handlers_mem}.c`, `src/sotfs/ricci.c`, `src/orch/bootstrap.c`, `scripts/smoke-l1-l8.sh`.

---

### Task 1: Six wording/volume edits + gate update (PR1)

**Files:** Modify `src/lucas/sto_local.c`, `src/lucas/backends_sotfs.c`, `src/lucas/sentinel.c`, `src/orch/bootstrap.c`, `src/sotfs/ricci.c`, `src/lucas/handlers_mem.c`, `scripts/smoke-l1-l8.sh`.

- [ ] **Step 1 (#2): STO fallback wording** — `src/lucas/sto_local.c`, replace both `(local · STO server error)` with `(local fallback · no STO server reply)` (the two BEGIN printfs).

- [ ] **Step 2 (#13): canary honey creds** — `src/lucas/backends_sotfs.c`, the `aws_creds` block. Keep field names; change values + add a canary header:

```c
    const char *aws_creds =
        "# SOTOS CANARY · FAKE tripwire credentials · NOT real secrets\n"
        "[default]\n"
        "aws_access_key_id = AKIAFAKECANARY0SOTOS\n"
        "aws_secret_access_key = FAKEcanary/sotOsTripwire/notARealSecret00\n"
        "region = us-east-1\n";
```

And `/honey-readme.txt`:

```c
    const char *readme =
        "note: SOTOS CANARY · this file + the creds beside it are FAKE bait\n"
        "owner: canary@sotos.invalid\n";
```

- [ ] **Step 3 (#13 gate): update `sotFS-ζ·plant`** — `scripts/smoke-l1-l8.sh`, change the matched value:

```bash
  "sotFS-ζ·plant:AKIAFAKECANARY0SOTOS"
```

- [ ] **Step 4 (#5): trust-transition companion line** — `src/lucas/sentinel.c`. Add a tier-name helper above `sentinel_apply_reply_tier`:

```c
static const char *sentinel_tier_name(int t) {
    switch (t) {
        case 0:  return "untrusted";
        case 1:  return "suspect";
        case 2:  return "hostile";
        default: return "?";
    }
}
```

Keep the existing `[sentinel] … reply-driven promote Tier %d → %d` printf verbatim (gate-matched), and add immediately after it:

```c
        printf("[trust] pid=%d Tier %d→%d (%s→%s) · sentinel rule fired\n",
               st->fake_pid, st->tier, target,
               sentinel_tier_name(st->tier), sentinel_tier_name(target));
```

(Note: this line is emitted *before* `lucas_set_tier`, so `st->tier` is still the old tier — same as the existing line.)

- [ ] **Step 5 (#6): deception policy banner** — `src/orch/bootstrap.c`, in the deception-init region (near the `dns_lookup(0, "malicious-c2.example.", …)` seed), add a one-time banner:

```c
    printf("[deception] policy · /honey-* + planted creds are FAKE canaries "
           "(tripwires) · real secrets untouched · ghost/shadow functors serve "
           "lies to Tier-2 sotboxes\n");
```

- [ ] **Step 6 (#12): ricci human interpretation** — `src/sotfs/ricci.c`, `sotfs_ricci_on_commit`. Compute an interpretation from `mean_k` and append it to the `[ricci]` line (keep `op=… mean_k=… min_edge=… min_k=…` head unchanged for the gate):

```c
    const char *interp = (mean_k >  0.5) ? "tight cluster (healthy structure)"
                       : (mean_k < -0.5) ? "fragmenting · bridges forming (watch)"
                       :                   "tree-like backbone (normal)";
    printf("[ricci] op=%s mean_k=%s%d.%03d min_edge=%d min_k=%s%d.%03d · %s\n",
           op_name,
           mean_sign, mean_abs / 1000, mean_abs % 1000,
           min_edge_id,
           min_sign, min_abs / 1000, min_abs % 1000,
           interp);
```

(Replaces the existing `[ricci]` printf — same fields + a trailing `· <interp>`.)

- [ ] **Step 7 (#8): coalesce mmap logs** — `src/lucas/handlers_mem.c`. Remove the standalone entry print (`[mmap] file-backed pid=%d fd=%d offset=%lu len=%lu prot=0x%lx flags=0x%lx`) and fold its fields into the success line so each successful file-backed mmap emits ONE line:

```c
    printf("[mmap] file-backed ok · pid=%d fd=%d off=%lu len=%lu prot=0x%lx flags=0x%lx · vaddr=0x%lx pages=%zu seeded=%zu bytes\n",
           <pid>, <fd>, <offset>, <len>, <prot>, <flags>, vaddr, pages, seeded);
```

(Thread the entry-line args down to the success print; error-path `[mmap]` lines unchanged. Exact arg names per the function locals — confirm at edit time.)

- [ ] **Step 8: Build + fresh-image smoke**

Run: `rm -f build/images/sotfs.img && just build` then `bash scripts/smoke-l1-l8.sh` + `bash scripts/smoke-procd.sh`.
Expected: `sotFS-ζ·plant` PASS (new value), `sotFS-η·ricci` PASS (head unchanged), `SENTINEL·test·tier1` + `SENTINEL·graded-tier1` PASS (line kept), `sotShell·grep` PASS; regression-delta clean.

- [ ] **Step 9: Commit**

```bash
git add src/lucas/sto_local.c src/lucas/backends_sotfs.c src/lucas/sentinel.c \
        src/orch/bootstrap.c src/sotfs/ricci.c src/lucas/handlers_mem.c scripts/smoke-l1-l8.sh
git commit -m "feat(loghygiene): honest demo serial output (Arc C1 PR1)"
```

---

### Task 2: Closure (PR2)

**Files:** Modify `CHANGELOG.md`, `docs/HORIZON.md`.

- [ ] **Step 1: CHANGELOG** — `## [v0.38.0-loghygiene] · 2026-05-29` after `[Unreleased]`: the six items + the gate value update; note these are observability-only (no behaviour change).

- [ ] **Step 2: HORIZON** — add a demo-hardening row / note C1 done (`v0.38.0-loghygiene`).

- [ ] **Step 3: Commit + super-PR squash to main + tag** — message `feat(loghygiene): honest demo serial output · v0.38.0-loghygiene · super-PR`, annotated tag `v0.38.0-loghygiene`, push main + tag, prune the arc.

---

## Self-Review

- **Spec coverage:** all six items (§1.2) have a step; the gate coupling (§2.1) is handled (#5 additive, #13 gate updated, #12 append-safe). ✓
- **No placeholders:** every step has concrete text except the mmap arg names (flagged "confirm at edit time" — the locals are read before editing). ✓
- **Type consistency:** `sentinel_tier_name(int)` returns `const char *`, used in the `%s` slots; `interp` is `const char *`. ✓

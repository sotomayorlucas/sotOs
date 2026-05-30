# procd readers — lucas/fork consult procd · Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the safe hot-path readers (`getppid`, phantom detection in `wait4`/`kill`/`fork.c`) consult procd's authoritative `proc_t` via a bounded, slot-direct accessor over `g_procd_shm_ro`, without the ~3× scan slowdown and without breaking the getsid/getpgid anti-fingerprinting deception.

**Architecture:** A NEW perf-safe accessor (`lucas_proct_load` / `lucas_proct_find_fake_pid`) reads procd's RO cross-mapping at `g_procd_shm_ro` (already mapped into orch's vspace; lucas handlers run there). `g_procd_shm_base` stays 0, so the existing `lucas_procd_view_*` functions — still used only by `getsid` — keep returning the randomized `display_pid` by construction. Every accessor failure falls back to today's exact legacy behavior.

**Tech Stack:** C (C11), seL4 (non-MCS x86_64), bounded seqlock reads, just + cmake + ninja, QEMU smoke.

**Spec:** `docs/superpowers/specs/2026-05-29-procd-readers-design.md`

**Risk posture:** Hot-path syscall code. Each task ends with build + fresh image + boot + serial-eyeball + regression-delta vs the v0.48.0 baseline (success = no new smoke FAILs + reaches clean poweroff = no slowdown). The accessor is added with a self-test FIRST (Task 1) for a deterministic positive proof, before any caller switches.

---

## Pre-flight invariants (verified during design)

- **lucas handlers run in orch's vspace.** A sotbox fault is dispatched to `lucas_handle_one_fault` inside orch, so handler code can read `g_procd_shm_ro` (mapped at `0x900000000` in orch's vspace). Confirmed by the WAL snapshot already reading the same memory from orch.
- **`g_procd_shm_ro`** is a non-static global defined in `src/orch/main.c` (set at BOOTSTRAP from `bs.procd_shm_base`). lucas/fork reference it via `extern void *g_procd_shm_ro;`.
- **`st->procd_slot`** is reliable (non-zero) for live sotboxes (`src/lucas/state.h`; set at `src/orch/main.c:816,1670`, `src/orch/fork.c:446`); `0` only on rare announce failure → accessor returns -1 → caller falls back.
- **`getppid` already has the `ppid != 0` guard** (`handlers_proc.c:705`) + `return 1` fallback, so procd's `ppid==0` (init / `caller_slot=0`) maps to `1` automatically. No new mapping logic needed.
- **`getsid` is the only SHM-read anti-fingerprinting reader.** It calls `lucas_procd_view_load`/`_by_fake_pid` (gate on `g_procd_shm_base`=0 → `display_pid`). getpgid/getpgrp/setpgid/setsid use `orch_procd_*` IPC, NOT the SHM accessor — out of scope, untouched.
- **`procd_tier_load` (include/procd/shm.h:32) is UNBOUNDED** (`for(;;)`). fork.c's phantom-tier check (on the fork path) will use a new bounded variant.

---

## File Structure

| File | Action | Responsibility |
|------|--------|----------------|
| `include/lucas/procd_view.h` | Modify | Declare `lucas_proct_load`, `lucas_proct_find_fake_pid`, `lucas_proct_selftest`. |
| `src/lucas/procd_view.c` | Modify | The bounded, slot-direct accessor over `g_procd_shm_ro` + a one-shot self-test. Leaves the existing `g_procd_shm_base` functions intact (getsid carve-out). |
| `src/lucas/backends_sotfs.c` | Modify | Call `lucas_proct_selftest()` once at WAL-init (after `procd_wal_snapshot`, where the table is populated). |
| `src/lucas/handlers_proc.c` | Modify | Switch `getppid` (`:704`), `wait4` (`:593`), `kill` (`:1090,1093`) to the new accessor. `getsid` (`:817,819`) untouched. |
| `include/procd/shm.h` | Modify | Add `procd_tier_load_bounded`. |
| `src/orch/fork.c` | Modify | Phantom-tier check reads `g_procd_shm_ro` via the bounded tier load. |
| `scripts/smoke-procd.sh` | Modify | Add `PROCD·reader` gate (the self-test line). |
| `docs/HORIZON.md`, findings doc | Modify | Mark future-arc (1) reader-half shipped. |

---

## Task 0: Capture the regression baseline

**Files:** none (measurement).

- [ ] **Step 1: Build clean + fresh image + boot**

Run:
```bash
cd /home/lkz/sotOs
rm -f build/images/sotfs.img && just build 2>&1 | tail -3
just run-headless 160 /tmp/sotos-rd-baseline.log
```
Expected: returns within window; `[orch] POWEROFF · powering off` present (note the line count for the slowdown comparison).

- [ ] **Step 2: Record smoke fingerprint + getsid/getppid baseline behavior**

Run:
```bash
bash scripts/smoke-procd.sh > /tmp/smoke-rd-baseline.txt 2>&1; echo "exit=$?"
echo "PASS=$(grep -c PASS /tmp/smoke-rd-baseline.txt) FAIL=$(grep -c FAIL /tmp/smoke-rd-baseline.txt)"
grep FAIL /tmp/smoke-rd-baseline.txt | sort > /tmp/rd-baseline-fails.txt
grep -a "getppid ->\|getsid\|getpgid" /tmp/sotos-rd-baseline.log | head
```
Expected: a stable PASS/FAIL count (~110/9). **Save `/tmp/rd-baseline-fails.txt`** as the no-new-failures reference.

---

## Task 1: Add the bounded accessor + self-test (no caller switch yet)

**Goal:** Land the new perf-safe reader over `g_procd_shm_ro` and PROVE it reads procd's live table via a one-shot self-test — before any caller depends on it.

**Files:**
- Modify: `include/lucas/procd_view.h`
- Modify: `src/lucas/procd_view.c`
- Modify: `src/lucas/backends_sotfs.c`
- Modify: `scripts/smoke-procd.sh`

- [ ] **Step 1: Declare the new accessor in the header**

In `include/lucas/procd_view.h`, before the final `#endif`, add:
```c
/* procd-readers · perf-safe accessor over orch's DEDICATED RO view
 * (g_procd_shm_ro · set at BOOTSTRAP).  Distinct from lucas_procd_view_*
 * above (which gate on g_procd_shm_base, kept 0 so getsid stays on the
 * randomized display_pid · anti-fingerprinting).  Bounded seqlock, no
 * unbounded spin; slot-direct (no 256-scan) for lucas_proct_load. */
int lucas_proct_load(uint32_t slot, lucas_proc_view_t *out);
int lucas_proct_find_fake_pid(uint32_t fake_pid, lucas_proc_view_t *out);

/* One-shot boot self-test · prints the first live proc read via
 * g_procd_shm_ro, proving the accessor works.  Called once at WAL-init. */
void lucas_proct_selftest(void);
```

- [ ] **Step 2: Implement the accessor in procd_view.c**

In `src/lucas/procd_view.c`, add `#include <stdio.h>` to the includes (for the self-test `printf`), then append at the end of the file:
```c
extern void *g_procd_shm_ro;   /* orch's dedicated RO view · set at BOOTSTRAP */

#define LUCAS_PROCT_MAX_SPINS 64

static proc_t *proc_t_ro_at_slot(uint32_t slot) {
    if (slot == 0 || g_procd_shm_ro == NULL) return NULL;
    procd_shm_header_t *hdr = (procd_shm_header_t *)g_procd_shm_ro;
    if (hdr->magic != PROCD_SHM_MAGIC || slot >= hdr->table_n) return NULL;
    return (proc_t *)((uint8_t *)g_procd_shm_ro + hdr->table_ofs +
                       sizeof(proc_t) * slot);
}

int lucas_proct_load(uint32_t slot, lucas_proc_view_t *out) {
    if (out == NULL) return -1;
    proc_t *p = proc_t_ro_at_slot(slot);
    if (p == NULL) { view_clear(out); return -1; }

    for (int tries = 0; tries < LUCAS_PROCT_MAX_SPINS; ++tries) {
        uint64_t v1 = __atomic_load_n(&p->version, __ATOMIC_ACQUIRE);
        if (v1 & 1ull) { __builtin_ia32_pause(); continue; }
        out->fake_pid     = p->fake_pid;
        out->ppid         = p->ppid;
        out->pgid         = p->pgid;
        out->sid          = p->sid;
        out->tier         = (uint32_t)p->tier;
        out->functor_proc = p->functor_proc;
        out->state        = (uint8_t)p->state;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint64_t v2 = __atomic_load_n(&p->version, __ATOMIC_RELAXED);
        if (v1 == v2) { out->valid = 1; return 0; }
    }
    view_clear(out);   /* seqlock did not settle within the bound · fall back */
    return -1;
}

int lucas_proct_find_fake_pid(uint32_t fake_pid, lucas_proc_view_t *out) {
    if (out == NULL || fake_pid == 0 || g_procd_shm_ro == NULL) {
        if (out) view_clear(out);
        return -1;
    }
    procd_shm_header_t *hdr = (procd_shm_header_t *)g_procd_shm_ro;
    if (hdr->magic != PROCD_SHM_MAGIC) { view_clear(out); return -1; }
    uint32_t n = hdr->table_n;
    if (n > PROCD_MAX_PROCS) n = PROCD_MAX_PROCS;
    for (uint32_t i = 1; i < n; i++) {
        if (lucas_proct_load(i, out) == 0 &&
            out->valid && out->fake_pid == fake_pid &&
            out->state != PROC_STATE_FREE) {
            return 0;
        }
    }
    view_clear(out);
    return -1;
}

void lucas_proct_selftest(void) {
    if (g_procd_shm_ro == NULL) {
        printf("[lucas] proct self-test · g_procd_shm_ro NULL · skipped\n");
        return;
    }
    lucas_proc_view_t v;
    for (uint32_t slot = 1; slot < PROCD_MAX_PROCS; ++slot) {
        if (lucas_proct_load(slot, &v) == 0 && v.valid &&
            v.state != PROC_STATE_FREE) {
            printf("[lucas] proct self-test · slot=%u fake_pid=%u ppid=%u "
                   "tier=%u state=%u (read via g_procd_shm_ro)\n",
                   slot, v.fake_pid, v.ppid, v.tier, (unsigned)v.state);
            return;
        }
    }
    printf("[lucas] proct self-test · no live proc found\n");
}
```
(`view_clear`, `PROCD_MAX_PROCS`, `PROCD_SHM_MAGIC`, `proc_t` are already in scope via the existing includes.)

- [ ] **Step 3: Call the self-test once at WAL-init**

In `src/lucas/backends_sotfs.c`, immediately after the `procd_wal_snapshot()` call block (added in v0.48.0, right after `sotfs_wal_replay_apply`), add:
```c
    /* procd-readers · prove the bounded lucas accessor reads procd's live
     * table via g_procd_shm_ro (table is populated by now). One-shot. */
    {
        extern void lucas_proct_selftest(void);
        lucas_proct_selftest();
    }
```

- [ ] **Step 4: Add the smoke gate**

In `scripts/smoke-procd.sh`, after the `WAL·procd-mut` gate line, add:
```bash
  "PROCD·reader:\\[lucas\\] proct self-test · slot="
```

- [ ] **Step 5: Build**

Run:
```bash
cd /home/lkz/sotOs && just build 2>&1 | grep -iE "error|undefined ref|implicit" | head || true
```
Expected: clean compile/link.

- [ ] **Step 6: Boot + eyeball the self-test (positive proof)**

Run:
```bash
rm -f build/images/sotfs.img && just build 2>&1 | tail -1
just run-headless 160 /tmp/sotos-rd-t1.log
grep -a "proct self-test\|POWEROFF · powering off" /tmp/sotos-rd-t1.log | head
grep -a "cap fault\|vm fault\|rootserver.*at address" /tmp/sotos-rd-t1.log | head
```
Expected: `[lucas] proct self-test · slot=N fake_pid=N ppid=M tier=T state=S (read via g_procd_shm_ro)` (proves the bounded accessor reads procd's live table); clean poweroff; no rootserver fault.

- [ ] **Step 7: No-regression + new gate**

Run:
```bash
bash scripts/smoke-procd.sh > /tmp/smoke-rd-t1.txt 2>&1; echo "exit=$?"
grep -a "PROCD·reader" /tmp/smoke-rd-t1.txt
comm -13 /tmp/rd-baseline-fails.txt <(grep FAIL /tmp/smoke-rd-t1.txt | grep -v "PROCD·reader" | sort)
```
Expected: `PROCD·reader … PASS`; empty diff (no new failures excluding the brand-new gate).

- [ ] **Step 8: Commit**

```bash
git add include/lucas/procd_view.h src/lucas/procd_view.c src/lucas/backends_sotfs.c scripts/smoke-procd.sh
git commit -m "feat(procd-readers): bounded slot-direct accessor over g_procd_shm_ro + self-test

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: Switch getppid to the new accessor

**Goal:** `getppid` reads procd via the bounded accessor. Demo behavior is unchanged (procd's `ppid==0` for the single-child tree → the existing `ppid != 0` guard falls to `return 1`); the procd path goes live for the multi-gen case (future).

**Files:**
- Modify: `src/lucas/handlers_proc.c:704`

- [ ] **Step 1: Switch the load call**

In `src/lucas/handlers_proc.c::lucas_sys_getppid`, change the load (line ~704):
```c
    lucas_proc_view_t view;
    if (lucas_proct_load(st->procd_slot, &view) == 0 &&
        view.valid && view.ppid != 0) {
        printf("[lucas] getppid -> %u (via procd)\n", view.ppid);
        return (int64_t)view.ppid;
    }
    /* Fallback · report parent as init (pid 1). */
    return 1;
```
(Only `lucas_procd_view_load` → `lucas_proct_load`; everything else unchanged.)

- [ ] **Step 2: Build + boot + no-regression**

Run:
```bash
cd /home/lkz/sotOs && just build 2>&1 | grep -iE "error|undefined ref" | head || true
rm -f build/images/sotfs.img && just build 2>&1 | tail -1
just run-headless 160 /tmp/sotos-rd-t2.log
grep -a "getppid ->\|proct self-test\|POWEROFF · powering off" /tmp/sotos-rd-t2.log | head
bash scripts/smoke-procd.sh > /tmp/smoke-rd-t2.txt 2>&1
comm -13 /tmp/rd-baseline-fails.txt <(grep FAIL /tmp/smoke-rd-t2.txt | grep -v "PROCD·reader" | sort)
```
Expected: clean poweroff; getppid still returns a sane value (no crash); empty regression diff. (Note: in the single-child demo `getppid` returns 1 via the fallback because procd's `ppid==0`; the `(via procd)` line only appears for multi-gen — that's expected and documented.)

- [ ] **Step 3: Commit**

```bash
git add src/lucas/handlers_proc.c
git commit -m "feat(procd-readers): getppid reads procd's ppid via the bounded accessor

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 3: Switch wait4 + kill phantom detection to the new accessor

**Goal:** Activate procd-backed phantom-fork detection in `wait4`/`kill` (today no-ops because they gate on `g_procd_shm_base`=0). Falls back to legacy (`sotbox_reap` / slot-arithmetic) for non-phantoms.

**Files:**
- Modify: `src/lucas/handlers_proc.c:593` (wait4), `:1090,1093` (kill)

- [ ] **Step 1: wait4 phantom-check**

In `src/lucas/handlers_proc.c::lucas_sys_wait4` (line ~593), change:
```c
        if (lucas_proct_find_fake_pid((uint32_t)pid, &target_view) == 0 &&
            target_view.functor_proc == FPROC_PHANTOM_FORK) {
```
(Only `lucas_procd_view_by_fake_pid` → `lucas_proct_find_fake_pid`.)

- [ ] **Step 2: kill caller + target lookups**

In `src/lucas/handlers_proc.c::lucas_sys_kill` (lines ~1090, ~1093), change:
```c
    int have_caller = (lucas_proct_load(st->procd_slot, &caller) == 0);

    /* Try to resolve target via procd's fake_pid table. */
    int have_target = (lucas_proct_find_fake_pid((uint32_t)pid, &target_view) == 0);
```
(Only the two function names change; the phantom/Tier-2-lie logic + slot-arithmetic fallback below stay identical.)

- [ ] **Step 3: Build + boot + no-regression**

Run:
```bash
cd /home/lkz/sotOs && just build 2>&1 | grep -iE "error|undefined ref" | head || true
rm -f build/images/sotfs.img && just build 2>&1 | tail -1
just run-headless 160 /tmp/sotos-rd-t3.log
grep -a "wait4(pid=.*phantom\|kill(pid=.*phantom\|proct self-test\|POWEROFF · powering off" /tmp/sotos-rd-t3.log | head
bash scripts/smoke-procd.sh > /tmp/smoke-rd-t3.txt 2>&1
comm -13 /tmp/rd-baseline-fails.txt <(grep FAIL /tmp/smoke-rd-t3.txt | grep -v "PROCD·reader" | sort)
```
Expected: clean poweroff; empty regression diff. The phantom lines (`wait4(pid=…) phantom`, `kill(pid=…) to phantom slot`) fire only when the operator phantom-fork stage runs (not the unattended smoke) — verify by eyeball in an operator run if needed; their gates (`PROCD·fproc·*`) staying in the baseline FAIL set is NOT a regression (they were failing in the baseline too).

- [ ] **Step 4: Commit**

```bash
git add src/lucas/handlers_proc.c
git commit -m "feat(procd-readers): wait4 + kill phantom detection via the bounded accessor

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 4: fork.c phantom-tier reads g_procd_shm_ro (bounded)

**Goal:** The additive phantom-fork tier confirmation in `fork.c` reads procd's live table via `g_procd_shm_ro` with a bounded tier load (was gated on `g_procd_shm_base`=0 → dead).

**Files:**
- Modify: `include/procd/shm.h` (add bounded tier load)
- Modify: `src/orch/fork.c` (phantom-tier block + extern)

- [ ] **Step 1: Add a bounded tier load helper**

In `include/procd/shm.h`, immediately after `procd_tier_load` (line ~41), add:
```c
/* Bounded variant for hot-ish callers (e.g. the fork path) · returns the
 * tier on a settled read within `max_spins`, or PROC_TIER_0 on timeout
 * (caller treats that as "no Tier-2 signal" and uses its legacy source). */
static inline proc_tier_t procd_tier_load_bounded(const proc_t *p, int max_spins) {
    for (int i = 0; i < max_spins; ++i) {
        uint64_t v1 = __atomic_load_n(&p->version, __ATOMIC_ACQUIRE);
        if (v1 & 1ull) { __builtin_ia32_pause(); continue; }
        proc_tier_t t = p->tier;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint64_t v2 = __atomic_load_n(&p->version, __ATOMIC_RELAXED);
        if (v1 == v2) return t;
    }
    return PROC_TIER_0;
}
```

- [ ] **Step 2: Point fork.c's phantom-tier check at g_procd_shm_ro**

In `src/orch/fork.c`: change the existing `extern void *g_procd_shm_base;` (line ~56) to also declare the RO view — add alongside it:
```c
extern void *g_procd_shm_ro;   /* procd-readers · orch's RO view of procd's table */
```
Then in the phantom-tier block (lines ~215-224), replace the `g_procd_shm_base` reads with `g_procd_shm_ro` + the bounded load:
```c
    bool parent_is_tier2 = (parent->tier == 2);
    if (!parent_is_tier2 && parent->procd_slot != 0 &&
        g_procd_shm_ro != NULL) {
        procd_shm_header_t *hdr = (procd_shm_header_t *)g_procd_shm_ro;
        if (hdr->magic == PROCD_SHM_MAGIC &&
            parent->procd_slot < hdr->table_n) {
            proc_t *parent_pt = (proc_t *)((uint8_t *)g_procd_shm_ro +
                                             hdr->table_ofs +
                                             sizeof(proc_t) * parent->procd_slot);
            if (procd_tier_load_bounded(parent_pt, 64) == PROC_TIER_2) {
                parent_is_tier2 = true;   /* additive · never downgrades */
            }
        }
    }
```

- [ ] **Step 3: Build + boot + no-regression**

Run:
```bash
cd /home/lkz/sotOs && just build 2>&1 | grep -iE "error|undefined ref" | head || true
rm -f build/images/sotfs.img && just build 2>&1 | tail -1
just run-headless 160 /tmp/sotos-rd-t4.log
grep -a "phantom fork\|proct self-test\|POWEROFF · powering off" /tmp/sotos-rd-t4.log | head
grep -a "cap fault\|vm fault\|rootserver.*at address" /tmp/sotos-rd-t4.log | head
bash scripts/smoke-procd.sh > /tmp/smoke-rd-t4.txt 2>&1
comm -13 /tmp/rd-baseline-fails.txt <(grep FAIL /tmp/smoke-rd-t4.txt | grep -v "PROCD·reader" | sort)
```
Expected: clean poweroff; no rootserver fault; empty regression diff. fork.c's tier check is additive (OR with `parent->tier`), so demo phantom-fork behavior is unchanged or strictly more accurate.

- [ ] **Step 4: Commit**

```bash
git add include/procd/shm.h src/orch/fork.c
git commit -m "feat(procd-readers): fork.c phantom-tier confirmation reads procd (bounded)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 5: Anti-fingerprinting guard + docs + release prep

**Goal:** Prove the deception carve-out held (getsid/getpgid still randomized) and record the arc.

**Files:**
- Modify: `docs/HORIZON.md`, `docs/superpowers/specs/2026-05-29-procd-writer-gate-findings.md`

- [ ] **Step 1: Verify getsid/getpgid were NOT touched + stay randomized**

Run:
```bash
cd /home/lkz/sotOs
echo "=== getsid/getpgid must NOT call the new accessor ==="
grep -n "lucas_proct_load\|lucas_proct_find_fake_pid" src/lucas/handlers_proc.c
# Expected: matches ONLY in lucas_sys_getppid, lucas_sys_wait4, lucas_sys_kill —
# NOT in lucas_sys_getsid / getpgid / getpgrp / setsid.
echo "=== getsid still on the base-gated path (display_pid) ==="
sed -n '808,826p' src/lucas/handlers_proc.c | grep -n "lucas_procd_view_load\|lucas_procd_view_by_fake_pid\|display_pid"
```
Expected: the new accessor appears only in getppid/wait4/kill; getsid still calls `lucas_procd_view_*` (base 0) + `display_pid`. This is the anti-fingerprinting carve-out, confirmed mechanically.

- [ ] **Step 2: Eyeball that getsid/getpgid output is still randomized**

Run:
```bash
grep -a "getsid\|getpgid\|getpgrp\|display" /tmp/sotos-rd-t4.log | head
```
Expected: any session/pgid values shown are the randomized `display_pid` (large/random per `sotos_pid_display`), NOT small sequential procd `fake_pid`s. (If the demo doesn't exercise getsid, note that the mechanical check in Step 1 is the binding proof.)

- [ ] **Step 3: Update the findings doc + HORIZON**

In `docs/superpowers/specs/2026-05-29-procd-writer-gate-findings.md`, update the §SCOPED-OUT future-arc (1) entry to mark the **reader half SHIPPED**: getppid + phantom (wait4/kill/fork) now consult procd via the bounded `g_procd_shm_ro` accessor; getsid/getpgid stay on display_pid (anti-fingerprinting preserved); multi-gen ppid (caller_slot wiring) remains the only open reader item.

In `docs/HORIZON.md`, append to the procd-reaper row: the reader-arc shipped (bounded slot-direct accessor · no 3× slowdown · anti-fingerprinting intact).

- [ ] **Step 4: Commit**

```bash
git add docs/HORIZON.md docs/superpowers/specs/2026-05-29-procd-writer-gate-findings.md
git commit -m "docs(procd-readers): mark the reader half of future-arc (1) shipped

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

- [ ] **Step 5: Release (per the user's super-PR workflow · confirm before tagging)**

Squash the branch to main as a super-PR, tag `v0.49.0-procd-readers`, push, prune. Confirm with the user first.

---

## Self-review notes (author check, completed)

- **Spec coverage:** accessor (spec §Components) → Task 1; getppid (§Per-reader) → Task 2; wait4+kill phantom → Task 3; fork.c → Task 4; anti-fingerprinting carve-out (§Components/§Risks) → Task 5 Step 1-2 (mechanical + eyeball); perf (§Performance) → bounded `LUCAS_PROCT_MAX_SPINS`/`procd_tier_load_bounded` + slot-direct, verified by the "reaches poweroff" bar each task; non-goals (multi-gen ppid, getsid/getpgid, wait4/reap) → untouched by construction.
- **Type/name consistency:** `lucas_proct_load(uint32_t, lucas_proc_view_t*)`, `lucas_proct_find_fake_pid(uint32_t, lucas_proc_view_t*)`, `lucas_proct_selftest(void)`, `procd_tier_load_bounded(const proc_t*, int)`, `g_procd_shm_ro` — identical across header, impl, and all call sites. `lucas_proc_view_t` reused as-is.
- **No placeholders:** every code step shows the exact code; every test step a runnable command + expected serial output.
- **Carve-out integrity:** getsid keeps the old `lucas_procd_view_*` (base 0) → the new accessor is never reachable from getsid/getpgid; Task 5 Step 1 asserts this mechanically.
- **Honest verification caveat:** in the unattended single-child demo, getppid returns 1 either way and the phantom stage doesn't run — so the strong positive proof is the Task 1 self-test line; behavioral equivalence + no-slowdown + carve-out are the binding gates.

# Spec C · procd reaper · interim zombie-table hardening — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development or executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Make orch's zombie table evict the oldest entry on overflow (never lose the newest exit), with honest evicted-accounting and a deterministic boot self-test.

**Architecture:** Flat array `g_zombies[32]` + per-entry monotonic `seq`; `record_exit` fills first-free else overwrites the smallest-seq (oldest) waiting entry and bumps `g_zombies_evicted`. `reap`/`dump`/`has_children` are order-independent and unchanged. A bootstrap self-test proves over-capacity behaviour deterministically.

**Tech Stack:** C · seL4 · orch (`src/orch/sotbox_table.c`, `bootstrap.c`), `include/orch/sotbox.h`, `scripts/smoke-procd.sh`.

---

### Task 1: Ring + eviction + evicted counter (PR1)

**Files:**
- Modify: `src/orch/sotbox_table.c` (`MAX_ZOMBIES`, `g_zombies`, `sotbox_record_exit`)
- Modify: `include/orch/sotbox.h` (accessor decl)

- [ ] **Step 1: Enlarge the table + add `seq` + counters**

In `src/orch/sotbox_table.c`, replace the `MAX_ZOMBIES`/`g_zombies` declaration:

```c
/* Reaped-but-not-yet-waited-for table.  wait4(pid) pops from here.
 * L3a-T9 single-parent assumption; 32 slots give honest headroom so an
 * eviction is a rare, logged event rather than routine. */
#define MAX_ZOMBIES 32
static struct { int pid; int exit_code; bool waiting; uint64_t seq; } g_zombies[MAX_ZOMBIES];
static uint64_t g_zombie_seq     = 0;   /* monotonic insertion order */
static uint64_t g_zombies_evicted = 0;  /* total oldest-evictions (honest accounting) */
```

(Ensure `#include <stdint.h>` is present — `uint32_t` is already used in this file.)

- [ ] **Step 2: Evict-oldest on full in `record_exit`**

Replace `sotbox_record_exit` body:

```c
void sotbox_record_exit(int pid, int exit_code) {
    /* First free slot. */
    for (int i = 0; i < MAX_ZOMBIES; ++i) {
        if (!g_zombies[i].waiting) {
            g_zombies[i].pid       = pid;
            g_zombies[i].exit_code = exit_code;
            g_zombies[i].waiting   = true;
            g_zombies[i].seq       = ++g_zombie_seq;
            return;
        }
    }
    /* Full · evict the OLDEST waiting zombie (smallest seq) so the NEW exit is
     * never lost — the newest exit is the one most likely to be waited on. */
    int oldest = 0;
    for (int i = 1; i < MAX_ZOMBIES; ++i)
        if (g_zombies[i].seq < g_zombies[oldest].seq) oldest = i;
    ++g_zombies_evicted;
    printf("[sotbox] zombie table full · evicted oldest pid=%d (evicted %lu total) to record pid=%d\n",
           g_zombies[oldest].pid, (unsigned long)g_zombies_evicted, pid);
    g_zombies[oldest].pid       = pid;
    g_zombies[oldest].exit_code = exit_code;
    g_zombies[oldest].waiting   = true;
    g_zombies[oldest].seq       = ++g_zombie_seq;
}

uint64_t sotbox_zombies_evicted(void) { return g_zombies_evicted; }
```

- [ ] **Step 3: Declare the accessor** in `include/orch/sotbox.h` (near the other reaper decls):

```c
/* Arc B: total oldest-evictions from the zombie table (honest accounting). */
uint64_t        sotbox_zombies_evicted(void);
```

(Ensure `<stdint.h>` is included by `sotbox.h` or its includers — add it if not.)

- [ ] **Step 4: Build + boot-smoke**

Run: `rm -f build/images/sotfs.img && just build` (expect 44/44) then `bash scripts/smoke-procd.sh`.
Expected: existing reaper/PROCD gates unchanged (regression-delta); no new gate yet.

- [ ] **Step 5: Commit**

```bash
git add src/orch/sotbox_table.c include/orch/sotbox.h
git commit -m "feat(reaper): evict-oldest zombie ring + evicted counter (Spec C PR1)"
```

---

### Task 2: Deterministic boot self-test + gate (PR2)

**Files:**
- Modify: `src/orch/sotbox_table.c` (`sotbox_reaper_selftest`)
- Modify: `include/orch/sotbox.h` (selftest decl)
- Modify: `src/orch/bootstrap.c` (call the self-test near `binstore_selftest`)
- Modify: `scripts/smoke-procd.sh` (`REAPER·selftest` gate)

- [ ] **Step 1: Add the self-test** to `src/orch/sotbox_table.c` (after `sotbox_record_exit`):

```c
/* Deterministic over-capacity proof.  Runs at orch bootstrap BEFORE any
 * sotbox exits, on an empty table, and drains itself so the live table is
 * left pristine.  REAP_TEST_PID_BASE is far above any real fake_pid
 * (which is slot+1 <= SOTBOX_MAX_SLOTS) so synthetic pids never collide. */
#define REAP_TEST_PID_BASE 0x70000000
void sotbox_reaper_selftest(void) {
    uint64_t base_evicted = sotbox_zombies_evicted();
    int n = MAX_ZOMBIES + 2;                 /* 2 over capacity */
    for (int k = 0; k < n; ++k)
        sotbox_record_exit(REAP_TEST_PID_BASE + k, 0x100 + k);
    uint64_t evicted = sotbox_zombies_evicted() - base_evicted;
    int out = -1;
    int newest = REAP_TEST_PID_BASE + (n - 1);
    int got = sotbox_reap(newest, &out);
    bool newest_ok = (got == newest && out == (0x100 + (n - 1)));
    int drain = 0;
    while (sotbox_reap(-1, &drain) != -1) { /* pop all the test inserted */ }
    if (evicted == 2 && newest_ok)
        printf("[sotbox] reaper selftest OK · cap=%d · evicted 2 · newest reapable\n", MAX_ZOMBIES);
    else
        printf("[sotbox] reaper selftest FAILED · evicted=%lu newest_ok=%d\n",
               (unsigned long)evicted, (int)newest_ok);
}
```

- [ ] **Step 2: Declare it** in `include/orch/sotbox.h`:

```c
/* Arc B: deterministic over-capacity self-test (run at bootstrap). */
void            sotbox_reaper_selftest(void);
```

- [ ] **Step 3: Hook into bootstrap** — in `src/orch/bootstrap.c`, near the `binstore_selftest()` call, add:

```c
extern void sotbox_reaper_selftest(void);
sotbox_reaper_selftest();
```

- [ ] **Step 4: Add the gate** to `scripts/smoke-procd.sh` CHECKS array:

```bash
  # Arc B · zombie-table evict-oldest hardening · deterministic over-capacity proof
  "REAPER·selftest:\\[sotbox\\] reaper selftest OK · cap=32 · evicted 2 · newest reapable"
```

- [ ] **Step 5: Build + smoke**

Run: `rm -f build/images/sotfs.img && just build` then `bash scripts/smoke-procd.sh`.
Expected: `PASS · REAPER·selftest`; no regression in existing reaper gates.

- [ ] **Step 6: Commit**

```bash
git add src/orch/sotbox_table.c include/orch/sotbox.h src/orch/bootstrap.c scripts/smoke-procd.sh
git commit -m "test(reaper): deterministic over-capacity boot self-test + gate (Spec C PR2)"
```

---

### Task 3: Closure (PR3)

**Files:**
- Modify: `CHANGELOG.md` (v0.37.0-reaper entry)
- Modify: `docs/HORIZON.md` (procd-reaper row → interim done; note procd-authoritative GC still gated)

- [ ] **Step 1: CHANGELOG** — add a `## [v0.37.0-reaper] · 2026-05-29` entry after `[Unreleased]`: evict-oldest ring, evicted counter, MAX_ZOMBIES 8→32, deterministic self-test; note ppid-scoping + procd-authoritative GC deferred (writer-gate).

- [ ] **Step 2: HORIZON** — update the `procd reaper (Spec C)` status-table row to `Interim done · v0.37.0-reaper (orch zombie-table evict-oldest + honest accounting · procd-authoritative GC still gated on the procd writer-gate)`.

- [ ] **Step 3: Commit**

```bash
git add CHANGELOG.md docs/HORIZON.md
git commit -m "docs(reaper): closure · CHANGELOG + HORIZON (Spec C PR3)"
```

- [ ] **Step 4: Super-PR squash to main + tag** — `release` squash of the arc onto main, message `feat(reaper): interim zombie-table hardening · v0.37.0-reaper · super-PR`, annotated tag `v0.37.0-reaper`, push main + tag, prune the arc branch.

---

## Self-Review

- **Spec coverage:** PR1 = §1.2(1)(2)(3); PR2 = §1.2(4)+§4; PR3 = §5 closure. ppid/procd-GC deferral = §1.3 (noted in PR3 docs). ✓
- **No placeholders:** every code step has complete code. ✓
- **Type consistency:** `sotbox_zombies_evicted()`/`sotbox_reaper_selftest()` signatures match between `.c`, `.h`, and the bootstrap call; `seq`/counters are `uint64_t` throughout. ✓

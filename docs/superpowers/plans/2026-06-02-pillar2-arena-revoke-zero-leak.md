# Pillar 2 · Arena-Untyped + Revoke Zero-Leak Teardown — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make sotbox teardown leak-free so the runtime spawns+exits cells indefinitely, by allocating each sotbox's seL4 objects from one whole delegated untyped (an "arena") and reclaiming them wholesale with `seL4_CNode_Revoke` on reap.

**Architecture:** A custom minimal `vka_t` per arena (bump cslot allocator + `seL4_Untyped_Retype` from the arena untyped; `free` = no-op). orch reserves a small pool of whole delegated untypeds as arenas at bootstrap (held out of the main allocman). `sotbox_init` routes all of a sotbox's allocations through its arena vka; reap revokes the arena untyped (O(1) wholesale reclaim, `freeIndex` resets), returns it to the free-list.

**Tech Stack:** C, seL4 (`seL4_Untyped_Retype`, `seL4_CNode_Revoke`), seL4_libs `vka_t` interface, orch's allocman/bootstrap, the existing `cmd_churn`/`run-churn` harness.

**Branch:** `p2a-zero-leak-teardown` (HEAD `afff88b`; already carries the churn harness + the disabled `sotbox_destroy` machinery from the superseded manual-reclaim attempt).

**Spec:** `docs/superpowers/specs/2026-06-02-pillar2-arena-revoke-zero-leak-design.md`

**Verification model:** This is bare-metal seL4 orchestrator code — there is NO unit-test harness. "Tests" are **controller boot-gates** judged by **regression-delta vs v0.68.0** (per `project_sandbox_smoke_baseline` memory), NOT exit-0. Two gates: **S0** (revoke-premise smoke) and **D** (churn 250/250 + regression). The CONTROLLER runs every boot/verify; implementer subagents only edit + `just build` + commit.

**CAVEATS (apply to every boot/commit):**
- NEVER `pkill` the operator's QEMU — it holds the `sotfs.img` write lock. `run-churn` already omits the pkill. Check with `ps -C qemu-system-x86_64 --no-headers`; if one is running, report **BLOCKED**.
- Judge boots by **regression-delta** vs v0.68.0, not exit code.
- `LC_ALL=C grep -a` the serial (UTF-8 locale + truncated multibyte → plain grep returns empty).
- ONE call per boot/verify/commit.
- `*.bin` fixtures are prebuilt-committed (`hello-linux.bin` already bundled in orch's CPIO).

---

## File Structure

- **Create `src/orch/arena.h`** — `sotbox_arena_t` struct + the public API (`sotbox_arena_pool_add`, `sotbox_arena_acquire`, `sotbox_arena_revoke`, `sotbox_arena_pool_count_free`). One responsibility: the per-sotbox untyped arena + its custom vka. (No `g_active_arena_vka` — see the arena.h NOTE: orch's parent-vspace machinery is NOT arena-routed.)
- **Create `src/orch/arena.c`** — the custom `vka_t` function table, the free-list, acquire/revoke. ~200 lines.
- **Create `src/orch/arena_smoke.c`** (S0, throwaway — deleted in Task S0-cleanup) — the revoke-premise smoke driven from bootstrap.
- **Modify `src/orch/bootstrap.c`** — reserve arena untypeds (skip them in `allocman_utspace_add_uts`) + reserve arena cslot ranges (advance `free_start`) + `sotbox_arena_pool_init` + budget log. Also the S0 smoke call (Task S0), removed in S0-cleanup.
- **Modify `src/orch/spawn.c`** — `sotbox_init` acquires an arena + sets `st->vka` (after slot alloc) + a `goto fail:` single-exit that releases the arena. `orch_parent_new_pages`/`orch_parent_map_pages` are NOT touched (stay on `orch_vka()`).
- **Modify `src/lucas/state.h`** — `lucas_state_t` gains `struct sotbox_arena *arena;`.
- **Modify `src/orch/sotbox_table.c`** — rewrite `sotbox_destroy` to explicit-delete the badged EP then `sotbox_arena_revoke`.
- **Modify `src/orch/fault_loop.c`** — re-enable the `sotbox_destroy(slot)` call.
- **Modify `src/sotshell/main.c`** — `CHURN_M` 1000→250 (the gate target; loop still stops early on failure).
- **Modify `src/orch/CMakeLists.txt`** — add `arena.c` (and `arena_smoke.c` for S0) to the orch sources.

---

## Task S0: De-risk the load-bearing premise (revoke resets `freeIndex`)

**Why first:** The entire design rests on "`seL4_CNode_Revoke` on an untyped deletes all its children AND resets its `freeIndex` so it is fully re-retypeable." If false, stop and redesign. Throwaway code, removed in S0-cleanup. No commit until it passes.

**Files:**
- Create: `src/orch/arena_smoke.c`
- Modify: `src/orch/bootstrap.c` (call the smoke once, after the allocman is built), `src/orch/CMakeLists.txt`

- [ ] **Step 1: Write the smoke**

`src/orch/arena_smoke.c`:
```c
/* S0 · THROWAWAY · validates seL4_CNode_Revoke resets an untyped's freeIndex.
 * Allocate N frames directly from ONE untyped via seL4_Untyped_Retype, revoke
 * the untyped, repeat ROUNDS times. If revoke did NOT reset freeIndex, round 2's
 * retype fails "0 bytes". Pass = all ROUNDS fill N frames. Removed in S0-cleanup. */
#include <orch/sotbox.h>
#include <vka/vka.h>
#include <vka/capops.h>
#include <sel4/sel4.h>
#include <stdio.h>

extern vka_t *orch_vka(void);

void arena_smoke_run(void)
{
    vka_t *vka = orch_vka();
    /* Carve a dedicated 8 MiB untyped from the allocman to test against. */
    vka_object_t arena_ut;
    int err = vka_alloc_untyped(vka, 23 /* 8 MiB */, &arena_ut);
    if (err) { printf("[s0] FAIL: alloc_untyped err=%d\n", err); return; }

    const int N = 64, ROUNDS = 5;
    for (int r = 0; r < ROUNDS; ++r) {
        seL4_CPtr slots[64];
        cspacepath_t paths[64];
        int got = 0;
        for (int i = 0; i < N; ++i) {
            if (vka_cspace_alloc(vka, &slots[i]) != 0) break;
            vka_cspace_make_path(vka, slots[i], &paths[i]);
            int e = seL4_Untyped_Retype(arena_ut.cptr, seL4_X86_4K, 12,
                                        paths[i].root, paths[i].dest,
                                        paths[i].destDepth, paths[i].offset, 1);
            if (e != seL4_NoError) { vka_cspace_free(vka, slots[i]); break; }
            ++got;
        }
        printf("[s0] round %d: retyped %d/%d frames from arena untyped\n", r, got, N);
        /* Revoke the arena untyped → delete all children, reset freeIndex. */
        cspacepath_t up; vka_cspace_make_path(vka, arena_ut.cptr, &up);
        seL4_CNode_Revoke(up.root, up.capPtr, up.capDepth);
        /* The retyped caps are now deleted; free their cslots back. */
        for (int i = 0; i < got; ++i) vka_cspace_free(vka, slots[i]);
    }
    printf("[s0] DONE · if every round shows %d/%d, revoke resets freeIndex (premise OK)\n", N, N);
}
```

- [ ] **Step 2: Declare + call the smoke from bootstrap**

In `src/orch/bootstrap.c`, after the allocman is built and the sanity endpoint alloc succeeds (end of `orch_bootstrap_init`, before returning 0), add:
```c
    extern void arena_smoke_run(void);
    arena_smoke_run();   /* S0 · removed in S0-cleanup */
```

- [ ] **Step 3: Add to build**

In `src/orch/CMakeLists.txt`, add `arena_smoke.c` to the orch library/executable source list (same list that holds `bootstrap.c`/`spawn.c` — grep `bootstrap.c` to find it).

- [ ] **Step 4: Build**

Run: `just build`
Expected: clean (`build OK`).

- [ ] **Step 5: CONTROLLER boot-gate (no commit)**

Controller runs (NOT the implementer):
```bash
ps -C qemu-system-x86_64 --no-headers && echo BLOCKED || just run-churn 400 /tmp/s0.log
LC_ALL=C grep -a "\[s0\]" /tmp/s0.log
```
Expected: 5 rounds each `retyped 64/64 frames` + `DONE`. If round 2+ shows `< 64`, the premise is FALSE → STOP, escalate to redesign (do not proceed to Task A).

> Implementer note: Task S0 ends after Step 3 (build + the controller gate is run by the controller). Do not commit S0 — it is validated then removed in S0-cleanup. If you are the implementer, report DONE after the build succeeds and let the controller run the gate.

---

## Task A: Arena module (`arena.h` + `arena.c`)

**Files:**
- Create: `src/orch/arena.h`, `src/orch/arena.c`
- Modify: `src/orch/CMakeLists.txt`

- [ ] **Step 1: Write `src/orch/arena.h`**

```c
#ifndef SOTOS_ORCH_ARENA_H
#define SOTOS_ORCH_ARENA_H

#include <sel4/sel4.h>
#include <vka/vka.h>
#include <stdbool.h>
#include <stddef.h>

/* Per-sotbox arena: one WHOLE delegated untyped + a contiguous cslot range in
 * orch's CNode.  A custom minimal vka allocates the sotbox's objects from here;
 * sotbox_arena_revoke() reclaims everything in O(1) via seL4_CNode_Revoke. */
typedef struct sotbox_arena {
    seL4_CPtr  ut;            /* the whole arena untyped cap (orch cspace) */
    size_t     ut_size_bits;  /* its size_bits (>= SOTBOX_ARENA_MIN_BITS) */
    seL4_CPtr  cslot_base;    /* base of this arena's reserved contiguous cslot range */
    seL4_Word  cslot_n;       /* range size (SOTBOX_ARENA_CSLOTS) */
    seL4_Word  cslot_bump;    /* next free cslot offset; reset to 0 on revoke */
    vka_t      vka;           /* the vka_t handed to the sotbox (data = this struct) */
    bool       in_use;
} sotbox_arena_t;

#define SOTBOX_ARENA_MIN_BITS  23     /* 8 MiB · covers churn + busybox(1.1MB) + demos */
#define SOTBOX_ARENA_CSLOTS    768    /* 256 stack frames + ELF + PTs + objects + headroom */

/* Register one reserved arena (called by bootstrap once per reserved untyped).
 * ut = the delegated untyped cap; cslot_base = first cslot of its reserved range. */
void sotbox_arena_pool_add(seL4_CPtr ut, size_t ut_size_bits, seL4_CPtr cslot_base);

/* Pop a free arena (sets up its vka) or NULL if the pool is exhausted. */
sotbox_arena_t *sotbox_arena_acquire(void);

/* Reclaim EVERYTHING the arena holds: explicit caller must have already deleted
 * any NON-child caps living in the cslot range (e.g. the minted fault-EP copy),
 * then this revokes the untyped (deletes all children, resets freeIndex),
 * resets the cslot bump, and returns the arena to the free-list. */
void sotbox_arena_revoke(sotbox_arena_t *a);

int  sotbox_arena_pool_count_free(void);   /* diagnostics */

/* NOTE (adversarial review): we deliberately do NOT introduce a g_active_arena_vka
 * to route orch_parent_new_pages/map_pages through the arena.  Doing so would pull
 * orch's OWN persistent staging region (g_stage_base, 28 MiB) and orch-PML4
 * page-table intermediates (mapped at the monotonic, never-reset bump range) into
 * the arena untyped — revoke would then delete memory orch's own address space
 * references (blockers 1 & 2).  Only the CLIENT's own objects (allocated via
 * st->vka and mapped into the CLIENT vspace) are arena-backed.  orch's parent-vspace
 * bookkeeping + staging stay on orch_vka() (a small per-vspace bookkeeping residual
 * — NOT the K=104 frame leak; documented follow-up). */

#endif
```

- [ ] **Step 2: Write `src/orch/arena.c`**

```c
#include <orch/arena.h>
#include <orch/sotbox.h>
#include <vka/capops.h>
#include <sel4/sel4.h>
#include <stdio.h>
#include <string.h>

extern vka_t *orch_vka(void);   /* global allocman vka — used only for path-building + revoke */

#define SOTBOX_ARENA_MAX  SOTBOX_MAX_SLOTS

static sotbox_arena_t g_arenas[SOTBOX_ARENA_MAX];
static int            g_arena_count = 0;

/* --- the custom vka function table (data = sotbox_arena_t*) --- */

static int arena_cspace_alloc(void *data, seL4_CPtr *res)
{
    sotbox_arena_t *a = data;
    if (a->cslot_bump >= a->cslot_n) {
        printf("[arena] cspace exhausted (%lu/%lu)\n",
               (unsigned long)a->cslot_bump, (unsigned long)a->cslot_n);
        return -1;
    }
    *res = a->cslot_base + a->cslot_bump;
    a->cslot_bump++;
    return 0;
}

static void arena_cspace_make_path(void *data, seL4_CPtr slot, cspacepath_t *res)
{
    (void)data;
    /* cslots live in orch's CNode — delegate path construction to the global vka
     * so root/depth/guard match exactly. */
    vka_cspace_make_path(orch_vka(), slot, res);
}

static void arena_cspace_free(void *data, seL4_CPtr slot)
{
    (void)data; (void)slot;   /* no-op · reclaimed wholesale by revoke */
}

static int arena_utspace_alloc(void *data, const cspacepath_t *dest,
                               seL4_Word type, seL4_Word size_bits, seL4_Word *res)
{
    sotbox_arena_t *a = data;
    int e = seL4_Untyped_Retype(a->ut, type, size_bits,
                                dest->root, dest->dest, dest->destDepth,
                                dest->offset, 1);
    if (e != seL4_NoError) {
        printf("[arena] retype failed type=%lu szbits=%lu err=%d (arena ut exhausted?)\n",
               (unsigned long)type, (unsigned long)size_bits, e);
        return -1;
    }
    /* cookie: any non-zero token (free is a no-op, so its value is irrelevant). */
    if (res) *res = (seL4_Word)(a->cslot_bump);
    return 0;
}

static int arena_utspace_alloc_maybe_device(void *data, const cspacepath_t *dest,
                                            seL4_Word type, seL4_Word size_bits,
                                            bool can_use_dev, seL4_Word *res)
{
    (void)can_use_dev;   /* sotboxes never need device untyped */
    return arena_utspace_alloc(data, dest, type, size_bits, res);
}

static int arena_utspace_alloc_at(void *data, const cspacepath_t *dest,
                                  seL4_Word type, seL4_Word size_bits,
                                  uintptr_t paddr, seL4_Word *cookie)
{
    (void)data; (void)dest; (void)type; (void)size_bits; (void)paddr; (void)cookie;
    printf("[arena] utspace_alloc_at unsupported (sotbox needs no fixed paddr)\n");
    return -1;
}

static void arena_utspace_free(void *data, seL4_Word type, seL4_Word size_bits,
                               seL4_Word target)
{
    (void)data; (void)type; (void)size_bits; (void)target;   /* no-op · revoke reclaims */
}

static uintptr_t arena_utspace_paddr(void *data, seL4_Word target, seL4_Word type,
                                     seL4_Word size_bits)
{
    (void)data; (void)target; (void)type; (void)size_bits;
    return 0;   /* unsupported · sotbox objects don't query paddr */
}

static void arena_vka_init(sotbox_arena_t *a)
{
    a->vka.data                       = a;
    a->vka.cspace_alloc               = arena_cspace_alloc;
    a->vka.cspace_make_path           = arena_cspace_make_path;
    a->vka.cspace_free                = arena_cspace_free;
    a->vka.utspace_alloc              = arena_utspace_alloc;
    a->vka.utspace_alloc_maybe_device = arena_utspace_alloc_maybe_device;
    a->vka.utspace_alloc_at           = arena_utspace_alloc_at;
    a->vka.utspace_free               = arena_utspace_free;
    a->vka.utspace_paddr              = arena_utspace_paddr;
}

/* --- pool management --- */

void sotbox_arena_pool_add(seL4_CPtr ut, size_t ut_size_bits, seL4_CPtr cslot_base)
{
    if (g_arena_count >= SOTBOX_ARENA_MAX) return;
    sotbox_arena_t *a = &g_arenas[g_arena_count++];
    memset(a, 0, sizeof(*a));
    a->ut           = ut;
    a->ut_size_bits = ut_size_bits;
    a->cslot_base   = cslot_base;
    a->cslot_n      = SOTBOX_ARENA_CSLOTS;
    a->cslot_bump   = 0;
    a->in_use       = false;
    arena_vka_init(a);
    printf("[arena] pool+ ut=%lu szbits=%zu cslots=[%lu..%lu)\n",
           (unsigned long)ut, ut_size_bits,
           (unsigned long)cslot_base, (unsigned long)(cslot_base + SOTBOX_ARENA_CSLOTS));
}

sotbox_arena_t *sotbox_arena_acquire(void)
{
    for (int i = 0; i < g_arena_count; ++i) {
        if (!g_arenas[i].in_use) {
            g_arenas[i].in_use     = true;
            g_arenas[i].cslot_bump = 0;
            return &g_arenas[i];
        }
    }
    printf("[arena] acquire FAILED · pool exhausted (%d arenas all in use)\n", g_arena_count);
    return NULL;
}

void sotbox_arena_revoke(sotbox_arena_t *a)
{
    if (!a) return;
    cspacepath_t p;
    vka_cspace_make_path(orch_vka(), a->ut, &p);
    int e = seL4_CNode_Revoke(p.root, p.capPtr, p.capDepth);  /* delete all children + reset freeIndex */
    if (e != seL4_NoError) {
        /* A failed revoke means objects survive AND we are about to reset the bump
         * → next acquire would retype into occupied slots.  Loud + do NOT reuse. */
        printf("[arena] FATAL revoke ut=%lu FAILED err=%d · arena NOT returned to pool\n",
               (unsigned long)a->ut, e);
        return;   /* leave in_use=true so the corrupt arena is never re-acquired */
    }
    a->cslot_bump = 0;
    a->in_use     = false;
    printf("[arena] revoke ut=%lu · reclaimed\n", (unsigned long)a->ut);
}

int sotbox_arena_pool_count_free(void)
{
    int n = 0;
    for (int i = 0; i < g_arena_count; ++i) if (!g_arenas[i].in_use) ++n;
    return n;
}
```

- [ ] **Step 3: Add `arena.c` to build**

In `src/orch/CMakeLists.txt`, add `arena.c` next to `bootstrap.c` in the source list.

- [ ] **Step 4: Build**

Run: `just build`
Expected: clean. (Module compiles; not yet wired in — `sotbox_arena_*` unreferenced is fine for a static lib.)

- [ ] **Step 5: Commit**

```bash
git add src/orch/arena.h src/orch/arena.c src/orch/CMakeLists.txt
git commit -m "feat(p2a): arena module — per-sotbox untyped + custom vka + revoke

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task B: Bootstrap reservation (arena untypeds + cslot ranges)

**Files:**
- Modify: `src/orch/bootstrap.c` (the `free_start` computation ~lines 100–165, and the `allocman_utspace_add_uts` loop further down), `src/lucas/state.h` is NOT touched here (Task C).

**Context (verified anchors):** `orch_bootstrap_init` (`src/orch/bootstrap.c`):
- `free_start` initialized at **line 100**, then bumped past occupied caps by a series of `if (bs->X_slot != 0 && ... >= free_start) free_start = ...+1;` blocks ending with the `wayland_shadow_ep_slot` block at **~line 174**.
- `g_allocman = bootstrap_use_current_1level(... free_start ...)` at **~line 178** — CONSUMES `free_start` (the allocman's free cslot pool begins there). Arena cslot reservation MUST bump `free_start` BEFORE this.
- The delegated untypeds are split into `paths_k[]`/`sizes_k[]`/`paddrs_k[]` (kernel) vs `paths_d[]` (device) by the loop at **lines 245–258** (`ut_slot = bs->cnode_slot_first + i`; non-device → `else` branch line 252), then handed to `allocman_utspace_add_uts` at **line 260**.
- `allocman_make_vka(g_allocman, &g_vka)` is called after the add (grep `allocman_make_vka`).

Plan: (Step 1) at ~line 174 select arena untypeds into `is_arena[]` + bump `free_start` for the arena cslot ranges, BEFORE line 178. (Step 2) skip `is_arena[i]` in the `else` branch at line 252 so arenas are NOT added to the allocman. (Step 3) after `allocman_make_vka`, `sotbox_arena_pool_add` each.

- [ ] **Step 1: Add the include + arena selection + cslot reservation (insert right AFTER the `wayland_shadow_ep_slot` free_start block at ~line 174, BEFORE `bootstrap_use_current_1level`)**

Add `#include <orch/arena.h>` to the top include block. Then insert at ~line 174:
```c
    /* ---- P2a · select arena untypeds + reserve their cslot ranges BEFORE the
     * allocman bootstrap consumes free_start, and BEFORE the add-loop excludes
     * them.  Declared at function scope so the add-loop (line ~252) and the
     * pool registration (after allocman_make_vka) can see them. ----
     *
     * Only the SINGLE primary sotbox is arena-backed (g_primary_inited → one at a
     * time; fork children use the global allocman).  The primary revokes+releases
     * its arena each reap and re-acquires next spawn, so a pool of 2 (1 active +
     * 1 spare) is ample.  Reserve SMALL untypeds (smallest ≥ the floor) so the
     * allocman keeps its big blocks for orch's long-lived objects (blocker 4). */
    #define SOTBOX_ARENA_COUNT  2
    bool      is_arena[ORCH_MAX_DELEGATED_UNTYPEDS] = { false };
    seL4_CPtr arena_uts[SOTBOX_ARENA_COUNT];
    size_t    arena_sb [SOTBOX_ARENA_COUNT];
    int       arena_n = 0;
    /* Log the full delegated size_bits distribution so the window is validatable. */
    printf("[orch] P2a delegated untypeds (%u):", bs->untyped_count);
    for (uint32_t i = 0; i < bs->untyped_count; ++i)
        printf(" %s%zu", bs->ut_is_device[i] ? "dev" : "", (size_t)bs->ut_size_bits[i]);
    printf("\n");
    /* Two passes: prefer the SMALLEST non-device untypeds at/above the floor so
     * we never strand the allocman's large blocks.  (Simple selection-min ×N.) */
    for (int pick = 0; pick < SOTBOX_ARENA_COUNT; ++pick) {
        int best = -1; size_t best_sb = (size_t)-1;
        for (uint32_t i = 0; i < bs->untyped_count; ++i) {
            if (is_arena[i] || bs->ut_is_device[i]) continue;
            size_t sb = (size_t)bs->ut_size_bits[i];
            if (sb < SOTBOX_ARENA_MIN_BITS) continue;     /* must hold a whole sotbox */
            if (sb < best_sb) { best_sb = sb; best = (int)i; }
        }
        if (best < 0) break;
        is_arena[best]       = true;
        arena_uts[arena_n]   = (seL4_CPtr)bs->cnode_slot_first + (uint32_t)best;
        arena_sb [arena_n]   = best_sb;
        ++arena_n;
    }
    seL4_CPtr arena_cslot_base = free_start;
    free_start += (seL4_CPtr)SOTBOX_ARENA_COUNT * SOTBOX_ARENA_CSLOTS;
    printf("[orch] P2a arenas: %d/%d reserved (floor szbits=%d) + cslots [%lu..%lu) · free_start=%lu (CNode 1<<17=%u)\n",
           arena_n, SOTBOX_ARENA_COUNT, SOTBOX_ARENA_MIN_BITS,
           (unsigned long)arena_cslot_base, (unsigned long)free_start,
           (unsigned long)free_start, (unsigned)(1u << 17));
    if (arena_n == 0)
        printf("[orch] WARNING P2a: NO arena untypeds found ≥ szbits %d · teardown disabled (leak)\n",
               SOTBOX_ARENA_MIN_BITS);
```

- [ ] **Step 2: Exclude arena untypeds from the add-loop (the `else` branch at line ~252)**

In the loop at lines 245–258, the non-device `else` branch (line 252) adds the untyped to `paths_k[]`. Skip arenas — change the `else` branch to:
```c
        } else if (!is_arena[i]) {
            paths_k [nk] = allocman_cspace_make_path(g_allocman, ut_slot);
            sizes_k [nk] = (size_t)bs->ut_size_bits[i];
            paddrs_k[nk] = (uintptr_t)bs->ut_paddr[i];
            ++nk;
        }
```
(Arena untypeds now fall through both branches → never added to `paths_k`/`paths_d` → never allocman-managed.)

- [ ] **Step 3: Register the arenas after the allocman vka exists**

Immediately after `allocman_make_vka(&g_vka, g_allocman);` (bootstrap.c:279 — note the arg order is `(&g_vka, g_allocman)`), add:
```c
    for (int a = 0; a < arena_n; ++a) {
        sotbox_arena_pool_add(arena_uts[a], arena_sb[a],
                              arena_cslot_base + (seL4_CPtr)a * SOTBOX_ARENA_CSLOTS);
    }
    printf("[orch] P2a arena pool ready · %d arenas free\n", sotbox_arena_pool_count_free());
```

- [ ] **Step 4: Build**

Run: `just build`
Expected: clean.

- [ ] **Step 5: CONTROLLER boot-gate (budget check, no functional change yet)**

Controller boots and verifies the budget logs + that orch's long-lived boot is unaffected (arenas reserved but unused yet):
```bash
ps -C qemu-system-x86_64 --no-headers && echo BLOCKED || just run-churn 400 /tmp/b.log
LC_ALL=C grep -a "P2a aren\|arena pool ready\|WARNING P2a\|pool+ ut" /tmp/b.log
```
Expected: `reserved N untypeds`, `N arenas free` (N == SOTBOX_MAX_SLOTS, or a logged WARNING if fewer qualify), AND regression markers still green (`0x3c44f3e1`, `self-handshake OK`) — reserving untypeds must not starve the allocman. If a WARNING shows 0 arenas, the size-bits window is wrong → widen it (check the actual delegated `ut_size_bits` in the serial). Controller decides go/no-go.

- [ ] **Step 6: Commit**

```bash
git add src/orch/bootstrap.c
git commit -m "feat(p2a): reserve arena untypeds + cslot ranges at bootstrap

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task C: Wire spawn + teardown

**Files:**
- Modify: `src/lucas/state.h` (add `arena` field), `src/orch/spawn.c` (`sotbox_init` + `orch_parent_new_pages`/`orch_parent_map_pages`), `src/orch/fork.c` (isolate fork children from the arena), `src/orch/sotbox_table.c` (`sotbox_destroy`), `src/orch/fault_loop.c` (re-enable call).

- [ ] **Step 1: Add the arena field to `lucas_state_t`**

`src/lucas/state.h`, in `struct lucas_state` near the cap fields (after `client_vspace_data`, ~line 156):
```c
    /* P2a · the untyped arena this sotbox allocates from; revoked wholesale at
     * reap.  NULL for sotboxes not yet arena-backed (fork children · slots>=1). */
    struct sotbox_arena *arena;
```
Add `struct sotbox_arena;` as a forward declaration near the other forward decls (top of the file, ~line 31, next to `struct lucas_pipe;`).

- [ ] **Step 2: `sotbox_init` — acquire arena + route st->vka (AFTER slot alloc)**

`src/orch/spawn.c`: the line `st->vka = orch_vka();` is at **spawn.c:492**, which runs BEFORE `int slot = sotbox_alloc_slot(st);` at **:502** and `st->slot_index = slot;` at **:507**. Leave line 492 as-is (a harmless default). Add `#include <orch/arena.h>` to the top includes. Then INSERT the arena acquire right AFTER the `st->slot_index = slot; ... st->fake_pid = ...; st->display_pid = ...;` block (after ~line 508, where `slot` is valid for the rollback):
```c
    /* P2a · all this sotbox's OWN objects (PML4/TCB/CNode/IPC frame + ELF/stack
     * frames + client-side page-tables) come from a dedicated arena untyped, so
     * sotbox_destroy reclaims them wholesale via revoke.  orch's parent-vspace
     * bookkeeping + staging stay on orch_vka() (NOT routed — see arena.h note). */
    st->arena = sotbox_arena_acquire();
    if (!st->arena) {
        printf("[orch] sotbox_init: no free arena · teardown pool exhausted\n");
        sotbox_free_slot(slot);
        return -1;
    }
    st->vka = &st->arena->vka;   /* overrides the line-492 default for this sotbox */
```
This makes every `vka_alloc_*(st->vka, ...)` in `create_client_vspace`, `lucas_client_setup`, `lucas_elf_load_program` (`sel4utils_elf_load` loadee_vka), and `lucas_stack_setup` (`vspace_new_sized_stack` on `client_vspace_abs`, whose vka is `st->vka`) allocate from the arena. **We do NOT touch `orch_parent_new_pages`/`orch_parent_map_pages`** — they keep `vka_t *vka = orch_vka();` (spawn.c:180/279) so orch's client-vspace bookkeeping + the 28 MiB staging region (`g_stage_base`, spawn.c:226) stay on the global allocman and are NEVER revoked (blockers 1 & 2).

- [ ] **Step 3: Release the arena on every post-acquire failure path (single-exit)**

After the arena acquire (Step 2), there are six `sotbox_free_slot(slot); return -1;` failure sites in `sotbox_init` (spawn.c ~519, ~542, ~551, ~558, ~564, ~583) plus the success `return 0`. A failed spawn must RELEASE the acquired arena (revoke its partial objects + return it to the pool) or the pool leaks an arena. To avoid hand-editing six sites (no compiler check), refactor `sotbox_init`'s post-acquire failure paths to a single `goto fail;` and add, just before the final `return 0;`:
```c
    g_primary_inited = 1;
    printf("[orch] sotbox_init done · slot=%d · entering shared fault loop\n", slot);
    return 0;

fail:
    if (st->arena) { sotbox_arena_revoke(st->arena); st->arena = NULL; }
    sotbox_free_slot(slot);
    return -1;
```
Replace each post-acquire `sotbox_free_slot(slot); return -1;` with `goto fail;`. (The PRE-acquire failure sites — ELF-validate at ~487, and the no-arena path in Step 2 itself — keep their existing `sotbox_free_slot(slot); return -1;` since `st->arena` is not yet set; or route them through `fail:` too since the `if (st->arena)` guard makes it safe either way. Routing ALL through `fail:` is cleanest.)

- [ ] **Step 4: (REMOVED by adversarial review)** Do NOT route `orch_parent_new_pages`/`orch_parent_map_pages` through the arena — that is blockers 1 & 2. They stay on `orch_vka()`. There is no `g_active_arena_vka`.

- [ ] **Step 4b: Isolate fork children from the arena (`src/orch/fork.c`)**

`sotbox_fork` does `*child = *parent;` (fork.c:261), which copies the parent's
`vka` (now the parent's arena vka) and `arena` pointer into the child — the child would
then allocate from the PARENT's arena. Fork-child arena-backing is OUT of scope (B2). Force
fork children onto the global allocman (current behavior, bounded leak, fully isolated) so
they never touch the parent's arena, and so `sotbox_destroy`'s `!st->arena` guard skips
them. Immediately AFTER the `*child = *parent;` line (fork.c:261) add:
```c
    /* P2a · fork children are NOT arena-backed (B2 deferred). Force them onto the
     * global allocman vka so they never allocate from the parent's arena (which is
     * revoked when the parent reaps). They leak into the global pool (bounded, as
     * pre-P2a); sotbox_destroy skips them via the !arena guard. */
    child->arena = NULL;
    child->vka   = orch_vka();
```
`orch_vka()` is NOT declared in fork.c — add `extern vka_t *orch_vka(void);` to the top of fork.c (mandatory, or `child->vka = orch_vka()` will not compile).

- [ ] **Step 5: Rewrite `sotbox_destroy`**

`src/orch/sotbox_table.c`: replace the body of `sotbox_destroy` (keep the `slot`/`st`/`seL4_objects_owned`/`forked` guards) with:
```c
void sotbox_destroy(int slot) {
    if (slot < 0 || slot >= SOTBOX_MAX_SLOTS) return;
    lucas_state_t *st = g_slots[slot];
    if (!st || !st->seL4_objects_owned) return;

    /* B2 deferred: a forked child shares parent frames as cap-copies that are
     * NOT children of its arena untyped → revoke wouldn't reclaim them, and its
     * arena was never acquired (fork path doesn't arena-back yet).  Skip. */
    if (st->forked || !st->arena) {
        printf("[p2a] destroy slot=%d pid=%d · no arena (forked/legacy) — SKIP\n",
               slot, st->fake_pid);
        return;
    }
    vka_t *vka = st->vka;

    /* The badged fault EP is a MINT/copy of orch's shared fault EP — it is NOT a
     * child of the arena untyped, so seL4_CNode_Revoke won't delete it.  Delete
     * the copy explicitly FIRST (its cslot is in the arena range → the bump
     * reset reclaims the slot).  The shared source EP (orch global cspace) is
     * untouched. */
    if (st->fault_ep) {
        cspacepath_t p; vka_cspace_make_path(vka, st->fault_ep, &p);
        seL4_CNode_Delete(p.root, p.capPtr, p.capDepth);
        st->fault_ep = 0;
    }

    /* Revoke the arena untyped → TCB, client CNode (+ its EP copy), vspace/PML4,
     * IPC frame, ELF/stack frames, page-table intermediates, client-vspace
     * bookkeeping all gone at once; untyped freeIndex resets; cslot bump resets;
     * arena returns to the free-list. */
    sotbox_arena_revoke(st->arena);
    st->arena = NULL;
    st->seL4_objects_owned = 0;
    /* The cap mirror fields now dangle (objects revoked); zero them so nothing
     * re-uses a stale cptr. */
    st->client_tcb = 0; st->client_cnode = 0; st->client_vspace = 0;
    st->client_ipc_buffer_frame = 0;
    printf("[p2a] destroy slot=%d pid=%d · arena revoked\n", slot, st->fake_pid);
}
```
Note: `vka_cspace_make_path(vka, st->fault_ep, &p)` with the arena vka delegates to `orch_vka()`'s path builder (Task A Step 2) — correct, since the cslot is addressed in orch's CNode either way. Ensure `#include <sel4/sel4.h>` (for `seL4_CNode_Delete`) and `<orch/arena.h>` are present in sotbox_table.c (arena.h declares `sotbox_arena_revoke`; the file already includes vka headers).

- [ ] **Step 6a: Fix the parked reply-cap cleanup (blocker 3)**

`src/orch/fault_loop.c:107-110` currently does `vka_cspace_free(st->vka, st->waiting_reply_cap)` then zeros the field — BEFORE `sotbox_destroy`. With `st->vka` now the arena vka, `vka_cspace_free` is a NO-OP (`arena_cspace_free`), so the kernel-minted reply cap (placed via SaveCaller into an arena-range cslot) is never deleted; it is NOT a child of the arena untyped, so `seL4_CNode_Revoke` won't delete it either; but the bump-reset marks its slot reusable → the next acquire of that arena retypes into an occupied slot → `seL4_DeleteFirst` → spurious spawn failure (hits the N2/N3 inbound-persona park path). Replace lines 107-110 with an explicit cap delete that works for both arena and global vka:
```c
            if (st->waiting_reply_cap != 0) {
                /* P2a · DELETE the kernel-minted reply cap (arena_cspace_free is a
                 * no-op + revoke won't touch a non-arena-untyped-child cap, so the
                 * cap must be explicitly deleted or the slot stays occupied). */
                cspacepath_t rp;
                vka_cspace_make_path(st->vka, st->waiting_reply_cap, &rp);
                seL4_CNode_Delete(rp.root, rp.capPtr, rp.capDepth);
                vka_cspace_free(st->vka, st->waiting_reply_cap); /* no-op for arena; frees cslot for global */
                st->waiting_reply_cap = 0;
            }
```

- [ ] **Step 6b: Re-enable the reap call**

`src/orch/fault_loop.c` ~line 139: replace the commented-out `/* sotbox_destroy(slot); */` (and its stale DISABLED comment block) with:
```c
            /* P2a · arena-revoke teardown · reclaim the sotbox's whole arena
             * untyped (client PML4/TCB/CNode/IPC/ELF/stack + client-side PTs)
             * BEFORE freeing the slot. */
            sotbox_destroy(slot);
            sotbox_free_slot(slot);
```

- [ ] **Step 7: Build**

Run: `just build`
Expected: clean.

- [ ] **Step 8: Commit**

```bash
git add src/lucas/state.h src/orch/spawn.c src/orch/fork.c src/orch/sotbox_table.c src/orch/fault_loop.c
git commit -m "feat(p2a): route sotbox allocations through arena vka + revoke at reap

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task S0-cleanup: remove the throwaway smoke

**Files:** Modify `src/orch/bootstrap.c` (remove the `arena_smoke_run();` call + the `extern` decl), delete `src/orch/arena_smoke.c`, remove it from `src/orch/CMakeLists.txt`.

- [ ] **Step 1: Remove the call + delete the file + de-list it**
```bash
# in bootstrap.c delete the two S0 lines (extern void arena_smoke_run(void); / arena_smoke_run();)
git rm src/orch/arena_smoke.c
# remove arena_smoke.c from src/orch/CMakeLists.txt
```
- [ ] **Step 2: Build**

Run: `just build`
Expected: clean.

- [ ] **Step 3: Commit**

```bash
git add src/orch/bootstrap.c src/orch/CMakeLists.txt
git commit -m "chore(p2a): remove S0 revoke-premise smoke (validated)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task D: Churn gate + regression-delta

**Files:** Modify `src/sotshell/main.c` (`CHURN_M`).

- [ ] **Step 1: Set the gate target M=250**

`src/sotshell/main.c`: change `#define CHURN_M 1000` to `#define CHURN_M 250`. (The loop logs `[churn] iter N/250 ...`; on success `[churn] 250/250 spawn OK · survived`.)

- [ ] **Step 2: Build**

Run: `just build`
Expected: clean.

- [ ] **Step 3: Commit**

```bash
git add src/sotshell/main.c
git commit -m "test(p2a): churn gate target M=250 (>2K, K=104 baseline)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

- [ ] **Step 4: CONTROLLER boot-gate — THE immortality proof**

Controller runs:
```bash
ps -C qemu-system-x86_64 --no-headers && echo BLOCKED || just run-churn 400 /tmp/p2a-gate.log
echo "=== churn (must be 250/250) ==="; LC_ALL=C grep -aE "\[churn\]" /tmp/p2a-gate.log | tail -3
echo "=== abort? (must be empty) ==="; LC_ALL=C grep -aE "root server abort|Insufficient memory" /tmp/p2a-gate.log | head -2
echo "=== arena revokes + FATAL (FATAL must be empty) ==="; echo "revokes: $(LC_ALL=C grep -ac 'arena revoked' /tmp/p2a-gate.log)"; LC_ALL=C grep -a "\[arena\] FATAL" /tmp/p2a-gate.log | head
echo "=== regression markers ==="; LC_ALL=C grep -aE "0x3c44f3e1|0xbfc495ff|self-handshake OK|app-data OK" /tmp/p2a-gate.log
echo "=== root-fault gate (must be 0) ==="; LC_ALL=C grep -aiE "rootserver.*fault|root-task.*fault|Unhandled" /tmp/p2a-gate.log | grep -aviE "guest|VMFault|sotbox" | head
echo "=== POWEROFF/park ==="; LC_ALL=C grep -aE "POWEROFF|park" /tmp/p2a-gate.log | tail -2
```
Expected: `[churn] 250/250 spawn OK · survived`; NO abort/Insufficient-memory; NO `[arena] FATAL`; `arena revoked` count ≈ churn iterations + the demo's primary reaps; regression markers all present (`0x3c44f3e1`, `0xbfc495ff`, `self-handshake OK suite=0xc02f`, `app-data OK`); root-fault 0; clean POWEROFF. Judge by **regression-delta vs v0.68.0**.

**Why this gate is a SOUND teardown proof (not just spawn-setup):** the arena pool is only **`SOTBOX_ARENA_COUNT = 2`**. Surviving **250** sequential primary spawns through a 2-arena pool is impossible unless each reap **revokes AND releases** its arena so it can be re-acquired (~125× per arena). A partial/failed revoke would leave `in_use=true` (the revoke-return guard) → pool exhausts within ~2 spawns → `sotbox_arena_acquire FAILED` → churn stalls far below 250. So `250/250` through a 2-arena pool positively proves the revoke reclaims cleanly. If churn stalls < 250: grep `arena acquire FAILED` (pool-leak/partial-revoke) vs `Insufficient memory` (untyped budget) vs `cspace exhausted` (768 cslots too few) and iterate.

---

## Task E: Closure (super-PR + tag + memory)

- [ ] **Step 1: Final code review** (subagent-driven: dispatch the final reviewer over the whole branch diff vs v0.68.0).
- [ ] **Step 2: Super-PR** per `project_release_workflow`: `release/v0.69.0-pillar2-arena-revoke` off origin/main → `git checkout p2a-zero-leak-teardown -- .` → squash → `gh pr create/merge --squash --delete-branch`.
- [ ] **Step 3: Annotated tag `v0.69.0-pillar2-arena-revoke`** → prune branches.
- [ ] **Step 4: Update memory:** `project_pillar2_runtime` (P2a SHIPPED via arena+revoke; fork-child + lazy-mmap + 10k-scale follow-ups remain), `project_v1_0_manifesto` (Pillar 2 bump from ~35% → ~50%), `MEMORY.md`.

---

## Notes / known follow-ups (out of scope, documented)
- **Fork-child arenas (slots ≥1):** `sotbox_fork` does not arena-back children; `sotbox_destroy` skips `forked`/no-arena sotboxes (bounded leak). Giving fork children arenas needs the shared-parent-frame cap-copies handled (they are not arena-untyped children).
- **Lazy file-backed mmap frames** (D3 libcrypto) are backed on VMFault via the global vka, not the arena → not reclaimed by revoke. The churn fixture is trivial (no mmap).
- **Failed-spawn arena release** is handled inline (Task C Step 3) by revoking on the failure path.
- **10k-cell scale** needs root to delegate a larger arena-untyped pool (delegation config).

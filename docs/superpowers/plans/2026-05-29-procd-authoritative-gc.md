# procd-authoritative-GC · cross-vspace SHM + WAL-gate flip · Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make procd's authoritative `proc_t` table + event ring visible to orch through a *real* cross-vspace shared-memory mapping (replacing orch's NTF-only synthesizer), then flip the long-deferred WAL writer gate by mirroring `proc_t` mutations from orch's non-blocking drain side — resolving the procd-writer-gate / procd-authoritative-GC pendiente without re-routing the latency-critical wait4 quick path.

**Architecture:** Root allocates the 1 MiB SHM as 256 explicit physical frames while its allocman pool is fresh, maps the **originals RW into procd's vspace** and **read-only copies into orch's vspace** using the proven `vka_alloc_frame` + `vka_cnode_copy(seL4_CanRead)` + `vspace_reserve_range` + `vspace_map_pages_at_vaddr` recipe (lifted from `src/orch/fork.c::share_region_ro` and `src/sotfs/storage_virtio_blk.c`). This deliberately **avoids `vspace_share_mem`**, which faults on root's leaky bootstrap vspace (the earlier attempt's blocker — see `docs/superpowers/specs/2026-05-29-procd-writer-gate-findings.md`). procd initializes the SHM header/tables/ring on its RW mapping; orch derives `g_procd_ring` from the RO base with a magic-checked lazy resolve and drains real events. Finally, orch's drain reconstructs `procd_mut` WAL records from the RO `proc_t` table and appends them to the WAL **in-process** (orch hosts sotfs directly — no procd→orch `seL4_Call`), so procd's blocking `g_wal_attached` path stays retired.

**Tech Stack:** C (C11), seL4 (non-MCS, x86_64), libsel4vka / libsel4vspace / libsel4utils, sotfs WAL, just + cmake + ninja, QEMU smoke harness.

**Risk posture:** Every task that touches the boot sequence is **boot-load-bearing** — a wrong vaddr/cap faults the rootserver. Each task therefore ends with a build + fresh-image + boot + serial-eyeball checkpoint, and the tasks are ordered so the riskiest change (Task 2: the mapping itself) is isolated and observable *before* any consumer depends on it. Success is judged by **regression-delta vs the Task 0 baseline**, NOT by smoke exit 0 (the sandbox cannot reach all-green — deep operator-driven gates never fire unattended).

---

## Pre-flight invariants (read once before Task 1)

These are the load-bearing facts the implementation depends on. If any is found false during implementation, STOP and escalate — do not improvise around a broken invariant.

- **Two distinct caps to one frame → two vspaces.** A seL4 `Page` cap tracks its single mapping. To map the same physical frame into both procd and orch you need two caps to that frame object: the original (RW→procd) and a `vka_cnode_copy(..., seL4_CanRead)` copy (RO→orch). `src/orch/fork.c::share_region_ro` proves this exact pattern (parent keeps original mapped, child gets the RO copy).
- **Root holds proper (non-leaky) child vspaces.** `procd_proc.vspace` and `orch_proc.vspace` are `vspace_t` created by `sel4utils_configure_process_custom` — full bookkeeping, so `vspace_reserve_range` + `vspace_map_pages_at_vaddr` work on them from root. Only `env.vspace` (root's own) is the leaky one that broke `vspace_share_mem`.
- **Timing.** procd is *configured* in Phase 1 (`src/root/main.c:144-225`) and *resumed* in Phase 2 (`src/root/main.c:821-846`). orch is spawned+resumed at `:393-400`. We allocate+map at `:401` (pool fresh, both vspaces exist, procd not yet running → procd can't touch the SHM before it's mapped). orch is already running at `:401` but never dereferences the SHM until BOOTSTRAP (`:456`) + a drain signal, so mapping it RO now is safe.
- **No physical contiguity needed.** Unlike virtio-blk DMA, the SHM is accessed purely virtually in each vspace. We map 256 frames at consecutive *virtual* addresses; their physical addresses are irrelevant.
- **`vspace_reserve_range` signature (verified):** `reservation_t vspace_reserve_range(vspace_t *vspace, size_t bytes, seL4_CapRights_t rights, int cacheable, void **vaddr)` — returns the auto-chosen vaddr in `*vaddr`; `res.res != NULL` on success. Confirmed in `external/seL4_libs/libsel4vspace/include/vspace/vspace.h:100`.
- **`vspace_map_pages_at_vaddr` signature (verified):** `int vspace_map_pages_at_vaddr(vspace_t*, seL4_CPtr caps[], uintptr_t cookies[], void *vaddr, size_t num_pages, size_t size_bits, reservation_t)`. `size_bits = seL4_PageBits = 12`; `cookies[]` all 0.

---

## File Structure

| File | Action | Responsibility |
|------|--------|----------------|
| `src/root/procd_shm_map.h` | Create | Declares `root_map_procd_shm()` (one job: cross-map the procd SHM). Sibling-header style matching `src/root/bootstrap.h`. |
| `src/root/procd_shm_map.c` | Create | The explicit-frame allocation + RW/RO cross-vspace mapping. Static frame/cap storage (lifetime = system). |
| `src/root/CMakeLists.txt` | Modify | Add `procd_shm_map.c` to `add_executable(sotOs-root …)`. |
| `src/root/main.c` | Modify | Call `root_map_procd_shm()` after orch spawn; thread `procd_shm_rw_vaddr`/`procd_shm_ro_vaddr` into procd argv[4] and `bs.procd_shm_base`. |
| `src/procd/shm_init.c` | Modify | `procd_shm_init(void *shm_base)` — use the cross-mapped base when non-NULL, else the `.bss` fallback. |
| `src/procd/main.c` | Modify | Parse `argv[4]` (SHM RW vaddr); pass to `procd_shm_init`. |
| `src/procd/*` unit-test caller(s) | Modify | Update any `procd_shm_init()` call to `procd_shm_init(NULL)`. |
| `src/orch/main.c` | Modify | Capture `g_procd_shm_base`; magic-checked lazy `g_procd_ring` resolve in the drain; in-process WAL mirror of `proc_t` mutations. |
| `scripts/smoke-procd.sh` | Modify | Add `PROCD·xvm` (real ring resolved) + `WAL·procd-mut` (orch-driven WAL append) gates. |
| `docs/HORIZON.md` | Modify | Flip the procd-reaper row from "blocker scoped" to "shipped". |
| `docs/superpowers/specs/2026-05-29-procd-writer-gate-findings.md` | Modify | Append a "RESOLVED" banner pointing at this plan + the shipping tag. |

---

## Task 0: Capture the regression baseline

**Why:** Success is regression-delta, not exit 0. We need the parent (v0.46.0) pass/fail fingerprint to compare against.

**Files:** none (measurement only).

- [ ] **Step 1: Build clean + fresh image**

Run:
```bash
cd /home/lkz/sotOs
rm -f build/images/sotfs.img
just build 2>&1 | tail -5
```
Expected: ninja completes; `sotfs-img` target regenerates the 96 MiB image; no compile errors.

- [ ] **Step 2: Boot to a known serial log**

Run:
```bash
just run-headless 120 /tmp/sotos-baseline.log
```
Expected: command returns within ~120 s (QEMU exits, likely via clean poweroff).

- [ ] **Step 3: Record the baseline fingerprint**

Run:
```bash
bash scripts/smoke-procd.sh > /tmp/smoke-baseline.txt 2>&1; echo "exit=$?"
grep -c "PASS" /tmp/smoke-baseline.txt; grep -c "FAIL" /tmp/smoke-baseline.txt
grep -ac "rootserver" /tmp/sotos-baseline.log
grep -a "POWEROFF · powering off" /tmp/sotos-baseline.log | tail -1
```
Expected: a stable count of PASS/FAIL lines and a clean poweroff line. **Save these numbers** — every later checkpoint must show the same FAIL set or fewer (no new failures), plus the new gates turning green.

- [ ] **Step 4: Confirm the starting drain mode is NTF-only**

Run:
```bash
grep -a "procd channel\|procd-ev\|NTF-only" /tmp/sotos-baseline.log | head
```
Expected: `[orch] procd channel · … (NTF-only mode)` and `… · NTF-only (signals=…)`. This is the behavior we are about to replace.

---

## Task 1: Root helper — allocate + cross-map the 1 MiB SHM (latent, unused)

**Goal of this task:** Land the boot-load-bearing mapping in *complete isolation* — frames allocated, mapped RW→procd / RO→orch, vaddrs logged — but with **no consumer wired yet** (`bs.procd_shm_base` stays 0; procd still uses `.bss`). If the mapping faults the rootserver, we see it here with nothing else changed.

**Files:**
- Create: `src/root/procd_shm_map.h`
- Create: `src/root/procd_shm_map.c`
- Modify: `src/root/CMakeLists.txt:47-51`
- Modify: `src/root/main.c` (insert after `:400`)

- [ ] **Step 1: Create the header**

Create `src/root/procd_shm_map.h`:
```c
/* sotOs · root · procd↔orch shared-memory cross-vspace mapping.
 *
 * Allocates the 1 MiB procd SHM as 256 explicit frames in root, maps the
 * originals RW into procd's vspace and read-only copies into orch's vspace.
 * Proven explicit-frame recipe (cf. src/orch/fork.c::share_region_ro and
 * src/sotfs/storage_virtio_blk.c) — NOT vspace_share_mem, which faults on
 * root's leaky bootstrap vspace.
 */
#ifndef SOTOS_ROOT_PROCD_SHM_MAP_H
#define SOTOS_ROOT_PROCD_SHM_MAP_H

#include "bootstrap.h"            /* sotos_env_t */
#include <sel4utils/process.h>    /* sel4utils_process_t */
#include <stdint.h>

/* Map the procd SHM: RW into *procd, RO into *orch.  On success returns 0
 * and writes the procd-side RW vaddr to *out_procd_rw and the orch-side RO
 * vaddr to *out_orch_ro.  On any failure returns negative and leaves the
 * out-vaddrs 0 (caller falls back to NTF-only mode). */
int root_map_procd_shm(sotos_env_t *env,
                       sel4utils_process_t *procd,
                       sel4utils_process_t *orch,
                       uintptr_t *out_procd_rw,
                       uintptr_t *out_orch_ro);

#endif /* SOTOS_ROOT_PROCD_SHM_MAP_H */
```

- [ ] **Step 2: Create the implementation**

Create `src/root/procd_shm_map.c`:
```c
/* sotOs · root · procd↔orch shared-memory cross-vspace mapping.  See header. */
#include "procd_shm_map.h"

#include <stdio.h>
#include <sel4/sel4.h>
#include <vka/vka.h>
#include <vka/capops.h>
#include <vspace/vspace.h>
#include <sel4utils/vspace.h>
#include <procd/shm.h>            /* PROCD_SHM_BYTES */

#define PROCD_SHM_PAGES   (PROCD_SHM_BYTES / 4096u)   /* 256 */

/* Lifetime = system: the SHM is never torn down, so the frame objects and
 * the RO copy caps must never be reclaimed.  Static storage in root. */
static vka_object_t g_shm_frames[PROCD_SHM_PAGES];
static seL4_CPtr    g_shm_rw_caps[PROCD_SHM_PAGES];
static seL4_CPtr    g_shm_ro_caps[PROCD_SHM_PAGES];
static uintptr_t    g_shm_cookies[PROCD_SHM_PAGES];   /* all 0 */

int root_map_procd_shm(sotos_env_t *env,
                       sel4utils_process_t *procd,
                       sel4utils_process_t *orch,
                       uintptr_t *out_procd_rw,
                       uintptr_t *out_orch_ro)
{
    if (!env || !procd || !orch || !out_procd_rw || !out_orch_ro) return -1;
    *out_procd_rw = 0;
    *out_orch_ro  = 0;

    /* Phase A · allocate all 256 frames + RO copies BEFORE any mapping
     * (keeps the allocman pool contiguous; mirrors the virtio-blk batch). */
    for (unsigned i = 0; i < PROCD_SHM_PAGES; ++i) {
        int err = vka_alloc_frame(&env->vka, seL4_PageBits, &g_shm_frames[i]);
        if (err) {
            printf("[root] procd SHM · frame %u alloc failed (err=%d)\n", i, err);
            return -2;
        }
        g_shm_rw_caps[i] = g_shm_frames[i].cptr;
        g_shm_cookies[i] = 0;

        seL4_CPtr ro_slot = 0;
        if (vka_cspace_alloc(&env->vka, &ro_slot) != 0) {
            printf("[root] procd SHM · ro cslot %u alloc failed\n", i);
            return -3;
        }
        cspacepath_t src_path, dst_path;
        vka_cspace_make_path(&env->vka, g_shm_frames[i].cptr, &src_path);
        vka_cspace_make_path(&env->vka, ro_slot, &dst_path);
        if (vka_cnode_copy(&dst_path, &src_path, seL4_CanRead) != 0) {
            printf("[root] procd SHM · ro cap copy %u failed\n", i);
            vka_cspace_free(&env->vka, ro_slot);
            return -4;
        }
        g_shm_ro_caps[i] = ro_slot;
    }

    /* Phase B · map the originals RW into procd. */
    void *rw_vaddr = NULL;
    reservation_t rw_res = vspace_reserve_range(&procd->vspace, PROCD_SHM_BYTES,
                                                seL4_ReadWrite, 1, &rw_vaddr);
    if (rw_res.res == NULL || rw_vaddr == NULL) {
        printf("[root] procd SHM · procd reserve failed\n");
        return -5;
    }
    if (vspace_map_pages_at_vaddr(&procd->vspace, g_shm_rw_caps, g_shm_cookies,
                                  rw_vaddr, PROCD_SHM_PAGES, seL4_PageBits,
                                  rw_res) != 0) {
        printf("[root] procd SHM · procd map failed\n");
        return -6;
    }

    /* Phase C · map the RO copies into orch. */
    void *ro_vaddr = NULL;
    reservation_t ro_res = vspace_reserve_range(&orch->vspace, PROCD_SHM_BYTES,
                                                seL4_CanRead, 1, &ro_vaddr);
    if (ro_res.res == NULL || ro_vaddr == NULL) {
        printf("[root] procd SHM · orch reserve failed\n");
        return -7;
    }
    if (vspace_map_pages_at_vaddr(&orch->vspace, g_shm_ro_caps, g_shm_cookies,
                                  ro_vaddr, PROCD_SHM_PAGES, seL4_PageBits,
                                  ro_res) != 0) {
        printf("[root] procd SHM · orch map failed\n");
        return -8;
    }

    *out_procd_rw = (uintptr_t)rw_vaddr;
    *out_orch_ro  = (uintptr_t)ro_vaddr;
    printf("[root] procd SHM mapped · rw=0x%lx (procd) ro=0x%lx (orch) · %u frames\n",
           (unsigned long)*out_procd_rw, (unsigned long)*out_orch_ro,
           PROCD_SHM_PAGES);
    return 0;
}
```

- [ ] **Step 3: Wire the new source into the root build**

In `src/root/CMakeLists.txt`, change the executable list (currently `:47-51`):
```cmake
add_executable(sotOs-root
    main.c
    bootstrap.c
    procd_shm_map.c
    children_archive.o
)
```
(No new link libraries needed — `sel4vka`, `sel4vspace`/`sel4utils` are already linked, and `procd/shm.h` is under the already-included `${CMAKE_SOURCE_DIR}/include`.)

- [ ] **Step 4: Call the helper from root, after orch spawn**

In `src/root/main.c`, add the include near the top with the other local headers (after `#include "bootstrap.h"` at `:17`):
```c
#include "procd_shm_map.h"
```

Then insert the call immediately after the orch-spawn block (after the closing brace at `:400`, before the `/* T3: iterate untypeds … */` comment at `:402`):
```c

    /* procd-authoritative-GC · cross-vspace SHM mapping (replaces the PR4
     * NTF-only deferral).  Allocate the 1 MiB SHM as explicit frames NOW,
     * while the allocman pool is fresh and before untyped delegation, then
     * map RW into procd + RO into orch.  procd is configured (Phase 1) but
     * not yet resumed, so it cannot touch the region before it is mapped;
     * orch is running but never dereferences it until BOOTSTRAP + a drain
     * signal.  The vaddrs are consumed below: rw → procd argv[4],
     * ro → bs.procd_shm_base. */
    uintptr_t procd_shm_rw_vaddr = 0;   /* procd's RW view  → argv[4]          */
    uintptr_t procd_shm_ro_vaddr = 0;   /* orch's RO view   → bs.procd_shm_base */
    if (procd_configured && orch_rc == 0 && orch_ep != 0) {
        int map_rc = root_map_procd_shm(&env, &procd_proc, &orch_proc,
                                        &procd_shm_rw_vaddr,
                                        &procd_shm_ro_vaddr);
        if (map_rc != 0) {
            printf("[root] procd SHM cross-map failed (rc=%d) · NTF-only fallback\n",
                   map_rc);
            procd_shm_rw_vaddr = 0;
            procd_shm_ro_vaddr = 0;
        }
    }
```

> NOTE: This task does NOT yet set `bs.procd_shm_base` or extend procd's argv. `procd_shm_rw_vaddr`/`procd_shm_ro_vaddr` are intentionally unused for now (a `-Wunused-but-set-variable` warning is acceptable for this one task; Tasks 2-3 consume them). If the toolchain treats that as an error, add `(void)procd_shm_rw_vaddr; (void)procd_shm_ro_vaddr;` at the end of the block and remove the casts in Task 2/3.

- [ ] **Step 5: Build**

Run:
```bash
cd /home/lkz/sotOs && just build 2>&1 | tail -8
```
Expected: compiles and links cleanly (`procd_shm_map.c` → object, `sotOs-root` relinks). No errors.

- [ ] **Step 6: Boot + eyeball the mapping (CRITICAL boot-load-bearing checkpoint)**

Run:
```bash
rm -f build/images/sotfs.img && just build 2>&1 | tail -2
just run-headless 120 /tmp/sotos-t1.log
grep -a "procd SHM mapped\|procd SHM .* failed\|bootstrap OK\|fault\|VMFault\|cap fault\|POWEROFF · powering off" /tmp/sotos-t1.log
```
Expected:
- `[root] procd SHM mapped · rw=0x… (procd) ro=0x… (orch) · 256 frames`
- `[root] bootstrap OK …` still present
- **No** `fault` / `VMFault` / `cap fault` from the rootserver
- Clean `[orch] POWEROFF · powering off VM …`

If you see a rootserver fault or the `procd SHM … failed` line: STOP. The reserve likely collided with a child reservation. Re-check that `vspace_reserve_range` (auto-placement) was used (NOT a hardcoded vaddr). If reserve itself returns NULL, escalate — do not hardcode a vaddr without re-deriving a collision-free range from the child's reservations.

- [ ] **Step 7: Confirm no regression vs baseline**

Run:
```bash
bash scripts/smoke-procd.sh > /tmp/smoke-t1.txt 2>&1; echo "exit=$?"
diff <(grep FAIL /tmp/smoke-baseline.txt) <(grep FAIL /tmp/smoke-t1.txt)
```
Expected: empty diff (same FAIL set as baseline — no new failures). The system still runs in NTF-only mode; only the latent mapping was added.

- [ ] **Step 8: Commit**

```bash
git add src/root/procd_shm_map.h src/root/procd_shm_map.c src/root/CMakeLists.txt src/root/main.c
git commit -m "feat(procd-gc): root cross-maps procd SHM (RW→procd, RO→orch · latent)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: procd consumes the cross-mapped region (RW), drops `.bss`

**Goal:** procd initializes the SHM header/tables/ring on the *shared* frames instead of its private `.bss`, so orch (Task 3) sees real data. orch still in NTF-only mode after this task (boot stays clean).

**Files:**
- Modify: `src/procd/shm_init.c`
- Modify: `src/procd/main.c:82, :111-133, :161`
- Modify: any other `procd_shm_init()` caller (unit test)
- Modify: `src/root/main.c:821-846` (pass argv[4])

- [ ] **Step 1: Make `procd_shm_init` accept a base**

Replace the body of `src/procd/shm_init.c` (keep the file header comment) so the function takes a base and the ring accessor uses the same base:
```c
static uint8_t g_shm_buf[PROCD_SHM_BYTES] __attribute__((aligned(4096)));

/* Set by procd_shm_init: the live base (cross-mapped region when root
 * provided one in argv[4], else the static .bss fallback). */
static void *g_shm_base = (void *)0;

extern void procd_table_init(void *shm_base);

void *procd_shm_init(void *shm_base) {
    void *base = shm_base ? shm_base : (void *)g_shm_buf;
    g_shm_base = base;

    procd_table_init(base);

    procd_shm_header_t *hdr = (procd_shm_header_t *)base;
    procd_event_ring_t *ring =
        (procd_event_ring_t *)((uint8_t *)base + hdr->evring_ofs);
    procd_event_ring_init(ring);

    return base;
}

procd_event_ring_t *procd_shm_ring(void) {
    void *base = g_shm_base ? g_shm_base : (void *)g_shm_buf;
    procd_shm_header_t *hdr = (procd_shm_header_t *)base;
    if (hdr->magic != PROCD_SHM_MAGIC) return (procd_event_ring_t *)0;
    return (procd_event_ring_t *)((uint8_t *)base + hdr->evring_ofs);
}
```

- [ ] **Step 2: Find and update all callers of `procd_shm_init`**

Run:
```bash
cd /home/lkz/sotOs && grep -rn "procd_shm_init" src include | grep -v "shm_init.c"
```
For EACH call site that calls `procd_shm_init()` with no argument, change it to `procd_shm_init(NULL)`, and change each `extern void *procd_shm_init(void);` prototype to `extern void *procd_shm_init(void *shm_base);`. (Expected sites: `src/procd/main.c` and possibly a procd unit-test `.c`.)

- [ ] **Step 3: Parse argv[4] in procd main and pass it through**

In `src/procd/main.c`:

(a) Update the prototype at `:82`:
```c
extern void *procd_shm_init(void *shm_base);
```

(b) After the `wal_ep` parse (`:133`), add:
```c
    /* procd-authoritative-GC · argv[4] = RW vaddr of the 1 MiB SHM that
     * root cross-mapped into our vspace (and RO into orch).  NULL/absent
     * → fall back to the private .bss buffer (NTF-only legacy mode). */
    void *shm_base = (argc > 4) ? (void *)(uintptr_t)atol(argv[4]) : (void *)0;
```

(c) Update the `procd_shm_init` call at `:161`:
```c
    void *shm = procd_shm_init(shm_base);
```

(d) Update the `argv[…]` documentation block at the top of the file (`:7-18`) to add the `argv[4]` line:
```c
 * argv[4] = (optional) RW vaddr of the cross-mapped 1 MiB SHM region;
 *           when present, procd initializes the shared frames (visible RO
 *           to orch) instead of the private .bss buffer.
```

- [ ] **Step 4: Root passes the RW vaddr as procd argv[4]**

In `src/root/main.c`, extend the procd argv block (`:821-837`):
```c
    if (procd_configured) {
        char procd_argv0[16];
        char procd_argv1[32];
        char procd_argv2[32];
        char procd_argv3[32];
        char procd_argv4[32];
        snprintf(procd_argv0, sizeof(procd_argv0), "sotOs-procd");
        snprintf(procd_argv1, sizeof(procd_argv1), "%lu",
                 (unsigned long)procd_listen_slot);
        snprintf(procd_argv2, sizeof(procd_argv2), "%lu",
                 (unsigned long)procd_ntf_slot_in_procd);
        snprintf(procd_argv3, sizeof(procd_argv3), "%lu",
                 (unsigned long)procd_wal_ep_slot);
        snprintf(procd_argv4, sizeof(procd_argv4), "%lu",
                 (unsigned long)procd_shm_rw_vaddr);
        char *procd_argv_ptrs[5] = { procd_argv0, procd_argv1, procd_argv2,
                                     procd_argv3, procd_argv4 };

        int pd_run_rc = sel4utils_spawn_process_v(
            &procd_proc, &env.vka, &env.vspace, 5, procd_argv_ptrs, 1 /* resume */);
```
(Leave the success/fail `printf`s below unchanged.)

- [ ] **Step 5: Build**

Run:
```bash
cd /home/lkz/sotOs && just build 2>&1 | tail -8
```
Expected: clean compile/link.

- [ ] **Step 6: Boot + eyeball that procd inits the shared base**

Run:
```bash
rm -f build/images/sotfs.img && just build 2>&1 | tail -2
just run-headless 120 /tmp/sotos-t2.log
grep -a "procd SHM mapped\|\[procd\] shm ready\|fault\|VMFault\|POWEROFF · powering off" /tmp/sotos-t2.log
```
Expected:
- `[root] procd SHM mapped · rw=0x<RW> …`
- `[procd] shm ready · base=0x<RW> magic=0x50524f43444d3031 abi=1 table_n=256` — and **`base` must equal the `rw=` value** from the root line (proves procd used the shared mapping, not `.bss`).
- No rootserver fault; clean poweroff.

- [ ] **Step 7: No-regression check**

Run:
```bash
bash scripts/smoke-procd.sh > /tmp/smoke-t2.txt 2>&1; echo "exit=$?"
diff <(grep FAIL /tmp/smoke-baseline.txt) <(grep FAIL /tmp/smoke-t2.txt)
```
Expected: empty diff (orch still NTF-only; procd just relocated its buffer).

- [ ] **Step 8: Commit**

```bash
git add src/procd/shm_init.c src/procd/main.c src/root/main.c
# plus any unit-test caller touched in Step 2
git commit -m "feat(procd-gc): procd initializes the cross-mapped SHM via argv[4]

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 3: orch drains the real ring (replace the NTF-only synthesizer)

**Goal:** orch captures the RO base, lazily resolves `g_procd_ring` from the header magic + `evring_ofs`, and drains real events. The NTF-only synthesizer becomes the fallback only when the SHM never resolves.

**Files:**
- Modify: `src/orch/main.c` (includes; `g_procd_shm_base` global; BOOTSTRAP capture; drain lazy-resolve)
- Modify: `src/root/main.c:702` (set `bs.procd_shm_base`)

- [ ] **Step 1: Add the procd SHM headers to orch**

In `src/orch/main.c`, alongside the existing `#include <procd/events.h>` (`:42`), add:
```c
#include <procd/shm.h>    /* procd_shm_header_t, PROCD_SHM_MAGIC, PROCD_SHM_BYTES */
#include <procd/proc.h>   /* proc_t (Task 5 WAL mirror) */
```

- [ ] **Step 2: Add the RO base global**

In `src/orch/main.c`, next to the procd channel globals (`:251-254`), add one line after `g_procd_ring`:
```c
static seL4_CPtr           g_procd_ntf     = 0;
static procd_event_ring_t *g_procd_ring    = NULL;
static void               *g_procd_shm_base = NULL;   /* RO base of the 1 MiB SHM */
static uint64_t            g_procd_tail    = 0;
static uint64_t            g_procd_signals = 0;
```

- [ ] **Step 3: Capture the RO base at BOOTSTRAP; defer ring resolution to the drain**

In `src/orch/main.c`, replace the BOOTSTRAP capture block (`:476-485`):
```c
                /* procd-authoritative-GC · capture procd's event channel.
                 * The NTF cap is live immediately; the SHM ring is resolved
                 * lazily in orch_procd_drain (procd may not have stamped the
                 * header yet at this instant). */
                g_procd_ntf      = (seL4_CPtr)bs.procd_event_ntf_slot;
                g_procd_shm_base = (void *)(uintptr_t)bs.procd_shm_base;
                g_procd_ring     = NULL;   /* resolved on first valid header */
                printf("[orch] procd channel · ntf=%lu shm_base=%p (%s)\n",
                       (unsigned long)g_procd_ntf, g_procd_shm_base,
                       g_procd_shm_base ? "xvm-drain pending" : "NTF-only");
```

- [ ] **Step 4: Lazy-resolve the ring inside the drain**

In `src/orch/main.c::orch_procd_drain` (`:294`), insert the resolver immediately after the `g_procd_signals++;` line (just before the existing `if (g_procd_ring != NULL) {`):
```c
    /* Lazy-resolve the ring from the RO SHM header.  procd stamps
     * PROCD_SHM_MAGIC + evring_ofs in procd_shm_init; until then we stay in
     * the NTF-only fallback.  Magic + bounds checked before we trust the
     * offset (the base is attacker-irrelevant root-mapped memory, but a
     * stale/uninitialized header must not be dereferenced as a ring). */
    if (g_procd_ring == NULL && g_procd_shm_base != NULL) {
        procd_shm_header_t *hdr = (procd_shm_header_t *)g_procd_shm_base;
        if (hdr->magic == PROCD_SHM_MAGIC &&
            hdr->evring_ofs > 0 &&
            hdr->evring_ofs + sizeof(procd_event_ring_t) <= PROCD_SHM_BYTES) {
            g_procd_ring = (procd_event_ring_t *)
                ((uint8_t *)g_procd_shm_base + hdr->evring_ofs);
            printf("[orch] procd ring resolved · base=%p evring_ofs=%u ring=%p\n",
                   g_procd_shm_base, (unsigned)hdr->evring_ofs,
                   (void *)g_procd_ring);
        }
    }
```
Leave the rest of the drain (the `if (g_procd_ring != NULL) { … } else { NTF-only }` blocks) unchanged — they already do the right thing once `g_procd_ring` is non-NULL.

- [ ] **Step 5: Root sets `bs.procd_shm_base` to the RO vaddr**

In `src/root/main.c`, change `:702` from `bs.procd_shm_base = 0;` to:
```c
            /* procd-authoritative-GC · hand orch the RO view of the
             * cross-mapped SHM (0 if the mapping failed → NTF-only). */
            bs.procd_shm_base       = (uint64_t)procd_shm_ro_vaddr;
```
(Update the stale "PR 5 defers …" comment above it to reflect that the mapping now ships.)

- [ ] **Step 6: Build**

Run:
```bash
cd /home/lkz/sotOs && just build 2>&1 | tail -8
```
Expected: clean.

- [ ] **Step 7: Boot + eyeball REAL drain (the payoff)**

Run:
```bash
rm -f build/images/sotfs.img && just build 2>&1 | tail -2
just run-headless 120 /tmp/sotos-t3.log
grep -a "procd channel\|procd ring resolved\|procd-ev\|NTF-only\|fault\|POWEROFF · powering off" /tmp/sotos-t3.log | head -30
```
Expected:
- `[orch] procd channel · … (xvm-drain pending)`
- `[orch] procd ring resolved · base=0x<RO> evring_ofs=… ring=0x…`
- `[orch] procd-ev kind=0x10 slot=0 seq=0` from the **real** ring (the startup marker procd published), i.e. NOT followed by `· NTF-only`.
- No rootserver fault; clean poweroff.

Eyeball confirmation: the `ring resolved` line proves the RO mapping is readable and the header magic matched across the two vspaces — the core of the pendiente.

- [ ] **Step 8: No-regression + e2e gate still green**

Run:
```bash
bash scripts/smoke-procd.sh > /tmp/smoke-t3.txt 2>&1; echo "exit=$?"
diff <(grep FAIL /tmp/smoke-baseline.txt) <(grep FAIL /tmp/smoke-t3.txt)
grep -a "PROCD·ring·e2e" /tmp/smoke-t3.txt
```
Expected: empty diff (no new failures); the existing `PROCD·ring·e2e` gate still PASS (it matches the real-drain line too).

- [ ] **Step 9: Commit**

```bash
git add src/orch/main.c src/root/main.c
git commit -m "feat(procd-gc): orch drains the real procd ring (xvm) · retires NTF-only synth

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 4: Smoke gate for the real cross-vspace drain

**Goal:** Make the upgrade self-verifying in CI/smoke so a future regression to NTF-only is caught.

**Files:**
- Modify: `scripts/smoke-procd.sh` (near the `PROCD·ring·e2e` gate at `:41`)

- [ ] **Step 1: Add the xvm gate**

In `scripts/smoke-procd.sh`, add a new entry to the `CHECKS` array immediately after the `PROCD·ring·e2e` line (`:41`):
```bash
  "PROCD·xvm:\\[orch\\] procd ring resolved · base="
```
This asserts orch read procd's header through the RO cross-mapping (impossible in the old NTF-only mode).

- [ ] **Step 2: Run the smoke + confirm the new gate passes**

Run:
```bash
cd /home/lkz/sotOs && bash scripts/smoke-procd.sh > /tmp/smoke-t4.txt 2>&1; echo "exit=$?"
grep -a "PROCD·xvm" /tmp/smoke-t4.txt
diff <(grep FAIL /tmp/smoke-baseline.txt) <(grep -v "PROCD·xvm" /tmp/smoke-t4.txt | grep FAIL)
```
Expected: `PROCD·xvm … PASS`; the diff (excluding the brand-new gate) shows no other delta vs baseline.

- [ ] **Step 3: Commit**

```bash
git add scripts/smoke-procd.sh
git commit -m "test(procd-gc): smoke gate for the real cross-vspace ring drain

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 5: Flip the WAL gate — mirror `proc_t` mutations from orch's drain

**Goal:** Resolve the WAL writer gate the *non-blocking* way: orch (which hosts sotfs in-process) reconstructs a `procd_mut` WAL record from the RO `proc_t` table on each lifecycle event and appends it directly — no procd→orch `seL4_Call`. procd's blocking path stays retired (`g_wal_attached=0` in procd, untouched).

**Files:**
- Modify: `src/orch/main.c` (seqlock reader + WAL mirror in the drain)

- [ ] **Step 1: Add a seqlock reader + WAL mirror helper**

In `src/orch/main.c`, add these two static functions immediately *above* `orch_procd_drain` (`:294`). They rely on `<procd/proc.h>`, `<procd/shm.h>` (added in Task 3) and `<sotfs/wal.h>` (already included at `:27`):
```c
/* procd-authoritative-GC · read proc_t[slot] from the RO SHM table with a
 * seqlock retry (procd bumps proc_t.version odd→even around each mutation).
 * Returns 0 + filled *out on a torn-free read, negative otherwise. */
static int orch_procd_read_proc(uint32_t slot, proc_t *out)
{
    if (g_procd_shm_base == NULL || out == NULL) return -1;
    procd_shm_header_t *hdr = (procd_shm_header_t *)g_procd_shm_base;
    if (hdr->magic != PROCD_SHM_MAGIC) return -1;
    if (slot >= hdr->table_n) return -1;

    const volatile proc_t *p = (const volatile proc_t *)
        ((const uint8_t *)g_procd_shm_base + hdr->table_ofs
         + (size_t)slot * sizeof(proc_t));

    for (int tries = 0; tries < 8; ++tries) {
        uint64_t v1 = p->version;
        if (v1 & 1ull) continue;                 /* writer mid-update */
        memcpy(out, (const void *)p, sizeof(*out));
        uint64_t v2 = p->version;
        if (v1 == v2) return 0;                  /* stable snapshot */
    }
    return -1;
}

/* Mirror one drained procd event into the sotfs WAL, in-process (orch hosts
 * sotfs).  Best-effort: skips silently if the WAL isn't armed, the slot is
 * out of range, or the proc_t read was torn.  No IPC, no blocking. */
static void orch_procd_wal_mirror(const procd_event_t *ev)
{
    extern int g_wal_attached;                   /* orch's in-process gate */
    if (!g_wal_attached || ev == NULL) return;
    if (ev->slot >= PROCD_MAX_PROCS) return;

    proc_t p;
    if (orch_procd_read_proc(ev->slot, &p) != 0) return;

    sotfs_wal_payload_procd_mut_t rec = {
        .slot         = p.slot,
        .fake_pid     = p.fake_pid,
        .ppid         = p.ppid,
        .pgid         = p.pgid,
        .sid          = p.sid,
        .tier         = (uint16_t)p.tier,
        .functor_fs   = p.functor_fs,
        .functor_net  = p.functor_net,
        .functor_proc = p.functor_proc,
        .state        = (uint8_t)p.state,
        .pledge_mask  = p.pledge_mask,
    };
    (void)sotfs_wal_log_procd_mut(&rec);
}
```

- [ ] **Step 2: Call the mirror inside the drain loop**

In `src/orch/main.c::orch_procd_drain`, inside the `for (uint32_t i = 0; i < n; i++) { … }` real-drain loop, add the mirror call immediately after the existing `orch_sentinel_log_append(...)` call (which is at roughly `:347` in the current file):
```c
            orch_sentinel_log_append((uint32_t)buf[i].slot, skind,
                                      (uint64_t)buf[i].slot, arg1);

            /* procd-authoritative-GC · durably mirror the authoritative
             * proc_t state to the WAL from orch's non-blocking side (no
             * procd→orch seL4_Call · the old deadlock path stays retired). */
            orch_procd_wal_mirror(&buf[i]);
```

- [ ] **Step 3: Build**

Run:
```bash
cd /home/lkz/sotOs && just build 2>&1 | tail -8
```
Expected: clean. (If the compiler warns `sotfs_wal_log_procd_mut` is implicitly declared, confirm `<sotfs/wal.h>` declares it — it does; otherwise the prototype lives in `src/sotfs/wal.c:451` and is exported via `sotfs/wal.h`.)

- [ ] **Step 4: Boot + eyeball WAL records driven by orch**

Run:
```bash
rm -f build/images/sotfs.img && just build 2>&1 | tail -2
just run-headless 120 /tmp/sotos-t5.log
grep -a "procd ring resolved\|\[wal\] kind=procd_mut\|fault\|POWEROFF · powering off" /tmp/sotos-t5.log | head -20
```
Expected:
- `[orch] procd ring resolved · …`
- one or more `[wal] kind=procd_mut slot=… fake_pid=… tier=… state=… pledge=0x…` lines (from `sotfs_wal_log_procd_mut`'s success print, now driven by orch's drain).
- No rootserver fault; clean poweroff.

- [ ] **Step 5: Confirm procd is NOT doing blocking WAL IPC**

Run:
```bash
grep -a "g_wal_attached\|WAL EP captured\|procd.*deadlock\|IPC deferred" /tmp/sotos-t5.log | head
```
Expected: procd still logs `WAL EP captured · … (g_wal_attached=0 · IPC deferred …)` — i.e. the WAL writes are coming from **orch**, not procd. (procd's blocking path remains disabled; that's the whole point.)

- [ ] **Step 6: Add the WAL-mirror smoke gate**

In `scripts/smoke-procd.sh`, add another `CHECKS` entry after the `PROCD·xvm` line from Task 4:
```bash
  "WAL·procd-mut:\\[wal\\] kind=procd_mut slot="
```

- [ ] **Step 7: Smoke + no-regression**

Run:
```bash
cd /home/lkz/sotOs && bash scripts/smoke-procd.sh > /tmp/smoke-t5.txt 2>&1; echo "exit=$?"
grep -a "PROCD·xvm\|WAL·procd-mut" /tmp/smoke-t5.txt
diff <(grep FAIL /tmp/smoke-baseline.txt) <(grep -vE "PROCD·xvm|WAL·procd-mut" /tmp/smoke-t5.txt | grep FAIL)
```
Expected: both new gates PASS; the diff (excluding the two new gates) shows no other delta vs baseline.

- [ ] **Step 8: Commit**

```bash
git add src/orch/main.c scripts/smoke-procd.sh
git commit -m "feat(procd-gc): WAL gate flipped via orch drain (in-process procd_mut mirror)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 6: Docs + close the pendiente

**Goal:** Record that the deferred blocker is shipped, so HORIZON and the findings doc stop reading as "open."

**Files:**
- Modify: `docs/superpowers/specs/2026-05-29-procd-writer-gate-findings.md`
- Modify: `docs/HORIZON.md` (procd-reaper row)

- [ ] **Step 1: Banner the findings doc as RESOLVED**

At the top of `docs/superpowers/specs/2026-05-29-procd-writer-gate-findings.md`, change the `> **Status**:` block to:
```markdown
> **Status**: RESOLVED — shipped via the explicit-frame recipe (NOT
> vspace_share_mem). Plan: docs/superpowers/plans/2026-05-29-procd-authoritative-gc.md.
> The cross-vspace SHM (RW→procd, RO→orch) + the WAL-gate flip (mirrored from
> orch's drain) are in. This doc is retained as the post-mortem of the
> vspace_share_mem dead-end.
```

- [ ] **Step 2: Flip the HORIZON row**

In `docs/HORIZON.md`, update the procd-reaper row to state the authoritative-GC is shipped: cross-vspace SHM mapping (explicit frames), real ring drain replacing the NTF-only synthesizer, and WAL mirroring from orch's non-blocking drain side; note the interim evict-oldest zombie ring (v0.37.0) remains the wait4 hot-path cache by design.

- [ ] **Step 3: Commit**

```bash
git add docs/HORIZON.md docs/superpowers/specs/2026-05-29-procd-writer-gate-findings.md
git commit -m "docs(procd-gc): mark the writer-gate / authoritative-GC pendiente shipped

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Final verification (run after Task 6)

- [ ] **Full fresh boot + both new gates + clean poweroff + no regression:**
```bash
cd /home/lkz/sotOs
rm -f build/images/sotfs.img && just build 2>&1 | tail -2
just run-headless 120 /tmp/sotos-final.log
echo "--- xvm + WAL + poweroff ---"
grep -a "procd ring resolved\|\[wal\] kind=procd_mut\|POWEROFF · powering off\|fault" /tmp/sotos-final.log | head
echo "--- regression delta ---"
bash scripts/smoke-procd.sh > /tmp/smoke-final.txt 2>&1; echo "exit=$?"
diff <(grep FAIL /tmp/smoke-baseline.txt) <(grep -vE "PROCD·xvm|WAL·procd-mut" /tmp/smoke-final.txt | grep FAIL)
```
Expected: `ring resolved` + `kind=procd_mut` present, clean poweroff, no `fault`, and the regression diff is empty (only the two new gates added, no pre-existing gate regressed).

- [ ] **Release (per the user's stacked-PR super-PR workflow):** squash the arc to a super-PR on main, annotate a version tag (e.g. `v0.47.0-procd-gc`), push, prune. Confirm with the user before tagging.

---

## Self-review notes (author check, completed)

- **Spec coverage:** findings doc §4 steps 1-3 (frames + RW/RO mapping) → Tasks 1-3; step 4 (WAL-gate flip via orch drain) → Task 5; §5 Option (a) "make procd's table visible, do NOT re-route wait4 quick-path" → satisfied (orch reads the RO table; the v0.37.0 zombie ring stays the hot-path cache, untouched).
- **Type/name consistency:** `procd_shm_init(void *shm_base)` is changed everywhere it's declared/called (Task 2 Steps 1-3); `procd_shm_rw_vaddr`/`procd_shm_ro_vaddr` declared in Task 1 Step 4 and consumed in Task 2 Step 4 / Task 3 Step 5; `g_procd_shm_base` added in Task 3 Step 2 and used in Tasks 3+5; `root_map_procd_shm` signature identical across header (Task 1 Step 1) and call (Step 4).
- **No placeholders:** every code step has complete, compilable code; every test step has a runnable command + expected output.
- **Boot-safety ordering:** the riskiest change (the mapping) lands latent in Task 1 and is verified in isolation before any consumer (Tasks 2-3) depends on it; each task leaves a bootable tree.

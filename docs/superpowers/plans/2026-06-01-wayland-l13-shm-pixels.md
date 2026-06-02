# Wayland L13 — wl_shm zero-copy shared frame Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** One hand-rolled Wayland client's `wl_shm` pixel buffer reaches the compositor over a real shared seL4 frame (zero-copy); the compositor reads + checksums the committed frame and a sentinel proves it is live shared memory, not a copy.

**Architecture:** orch allocates the pool frames (`vka_alloc_frame`) and **a copy of each frame cap** (`vka_cnode_copy` — a frame cap maps into only ONE vspace, so the second mapping needs its own cap). orch maps the **originals (RW)** into the **guest** vspace (on `mmap`) and the **copies (read-only)** into the **compositor** vspace (when it recognizes `wl_shm.create_pool`), via the compositor PD cap root mints into orch. Both cap-sets back the SAME physical frames → zero-copy. LUCAS adds `memfd_create` + `mmap(MAP_SHARED, memfd)`; the pool transfer rides the **existing `write()`→`lucas_wayland_forward` path** (NO sendmsg/SCM_RIGHTS — the transport is already a fake MR channel). The compositor gains an object table (dispatch by object type) + the `wl_shm`/surface request set.

**Tech Stack:** C on seL4 (vka cap-copy + sel4utils/vspace cross-vspace mapping), the L12 compositor + LUCAS wayland-forward transport.

**Branch:** `l13-wayland-shm` (off `main` = v0.65.0; the spec is committed on it).

> **Adversarial review baked in (5 critics, all verified vs the tree):** B1 frame-cap-double-map → cap-copy (precedents `src/root/procd_shm_map.c:50/57/86`, `src/orch/fork.c:156-166`); B2 `mmap(MAP_SHARED)` early-returns into the file-backed branch (`handlers_mem.c:447`) → put the memfd branch at the TOP of `lucas_sys_mmap`; B3 `sendmsg` is a no-op stub (`handlers_net.c:1303`) and the wire rides `write()` (`handlers_fs.c:276`) → drop SCM_RIGHTS, route through the one forward path; S1 compositor dispatch collision (`create_pool` vs `bind`, both `obj!=1,opcode 0`, `main.c:106`) → object-table dispatch-by-type; S2/S3 use `st->client_vspace` (`state.h:138`) with a `vspace_reserve_range_at`, NOT an invented `orch_sotbox_pd_cap`; S4 `memfd_create` fully unwired; S5 `lucas_wayland_forward` has no append hook. The compositor PD-cap-via-root-mint half is correct.

---

## Operational constraints (every task)

- **Never `pkill` the operator's QEMU** (`sotfs.img` write lock). Check `ps -C qemu-system-x86_64 --no-headers`; report **BLOCKED** if one runs.
- **Regression-delta** per [[project_sandbox_smoke_baseline]]: root-fault gate `rootserver/root-task.*fault|Unhandled` MUST be 0; guest VMFault count rides ~18-22 (timing-variant, NOT a regression signal); TLS probe must still reach `handshake OK`. Judge by delta, not exit-0.
- **`LC_ALL=C grep -a`** the serial. One call at a time for boot/verify/commit. **`*.bin` fixtures need `git add -f`.**
- Greenfield graphics framing is neutral/observability; controller-verify any diff that trips the cyber-filter.
- **Mid-syscall `seL4_Call` from LUCAS is safe** (does not clobber the guest fault reply cap) — L12 gamma + `procd_client.c`.

---

## File Structure

| File | Responsibility | Task |
|---|---|---|
| `src/root/bootstrap.h`, `src/root/main.c`, `src/orch/main.c` | mint compositor PD cap → orch; new bootstrap field | A1 |
| `src/orch/shm_pool.{c,h}` (new) + `src/orch/CMakeLists.txt` | pool frame alloc + **cap-copy** + two-mode cross-vspace map | A2 |
| (A3 smoke uses A2 + the compositor) | de-risk: one throwaway frame mapped into the compositor PD, read back | A3 |
| `include/lucas/syscalls.h`, `src/lucas/state.h`, `pledge.c`, a handler file | `memfd_create` (319) + `ftruncate` memfd branch + `is_memfd` fd field + shared `alloc_fd` | B1 |
| `src/lucas/handlers_mem.c` (`lucas_sys_mmap`) | `mmap(MAP_SHARED, memfd)` at the TOP → map originals RW into guest | B2 |
| `src/lucas/handlers_net.c` (`lucas_wayland_forward`) | recognize `create_pool`, map compositor copies RO, forward + appended vaddr/size | B3 |
| `src/wayland-compositor/main.c` | object table + dispatch-by-type + wl_shm/surface + read+checksum | C1 |
| `src/test/sotOs-wl-shm/` (new) + CMake + root spawn | hand-rolled client (write-based, no sendmsg) | D1 |

---

## Phase A — orch pool infrastructure + compositor PD cap

### Task A1: Root mints the compositor PD cap into orch

**Files:** `src/root/bootstrap.h`, `src/root/main.c`, `src/orch/main.c`.

The compositor PD cap is `wayland_proc.pd.cptr` (a `sel4utils_process_t`, configured at `src/root/main.c:~397`). Mint a copy into orch's CSpace and pass the slot via bootstrap, exactly like `wayland_listen_ep_slot`. (Confirm orch is configured AFTER the compositor in `root/main.c` so the cap exists at mint time; if not, reorder or mint post-configure.)

- [ ] **Step 1:** In `src/root/bootstrap.h`, beside `wayland_listen_ep_slot`, add `seL4_Word wayland_pd_slot;`.
- [ ] **Step 2:** In `src/root/main.c`, where the listen EP is minted into orch, also mint `wayland_proc.pd.cptr` into orch (same `vka_cspace_make_path` + copy-into-orch pattern), set `bs.wayland_pd_slot`, guard on `wayland_configured`, log `[root] wayland PD minted to orch · slot=%lu`.
- [ ] **Step 3:** In `src/orch/main.c` near `g_wayland_listen_ep = bs.wayland_listen_ep_slot` (~786): add `static seL4_CPtr g_wayland_pd_cap = 0;`, `seL4_CPtr orch_wayland_pd_cap(void){return g_wayland_pd_cap;}`, set `g_wayland_pd_cap = (seL4_CPtr)bs.wayland_pd_slot;`, log active/absent. Declare `orch_wayland_pd_cap` in the header that declares `orch_wayland_listen_ep`.
- [ ] **Step 4:** `just build`; boot `just run-headless 150 /tmp/l13-a1.log` (separate call); gate (separate call): `LC_ALL=C grep -a "wayland PD" /tmp/l13-a1.log` shows root mint + `[orch] wayland PD cap slot=... active`; root-fault gate 0; TLS `handshake OK`; regression-delta vs v0.65.0. Commit `feat(l13): root mints compositor PD cap into orch`.

### Task A2: orch shm-pool — frame alloc + cap-copy + two-mode cross-vspace map

**Files:** Create `src/orch/shm_pool.{c,h}`; register in `src/orch/CMakeLists.txt`.

**The B1 fix is the heart of this task:** a frame cap maps into exactly one vspace. So allocate each frame AND a copy of its cap (`vka_cspace_alloc` + `vka_cnode_copy`). Map the **original (RW)** into the guest and the **copy (read-only)** into the compositor. Follow `src/root/procd_shm_map.c:50` (`vka_cspace_alloc`), `:57` (`vka_cnode_copy` with `seL4_CanRead`), `:86` (map the copy) exactly.

- [ ] **Step 1: Header `src/orch/shm_pool.h`**

```c
#ifndef SOTOS_ORCH_SHM_POOL_H
#define SOTOS_ORCH_SHM_POOL_H
#include <sel4/sel4.h>
#include <vspace/vspace.h>
#include <stdint.h>
#include <stddef.h>
#define ORCH_SHM_MAX_POOLS   4
#define ORCH_SHM_MAX_FRAMES  16          /* 16 * 4 KiB = 64 KiB (L13 uses 4) */

int  orch_shm_pool_alloc(size_t size);   /* -> pool id >=0 (orig + copied caps), or -1 */
/* Map the ORIGINAL caps RW into the guest vspace_t at `base` (reserves the range
 * first so the anon bump allocator + copy_from/to_client stay consistent). */
uintptr_t orch_shm_pool_map_guest(int id, vspace_t *guest_vspace, uintptr_t base);
/* Map the COPY caps read-only into the compositor PD cap at `base` (raw
 * sel4utils_map_page — the compositor has no vspace_t bookkeeper in orch). */
uintptr_t orch_shm_pool_map_compositor(int id, seL4_CPtr comp_pd, uintptr_t base);
size_t orch_shm_pool_size(int id);
size_t orch_shm_pool_nframes(int id);
#endif
```

- [ ] **Step 2: Implementation `src/orch/shm_pool.c`**

```c
#include "shm_pool.h"
#include <stdio.h>
#include <string.h>
#include <vka/vka.h>
#include <vka/object.h>
#include <vka/capops.h>          /* vka_cnode_copy */
#include <sel4utils/mapping.h>
#include <sel4utils/vspace.h>

extern vka_t *orch_vka(void);

#define PAGE_4K 4096u

struct shm_pool {
    int          used;
    size_t       size, nframes;
    vka_object_t frames[ORCH_SHM_MAX_FRAMES];   /* originals (RW → guest) */
    seL4_CPtr    copies[ORCH_SHM_MAX_FRAMES];    /* RO copies (→ compositor) */
};
static struct shm_pool g_pools[ORCH_SHM_MAX_POOLS];

int orch_shm_pool_alloc(size_t size)
{
    if (size == 0) return -1;
    size_t nframes = (size + PAGE_4K - 1) / PAGE_4K;
    if (nframes > ORCH_SHM_MAX_FRAMES) {
        printf("[orch-shm] %zu B (%zu frames) > cap %u\n", size, nframes, ORCH_SHM_MAX_FRAMES);
        return -1;
    }
    int id = -1;
    for (int i = 0; i < ORCH_SHM_MAX_POOLS; ++i) if (!g_pools[i].used) { id = i; break; }
    if (id < 0) { printf("[orch-shm] no free pool slot\n"); return -1; }

    vka_t *vka = orch_vka();
    struct shm_pool *p = &g_pools[id];
    memset(p, 0, sizeof(*p));
    for (size_t i = 0; i < nframes; ++i) {
        if (vka_alloc_frame(vka, seL4_PageBits, &p->frames[i])) {
            printf("[orch-shm] vka_alloc_frame %zu failed\n", i); return -1;
        }
        /* B1 · a frame cap maps into ONE vspace — copy it for the 2nd mapping.
         * Pattern: procd_shm_map.c:50/57. Read-only copy → compositor. */
        cspacepath_t src, dst;
        vka_cspace_make_path(vka, p->frames[i].cptr, &src);
        if (vka_cspace_alloc_path(vka, &dst)) { printf("[orch-shm] cspace_alloc %zu failed\n", i); return -1; }
        if (vka_cnode_copy(&dst, &src, seL4_CanRead)) { printf("[orch-shm] cnode_copy %zu failed\n", i); return -1; }
        p->copies[i] = dst.capPtr;
    }
    p->used = 1; p->size = size; p->nframes = nframes;
    printf("[orch-shm] pool id=%d size=%zu frames=%zu (orig+RO copy each)\n", id, size, nframes);
    return id;
}

uintptr_t orch_shm_pool_map_guest(int id, vspace_t *gv, uintptr_t base)
{
    if (id < 0 || id >= ORCH_SHM_MAX_POOLS || !g_pools[id].used || !gv) return 0;
    struct shm_pool *p = &g_pools[id];
    /* Reserve so the anon bump allocator / copy_from_client stay consistent (S2). */
    reservation_t r = vspace_reserve_range_at(gv, (void *)base, p->nframes * PAGE_4K,
                                              seL4_AllRights, 1);
    if (!r.res) { printf("[orch-shm] guest reserve @0x%lx failed\n", base); return 0; }
    seL4_CPtr caps[ORCH_SHM_MAX_FRAMES];
    for (size_t i = 0; i < p->nframes; ++i) caps[i] = p->frames[i].cptr;
    int err = vspace_map_pages_at_vaddr(gv, caps, NULL, (void *)base, p->nframes,
                                        seL4_PageBits, r);
    if (err) { printf("[orch-shm] guest map @0x%lx err=%d\n", base, err); return 0; }
    printf("[orch-shm] pool id=%d → guest @0x%lx (%zu frames, RW)\n", id, base, p->nframes);
    return base;
}

uintptr_t orch_shm_pool_map_compositor(int id, seL4_CPtr comp_pd, uintptr_t base)
{
    if (id < 0 || id >= ORCH_SHM_MAX_POOLS || !g_pools[id].used || comp_pd == 0) return 0;
    struct shm_pool *p = &g_pools[id];
    vka_t *vka = orch_vka();
    for (size_t i = 0; i < p->nframes; ++i) {
        vka_object_t paging[VSPACE_MAP_PAGING_OBJECTS]; int npaging = VSPACE_MAP_PAGING_OBJECTS;
        int err = sel4utils_map_page(vka, comp_pd, p->copies[i], (void *)(base + i*PAGE_4K),
                                     seL4_CanRead, 1, paging, &npaging);
        if (err) { printf("[orch-shm] comp map frame=%zu @0x%lx err=%d\n", i, base+i*PAGE_4K, err); return 0; }
    }
    printf("[orch-shm] pool id=%d → compositor pd=%lu @0x%lx (%zu frames, RO)\n",
           id, (unsigned long)comp_pd, base, p->nframes);
    return base;
}

size_t orch_shm_pool_size(int id){ return (id>=0&&id<ORCH_SHM_MAX_POOLS&&g_pools[id].used)?g_pools[id].size:0; }
size_t orch_shm_pool_nframes(int id){ return (id>=0&&id<ORCH_SHM_MAX_POOLS&&g_pools[id].used)?g_pools[id].nframes:0; }
```

Implementer: verify the exact `vka_cnode_copy`/`vka_cspace_alloc_path` signatures against `src/root/procd_shm_map.c:50-57`; confirm `vspace_map_pages_at_vaddr`/`vspace_reserve_range_at` usage against `src/orch/fork.c:156-166`. `orch_vka()` per `spawn.c:180`. The guest `vspace_t` is `&st->client_vspace_abs` (S3, supplied by the B2 caller).

- [ ] **Step 3:** Add `shm_pool.c` to `src/orch/CMakeLists.txt`. `just build` clean. Commit `feat(l13): orch shm-pool — frame alloc + RO cap-copy + two-mode cross-vspace map`.

### Task A3: De-risk smoke — one throwaway frame mapped into the compositor PD, read back

**Files:** a temporary probe in orch boot + a temporary compositor read (REVERTED before A2's real use, or gated behind a `#if L13_SMOKE`). This proves the cross-vspace share works before B/C depend on it (the review's explicit de-risk).

- [ ] **Step 1:** In orch boot (after `g_wayland_pd_cap` is set), behind `#if L13_SMOKE`: `int id = orch_shm_pool_alloc(4096);` map the original into orch's own scratch (write a magic `0xC0FFEE13` to byte 0), `orch_shm_pool_map_compositor(id, orch_wayland_pd_cap(), 0x60000000)`, then send the compositor a one-off message telling it to read `*(uint32_t*)0x60000000` and print it.
- [ ] **Step 2:** Boot; gate: the compositor prints `0xC0FFEE13` read from its mapping → **cross-vspace zero-copy share confirmed**. If it faults or reads garbage, STOP — the mapping model is wrong; do not build B/C. Report findings.
- [ ] **Step 3:** Remove/disable the `#if L13_SMOKE` probe (no commit of the smoke, or commit then revert). This task gates the architecture, not the deliverable.

---

## Phase B — LUCAS: memfd + mmap(MAP_SHARED) + create_pool recognition

### Task B1: Wire `memfd_create` + the `ftruncate` memfd branch (S4)

**Files:** `include/lucas/syscalls.h`, `src/lucas/state.h`, `src/lucas/pledge.c`, the dispatch switch, `src/lucas/handlers_python.c` (ftruncate), and the fd allocator.

- [ ] **Step 1:** `include/lucas/syscalls.h`: `#define LX_SYS_memfd_create 319`.
- [ ] **Step 2:** `src/lucas/state.h` `lucas_fd_t`: add `int is_memfd; int shm_pool_id; size_t shm_pool_size; uintptr_t shm_guest_vaddr;`. Zero/`-1`-init at EVERY fd-reset site (grep for where `kind`/fds are reset; the wl fd path too).
- [ ] **Step 3:** Export a shared fd allocator. There are two file-local `static alloc_fd`; promote one to `int lucas_fd_alloc(lucas_state_t *st)` in a shared spot (or reuse the existing one in the same TU as memfd). Confirm which TU the memfd handler lands in and call the right allocator.
- [ ] **Step 4:** `lucas_sys_memfd_create(st, name_ptr, flags)`: `int fd = <alloc_fd>(st); if (fd<0) return -24; st->fds[fd].is_memfd=1; st->fds[fd].shm_pool_id=-1; printf("[l13-memfd] fd=%d\n", fd); return fd;`. Add the dispatch case for `LX_SYS_memfd_create` and allow it in `pledge.c`.
- [ ] **Step 5:** `lucas_sys_ftruncate` (`handlers_python.c:459`) — add at the TOP, before its blanket `return 0`:
```c
if (fd_in_range && st->fds[fd].is_memfd) {
    int pid = orch_shm_pool_alloc((size_t)length);
    if (pid < 0) return -12;
    st->fds[fd].shm_pool_id = pid; st->fds[fd].shm_pool_size = (size_t)length;
    printf("[l13-ftruncate] memfd fd=%d size=%lu pool=%d\n", fd, (unsigned long)length, pid);
    return 0;
}
```
- [ ] **Step 6:** `just build` clean. Commit `feat(l13): LUCAS memfd_create + ftruncate pool-alloc wiring`.

### Task B2: `mmap(MAP_SHARED, memfd)` at the TOP of `lucas_sys_mmap` → map originals into the guest (B2/S2/S3)

**Files:** `src/lucas/handlers_mem.c`.

- [ ] **Step 1:** At the very TOP of `lucas_sys_mmap` (BEFORE the `if (!(flags & LX_MAP_ANONYMOUS)) return lucas_mmap_file_backed(...)` at `:447`):
```c
if (fd >= 0 && fd_in_range && st->fds[fd].is_memfd && (flags & LX_MAP_SHARED)) {
    int pid = st->fds[fd].shm_pool_id;
    if (pid < 0) return -22;                       /* ftruncate must precede mmap */
    uintptr_t gbase = LUCAS_SHM_POOL_BASE;          /* see state.h; high band, clear of D3/N3 */
    uintptr_t va = orch_shm_pool_map_guest(pid, &st->client_vspace_abs, gbase);
    if (!va) return -12;
    st->fds[fd].shm_guest_vaddr = va;
    printf("[l13-mmap] memfd fd=%d pool=%d → guest @0x%lx (%zu B)\n", fd, pid, va, st->fds[fd].shm_pool_size);
    return (int64_t)va;
}
```
- [ ] **Step 2:** Define `LUCAS_SHM_POOL_BASE` in `state.h` in a band clear of `LUCAS_MMAP_BASE` (0x40000000), the anon high-water, and the D3/N3 spans (PIE 0x100000000 / ld-musl 0x140000000): use **`0x200000000`** (the 0x2_0000_0000 band, per S2). Confirm `LX_MAP_SHARED` is defined (add if missing). One pool per process for L13.
- [ ] **Step 3:** `just build` clean. Commit `feat(l13): mmap(MAP_SHARED,memfd) maps the shared pool into the guest`.

### Task B3: Recognize `wl_shm.create_pool` in `lucas_wayland_forward`; map compositor copies; forward + vaddr/size (B3/S5)

**Files:** `src/lucas/handlers_net.c` (`lucas_wayland_forward` ~631), `src/lucas/state.h` (wl fd state).

NO sendmsg, NO SCM_RIGHTS. The fixture sends `create_pool` through the same `write()`→`lucas_wayland_forward` path as all wire, carrying the memfd fd as a wire word (sotOs convention — the transport is already MR-words, not byte-exact). LUCAS tracks the bound `wl_shm` object id (the registry advertises `wl_shm` as global **name=2** per the compositor's `GLOBALS`), recognizes `create_pool`, maps the compositor copies, and forwards with `vaddr`+`size` appended.

- [ ] **Step 1:** Add to the wl fd's `lucas_fd_t` state: `uint32_t wl_shm_obj_id;` (0 = not yet bound). In the forward path, when the request is `wl_registry.bind` with `name==2` (wl_shm), record the bound `new_id` (last wire word) into `wl_shm_obj_id`.
- [ ] **Step 2:** Recognize `create_pool`: request `obj == wl_shm_obj_id && opcode == 0`. The fixture's create_pool wire (sotOs layout) is `[pool_new_id, hdr(op0,size), memfd_fd, pool_size]`. Read `memfd_fd = words[2]`; if `st->fds[memfd_fd].is_memfd && shm_pool_id>=0`:
```c
int pid = st->fds[memfd_fd].shm_pool_id;
uintptr_t cva = orch_shm_pool_map_compositor(pid, orch_wayland_pd_cap(), COMPOSITOR_SHM_POOL_BASE);
if (!cva) { /* return -EPROTO to client */ }
uint32_t extra[2] = { (uint32_t)(cva & 0xffffffff), (uint32_t)orch_shm_pool_size(pid) };
/* forward the create_pool request words + extra[] via the append hook (Step 3) */
```
Define `COMPOSITOR_SHM_POOL_BASE 0x60000000` (compositor ELF tops ≈0x42a9d0; very likely free — A3 smoke confirms; if A3 faulted at 0x60000000, pick a higher band and update C1 to match). Keep cva within 32 bits (the band is, by construction).
- [ ] **Step 3:** Add the append hook (S5): `lucas_wayland_forward_ex(st, fd, buf, nwords, const uint32_t *extra, int n_extra)` — like `lucas_wayland_forward` (`:631`) but after packing `nwords` MRs from the guest buffer, `seL4_SetMR(nwords+i, extra[i])` and Call with `nwords+n_extra` (assert `≤64`, the existing `:642` cap). The old `lucas_wayland_forward` becomes `..._ex(..., NULL, 0)`.
- [ ] **Step 4:** `just build` clean. Commit `feat(l13): create_pool recognition → map compositor copy + forward vaddr/size (no SCM_RIGHTS)`.

---

## Phase C — Compositor: object table, dispatch-by-type, read+checksum (S1)

### Task C1: compositor handles the L13 request set by OBJECT TYPE

**Files:** `src/wayland-compositor/main.c`.

**The S1 fix:** the current `if (obj != 1 && opcode == 0)` branch (`:106`) treats `create_pool` as `bind`. Replace with an object-table lookup BEFORE the opcode switch.

- [ ] **Step 1: object table + helpers** (top of `main`):
```c
enum wl_otype { WL_NONE=0, WL_REGISTRY, WL_SHM, WL_COMPOSITOR_OBJ, WL_POOL, WL_BUFFER, WL_SURFACE };
struct wl_obj { uint32_t id; enum wl_otype type;
                uintptr_t vaddr; uint32_t size;                 /* pool */
                uint32_t offset,w,h,stride,format;              /* buffer */
                uint32_t pending_buffer; };                     /* surface */
static struct wl_obj objs[32]; static int n_objs;
/* obj_add(id,type)->&slot (bounds-checked, ≤32); obj_find(id)->&slot|NULL */
```
- [ ] **Step 2: bind RECORDS the new_id→type** (fix `:132` which only logs): in the bind branch, after resolving `name`→global, `obj_add(bound_new_id, name==1?WL_COMPOSITOR_OBJ:WL_SHM)`. When binding `wl_shm`, also emit `wl_shm.format(ARGB8888=0)` + `format(XRGB8888=1)` events (opcode 0 on the bound id) in the reply.
- [ ] **Step 3: dispatch by type BEFORE opcode.** After parsing `obj`: if `obj==1` → display (sync/get_registry, as today). Else `o=obj_find(obj)`; switch `o->type`:
  - `WL_REGISTRY` + op 0 → bind (as Step 2).
  - `WL_SHM` + op 0 → **create_pool**: `pool_new_id=words[0]`; read appended `cva=words[nwords]`, `size=words[nwords+1]` (the B3 extra words); `obj_add(pool_new_id, WL_POOL)`; set `vaddr=cva`, `size`. Log `[wl-compositor] create_pool id=%u vaddr=0x%lx size=%u`.
  - `WL_POOL` + op 0 → **create_buffer**: `obj_add(buf_new_id, WL_BUFFER)`; resolve pool=`o`; `vaddr=pool->vaddr+offset`; store `offset,w,h,stride,format`; **bounds-check `offset + (uint64_t)h*stride <= pool->size`** else EPROTO (honeypot hardening).
  - `WL_COMPOSITOR_OBJ` + op 0 → **create_surface**: `obj_add(surf_new_id, WL_SURFACE)`.
  - `WL_SURFACE` + op 1 → **attach**: `o->pending_buffer = words[...]`.
  - `WL_SURFACE` + op 6 → **commit**: resolve `o->pending_buffer`→buffer; FNV-1a over `h*stride` bytes at `buffer->vaddr`; log dims/fmt/`fnv1a`/`px0`; if `px0==0xDEADBEEF` print `zero-copy sentinel observed`; emit `wl_buffer.release(buffer)`.
```c
static uint32_t fnv1a(const uint8_t *p, size_t n){uint32_t h=2166136261u;for(size_t i=0;i<n;i++){h^=p[i];h*=16777619u;}return h;}
```
- [ ] **Step 4:** `just build` clean (boot deferred to D2). Commit `feat(l13): compositor object table + dispatch-by-type + wl_shm/surface read+checksum`.

---

## Phase D — Fixture + the gate

### Task D1: hand-rolled client `sotOs-wl-shm` (write-based, no sendmsg)

**Files:** Create `src/test/sotOs-wl-shm/wl_shm.c` + `CMakeLists.txt`; add to `src/root/CMakeLists.txt` + the boot spawn sequence (copy `src/test/sotOs-wayland-sync/` exactly).

- [ ] **Step 1:** Client sequence (mirror sotOs-wayland-sync's connect + the L12 wire-via-`write()`):
  1. `connect(AF_UNIX, "/run/user/1000/wayland-0")`.
  2. `get_registry`; `bind(name=2 wl_shm)` → `wl_shm_id`; `bind(name=1 wl_compositor)` → `wl_comp_id`. (Read back `wl_shm.format` events.)
  3. `fd = memfd_create("wl-shm", 0)`; `ftruncate(fd, 64*64*4)`; `pool = (uint32_t*)mmap(NULL, 64*64*4, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0)`.
  4. draw: `for(y) for(x) pool[y*64+x] = 0xFF000000u|((uint32_t)x<<16)|((uint32_t)y<<8)|(uint32_t)((x^y)&0xFF);`
  5. `create_pool` via `write()` with the sotOs wire `[pool_new_id, hdr(op0), fd, 64*64*4]`; `create_buffer(pool, 0, 64,64, 64*4, XRGB8888=1)`; `create_surface()`; `attach(buffer,0,0)` — all via `write()`.
  6. **sentinel:** `pool[0] = 0xDEADBEEFu;` (AFTER attach, BEFORE commit).
  7. `commit()` via `write()`.
  8. log `printf("[wl-shm-fixture] drew 64x64 expected fnv1a=0x%08x\n", fnv1a((uint8_t*)pool, 64*64*4));` (recompute AFTER the sentinel write, matching what the compositor reads — same FNV-1a constants as C1: `2166136261u`/`16777619u`).
- [ ] **Step 2:** CMake + root spawn wiring (copy `sotOs-wayland-sync`); `git add -f` the `.bin` if applicable. `just build`.
- [ ] **Step 3:** Commit `feat(l13): sotOs-wl-shm hand-rolled client fixture (write-based)`.

### Task D2: boot gate (controller — verify, NO commit)

- [ ] **Step 1:** `ps -C qemu-system-x86_64 --no-headers` → BLOCKED if running. Boot `just run-headless 150 /tmp/l13-d2.log`.
- [ ] **Step 2 (separate call):**
```bash
echo "fixture expected:"; LC_ALL=C grep -a "wl-shm-fixture.*expected fnv1a" /tmp/l13-d2.log
echo "compositor read:"; LC_ALL=C grep -a "wl-compositor] commit" /tmp/l13-d2.log
echo "zero-copy:"; LC_ALL=C grep -a "zero-copy sentinel observed" /tmp/l13-d2.log
echo "root-fault gate (must be empty):"; LC_ALL=C grep -aE "rootserver/root-task.*fault|Unhandled" /tmp/l13-d2.log || echo "(clean)"
echo "TLS:"; LC_ALL=C grep -a "handshake OK" /tmp/l13-d2.log
echo "VMFault count (~18-22):"; LC_ALL=C grep -ac "FAULT VMFault" /tmp/l13-d2.log
```
Expected: compositor `fnv1a=` equals fixture `expected fnv1a=`; `zero-copy sentinel observed` present; root-fault gate empty; TLS `handshake OK`; VMFault in band. Checksum-equality + sentinel together prove zero-copy real-pixel transfer.

---

## Final review

Dispatch a final reviewer over `git diff main...l13-wayland-shm`: the cap-copy + two-mode map (A2 — RO copy to compositor, RW original to guest, both back the same frames), the A3 smoke result, `mmap` memfd branch at the TOP (B2), the `create_pool` recognition + append hook (B3), the compositor dispatch-by-type + bounds-check (C1), and the fixture FNV-1a constants matching C1.

## Closure (super-PR + tag — needs explicit operator go-ahead)

`l13-wayland-shm` → `release/v0.66.0-wayland-l13-shm` off `origin/main` → squash → PR → squash-merge → tag **`v0.66.0-wayland-l13-shm`** → prune. Update memory: `project_wayland_l12_arc.md` (L13 done, L14 next), `project_v1_0_manifesto.md`, `MEMORY.md`. **Do not merge/tag without the operator's go-ahead.**

---

## Self-review (against the spec + the 5-critic review)

- B1 frame-cap-double-map → cap-copy (orig RW guest / RO copy compositor) → A2. ✓
- B2 `mmap(MAP_SHARED)` early-return → memfd branch at TOP of `lucas_sys_mmap` → B2. ✓
- B3 sendmsg stub / transport split → dropped SCM_RIGHTS, route via `write()`→`lucas_wayland_forward` + append hook → B3/S5. ✓
- S1 compositor dispatch collision → object-table dispatch-by-type; bind records new_id→type → C1. ✓
- S2/S3 invented PD accessor → `st->client_vspace_abs` + `vspace_reserve_range_at`, base 0x200000000 → A2/B2. ✓
- S4 memfd unwired → syscall 319 + dispatch + pledge + `is_memfd` + shared alloc_fd + ftruncate branch → B1. ✓
- A3 de-risk smoke (one-frame compositor map-and-read) before B/C → A3. ✓
- NITs folded: compositor `seL4_CanRead` (A2 copies + compositor map), bounds-check (C1), base-band choices (B2/B3), 16-frame cap comment (A2). ✓
- L14 deferred. ✓
- **Placeholder honesty:** A2/C1/D1 carry full new code; A1/B1-B3 carry exact file:line anchors + the precedent to copy (procd_shm_map.c, fork.c) for the codebase-specific cap/vspace calls the implementer verifies. A3 gates the architecture before the dependent phases.

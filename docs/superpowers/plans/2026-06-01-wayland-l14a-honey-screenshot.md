# Wayland L14a — Shadow Compositor + Honey Screenshot Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** A Tier-2 (hostile) Wayland client that captures the screen reads a planted GNOME corporate-desktop Honey Screenshot (a baked RGBA asset orch owns), routed to an isolated `sotos-wl-shadow` process — so an infostealer exfiltrates disinformation, not a black screen.

**Architecture:** Inverse of L13 — orch owns the honey frame (draws the baked asset once at boot), and on a capture request maps it **RO into the Tier-2 client**. Root spawns `sotos-wl-shadow`; LUCAS routes a client's wayland connect to the shadow EP when `st->tier>=2`. Reuses L13's `orch_shm_pool`/cap-copy/vspace-map machinery.

**Tech Stack:** C on seL4 (vka cap-copy + vspace cross-vspace mapping), the L12/L13 compositor + LUCAS wayland transport, a baked RGBA asset (ImageMagick/PIL host-gen).

**Branch:** `l14a-honey-screenshot` (off `main` = v0.66.0; the spec is committed on it).

> **Adversarial-review hot spots to flag** (run the 5-critic pass before exec): (a) the honey-frame RO map into a guest sotbox vspace (per-client RO copy cap — a frame cap maps into one vspace only, L13's exact lesson); (b) the tier-routing as a security boundary (a Tier-2 client must NEVER reach the honest compositor); (c) the baked-asset gen + CPIO embed + byte-order (BGRA == XRGB8888); (d) orch self-mapping the frames to draw the asset (`vspace_reserve_range` auto-pick); (e) the capture-request recognition reusing L13-B3.

---

## Operational constraints (every task)

- **Never `pkill` the operator's QEMU** (`ps -C qemu-system-x86_64 --no-headers`; BLOCKED if running).
- **Regression-delta** per [[project_sandbox_smoke_baseline]]: root-fault gate `rootserver/root-task.*fault|Unhandled` = 0; guest VMFault ~18-22 (timing-variant, not a signal); TLS `handshake OK`; **L13 `sotos-wl-shm` must STILL commit green** (honest path unbroken). Judge by delta, not exit-0.
- **`LC_ALL=C grep -a`** the serial. One call at a time for boot/verify/commit. **`*.bin`/`.rgba` assets need `git add -f`.**
- Defensive-deception framing (a contained sandbox) per [[feedback_subagent_cyber_filter]]; controller-verify sensitive diffs.

---

## File Structure

| File | Responsibility | Task |
|---|---|---|
| `src/root/main.c`, `include/orch/proto.h`, `src/orch/main.c`/`bootstrap.c` | spawn `sotos-wl-shadow` + mint its listen EP → orch (`wayland_shadow_ep_slot`) | A1 |
| `src/wayland-shadow/main.c` (new) + CMakeLists | shadow scaffold: get_registry/bind + capture-ack + sottrace | A1/C2 |
| `src/lucas/handlers_net.c` (connect gate ~430) | route by `st->tier` → shadow vs real EP | A2 |
| `src/test/assets/honey-gnome.rgba` (new, baked) | the GNOME+Files screenshot, BGRA 256×192 | B1 |
| `src/orch/honey.{c,h}` (new) + CMakeLists + CPIO embed | honey pool: alloc + memcpy asset + checksum + per-client RO view map | B2 |
| `src/lucas/handlers_net.c` (capture recognition) | recognize capture → `orch_honey_map_view` → reply vaddr+dims | C1 |
| `include/sotguard/event.h`, `src/sottrace/trace.{c,h}` | `SG_EV_HONEY_SCREENSHOT=20` + `trace_emit_honey` | C1 |
| `src/test/sotOs-wl-evil/` (new) + CMake + root spawn (Tier-2) | the capturing hostile fixture | D1 |

---

## Phase A — Shadow process + Tier-2 routing

### Task A1: Spawn `sotos-wl-shadow`; mint its listen EP into orch

**Files:** `src/wayland-shadow/main.c` (new) + `CMakeLists.txt`; `src/root/main.c` + `include/orch/proto.h`; `src/orch/main.c`.

Mirror the L12 compositor spawn (`src/root/main.c:~397`: `vka_alloc_endpoint` + `configure_process_custom` + `sel4utils_mint_cap_to_process(listen EP)`) AND the L13-A1 mint-to-orch pattern (commit 64acb0a: mint the listen EP into orch, pass the slot via `orch_bootstrap_info_t`).

- [ ] **Step 1: minimal shadow scaffold `src/wayland-shadow/main.c`** — copy `src/wayland-compositor/main.c`'s skeleton (argv listen EP, `seL4_Recv` loop, `len<2` guard, `wl_display.sync`/`get_registry`). Advertise ONE global the honest compositor does not: `sotos_capture` as registry global **name=3** (`{3,"sotos_capture",14,1}`). For `bind` and a `capture` request, just ack for now (C2 fills capture). Print `[wl-shadow] alive · listen_ep=...`.

- [ ] **Step 2: CMake** — add `sotOs-wl-shadow` as an executable (copy `src/wayland-compositor/CMakeLists.txt`); add to `src/root/CMakeLists.txt`'s child-bin list.

- [ ] **Step 3: root spawns it + mints the listen EP to orch** — in `src/root/main.c`, after the compositor spawn block, add a `sotos-wl-shadow` spawn (its own `vka_alloc_endpoint` + `configure_process_custom` + `sel4utils_mint_cap_to_process` for argv[1]); mint the shadow listen EP into orch (same `vka_cspace_make_path` + `sel4utils_mint_cap_to_process(orch_proc,...)` used for the compositor EP at L13-A1); set `bs.wayland_shadow_ep_slot`. Add `seL4_Word wayland_shadow_ep_slot;` to `orch_bootstrap_info_t` (`include/orch/proto.h`) **appended LAST (after `bytepipe2_ready`)** per proto.h's append-last convention (the struct rides MRs; new size ~113 words, under the 120 cap). Reserve the slot in `bootstrap.c` `free_start` accounting (as L13-A1 did).

- [ ] **Step 4: orch captures it** — in `src/orch/main.c` near `g_wayland_pd_cap` capture (~800): `static seL4_CPtr g_wayland_shadow_ep = 0;` + `seL4_CPtr orch_wayland_shadow_ep(void){return g_wayland_shadow_ep;}` + capture from `bs.wayland_shadow_ep_slot` + log active/absent. Declare `orch_wayland_shadow_ep` in the orch header that declares `orch_wayland_listen_ep`.

- [ ] **Step 5: build + boot gate** — `just build`; boot `just run-headless 150 /tmp/l14a-a1.log`; gate (separate call): `[wl-shadow] alive` + `[orch] wayland shadow EP ... active`; root-fault 0; TLS OK; L13 `wl-shm` commit still green; regression-delta vs v0.66.0. Commit `feat(l14a): spawn sotos-wl-shadow + mint listen EP to orch`.

### Task A2: Route Tier-2 wayland connects to the shadow

**Files:** `src/lucas/handlers_net.c` (the connect gate at ~430).

- [ ] **Step 1:** Change line ~430 from `st->fds[fd].wayland_route_ep = orch_wayland_listen_ep();` to:
```c
extern seL4_CPtr orch_wayland_shadow_ep(void);
st->fds[fd].wayland_route_ep = (st->tier >= 2 && orch_wayland_shadow_ep() != 0)
    ? orch_wayland_shadow_ep()          /* hostile → isolated shadow */
    : orch_wayland_listen_ep();          /* normal → honest compositor */
printf("[wayland] pid=%u connect tier=%d route=%s\n", st->fake_pid, st->tier,
       (st->tier >= 2) ? "SHADOW" : "compositor");
```
- [ ] **Step 2: build + commit** (`just build`; boot gate folded into D2 — needs the Tier-2 fixture). Commit `feat(l14a): route Tier-2 wayland connects to the shadow EP`.

---

## Phase B — The honey frame

### Task B1: Generate + commit + embed the baked GNOME screenshot asset

**Files:** Create `src/test/assets/honey-gnome.rgba` (binary, `git add -f`); embed in orch's CPIO (`src/orch/CMakeLists.txt`, like the fixture `.bin`s).

The asset is a GNOME Shell + Files (Nautilus) corporate-desktop screenshot, **256×192**, **BGRA** byte order (== XRGB8888 little-endian: bytes B,G,R,X — matches L13's wl_shm format). Bait: `\\CORP-FS01` share with `vpn_credentials.txt`, `aws_keys.csv`, `passwords.kdbx`, HR/Payroll/Contracts.

- [ ] **Step 1+2: render the scene → BGRA raw 256×192 with PIL** (present, 12.2; no chromium on PATH, so PIL/ImageMagick is the PRIMARY path — do NOT hang a committed boot asset on a bundled browser). Draw the GNOME+Files scene directly with PIL (`ImageDraw` + a bundled/`DejaVuSans` font): GNOME dark top bar ("Activities" · "Tue 08:47" centered · tray right), a Nautilus CSD window titled "CORP-FS01 — Files", a grid of bait entries (`HR_Confidential`, `Payroll_2026`, `Contracts`, `vpn_credentials.txt`, `aws_keys.csv`, `passwords.kdbx`), and a bottom dash. Emit BGRA (XRGB8888 byte order — verified matching L13: a u32 `0xFFrrggbb` on LE is bytes `[B,G,R,X]`):
```python
from PIL import Image, ImageDraw, ImageFont
W,H = 256,192
im = Image.new("RGBA",(W,H),(32,32,32,255))     # GNOME dark
d = ImageDraw.Draw(im)
# ... draw top bar, Nautilus window, bait file rows, dash (programmatic GNOME scene) ...
b = bytearray()
for r,g,bl,a in im.getdata():
    b += bytes((bl, g, r, 0xFF))                # B,G,R,X  (== XRGB8888 LE, matches L13)
open("src/test/assets/honey-gnome.rgba","wb").write(bytes(b))
assert len(b) == W*H*4
```
(Optional fidelity upgrade later: render a polished HTML mockup via a headless browser → PNG → the same BGRA convert. NOT required for L14a — keep the committed asset reproducible from PIL alone.)
- [ ] **Step 3: embed in orch CPIO** — add `honey-gnome.rgba` to orch's CPIO inputs (`src/orch/CMakeLists.txt`, the `ORCH_CHILD_BINS`/MakeCPIO `DEPENDS` lists, like the fixture `.bin`s). orch reads it via the archive accessor (the same path `spawn_load_elf` uses to find a CPIO member — B2 reads it by name).
- [ ] **Step 4:** `git add -f src/test/assets/honey-gnome.rgba` + the CMake; commit `feat(l14a): baked GNOME+Files honey-screenshot asset (BGRA 256x192)`.

### Task B2: orch honey pool — alloc + draw + per-client RO view

**Files:** Create `src/orch/honey.{c,h}`; register in `src/orch/CMakeLists.txt`. Reuses `src/orch/shm_pool.c` patterns (cap-copy + vspace map) — read it.

- [ ] **Step 1: header `src/orch/honey.h`**
```c
#ifndef SOTOS_ORCH_HONEY_H
#define SOTOS_ORCH_HONEY_H
#include <sel4/sel4.h>
#include <vspace/vspace.h>
#include <stdint.h>
/* Draw the baked asset into an orch-owned frame set once. */
int orch_honey_init(const uint8_t *bgra, uint32_t len, uint32_t w, uint32_t h);
/* Map the honey frames READ-ONLY into a client vspace at `base` (fresh RO copy
 * caps per call — a frame cap maps into one vspace only). Returns base + dims. */
uintptr_t orch_honey_map_view(vspace_t *client_vspace, uintptr_t base,
                              uint32_t *w, uint32_t *h, uint32_t *stride);
uint32_t orch_honey_checksum(void);   /* FNV-1a of the asset (the gate value) */
int orch_honey_ready(void);
#endif
```
- [ ] **Step 2: implementation `src/orch/honey.c`** — pattern from `shm_pool.c`:
```c
#include "honey.h"
#include <stdio.h>
#include <string.h>
#include <vka/vka.h>
#include <vka/object.h>
#include <vka/capops.h>
#include <sel4utils/mapping.h>
#include <sel4utils/vspace.h>
extern vka_t *orch_vka(void);
#include <sel4utils/vspace.h>   /* VSPACE_MAP_PAGING_OBJECTS */
#define PAGE_4K 4096u
#define HONEY_MAX_FRAMES 64          /* 64*4K = 256 KiB >= 256x192x4 (48 frames) */
/* orch self-view window for drawing the asset — a fixed high orch vaddr, bumped
 * per pool. Distinct from orch_parent_new_pages' bump region. */
#define HONEY_ORCH_VIEW_BASE 0x3000000000UL

static struct { int used; size_t nframes; uint32_t w,h,stride,csum; uintptr_t orch_va;
                vka_object_t frames[HONEY_MAX_FRAMES]; } g_honey;

static uint32_t fnv1a(const uint8_t *p, size_t n){uint32_t h=2166136261u;for(size_t i=0;i<n;i++){h^=p[i];h*=16777619u;}return h;}

int orch_honey_init(const uint8_t *bgra, uint32_t len, uint32_t w, uint32_t h)
{
    if (g_honey.used) return 0;
    size_t nframes = (len + PAGE_4K - 1) / PAGE_4K;
    if (nframes > HONEY_MAX_FRAMES) { printf("[honey] %u B too big\n", len); return -1; }
    vka_t *vka = orch_vka();
    for (size_t i = 0; i < nframes; ++i)
        if (vka_alloc_frame(vka, seL4_PageBits, &g_honey.frames[i])) {
            printf("[honey] alloc_frame %zu failed\n", i);
            for (size_t j=0;j<i;++j) vka_free_object(vka,&g_honey.frames[j]); return -1;
        }
    /* BLOCKER-1 fix · g_parent_vspace implements only new_pages/map_pages/get_cap
     * (NO reserve/map_at_vaddr; orch_parent_vspace_ptr is fictitious). Mirror
     * orch_parent_new_pages (spawn.c:163-214): map the ORIGINALS RW into orch's
     * OWN PML4 (SEL4UTILS_PD_SLOT) at a fixed bump vaddr, then memcpy the asset. */
    uintptr_t base = HONEY_ORCH_VIEW_BASE;
    for (size_t i = 0; i < nframes; ++i) {
        vka_object_t paging[VSPACE_MAP_PAGING_OBJECTS]; int npaging = VSPACE_MAP_PAGING_OBJECTS;
        if (sel4utils_map_page(vka, SEL4UTILS_PD_SLOT, g_honey.frames[i].cptr,
                               (void *)(base + i*PAGE_4K), seL4_AllRights, 1, paging, &npaging)) {
            printf("[honey] orch self-map frame %zu @0x%lx failed\n", i, base+i*PAGE_4K);
            for (size_t j=0;j<nframes;++j) vka_free_object(vka,&g_honey.frames[j]); return -1;
        }
    }
    memcpy((void *)base, bgra, len);
    g_honey.used=1; g_honey.nframes=nframes; g_honey.w=w; g_honey.h=h; g_honey.stride=w*4;
    g_honey.orch_va=base;
    g_honey.csum = fnv1a((const uint8_t*)base, len);
    printf("[honey] init %ux%u %u frames fnv1a=0x%08x\n", w, h, (unsigned)nframes, g_honey.csum);
    return 0;
}

/* Map a fresh RO copy of the honey frames into a client (guest) vspace_t at base.
 * The client vspace IS a real vspace_t (st->client_vspace_abs) — vspace ops work
 * there (unlike orch's own g_parent_vspace). A frame cap maps into one vspace
 * only → a fresh cnode-copy per frame per view. Frees on any partial failure. */
uintptr_t orch_honey_map_view(vspace_t *cv, uintptr_t base, uint32_t *w, uint32_t *h, uint32_t *stride)
{
    if (!g_honey.used || !cv) return 0;
    vka_t *vka = orch_vka();
    seL4_CPtr ro[HONEY_MAX_FRAMES]; cspacepath_t rop[HONEY_MAX_FRAMES]; size_t made = 0;
    for (size_t i=0;i<g_honey.nframes;++i) {            /* fresh RO copy per view */
        cspacepath_t src; vka_cspace_make_path(vka, g_honey.frames[i].cptr, &src);
        if (vka_cspace_alloc_path(vka,&rop[i]) || vka_cnode_copy(&rop[i],&src,seL4_CanRead)) {
            printf("[honey] view copy %zu failed\n", i);
            for (size_t j=0;j<made;++j){ vka_cnode_delete(&rop[j]); vka_cspace_free_path(vka,rop[j]); }
            return 0;
        }
        ro[i]=rop[i].capPtr; made++;
    }
    reservation_t r = vspace_reserve_range_at(cv,(void*)base,g_honey.nframes*PAGE_4K,seL4_CanRead,1);
    if (!r.res) { printf("[honey] client reserve @0x%lx failed\n", base);
        for (size_t j=0;j<made;++j){ vka_cnode_delete(&rop[j]); vka_cspace_free_path(vka,rop[j]); } return 0; }
    if (vspace_map_pages_at_vaddr(cv, ro, NULL, (void*)base, g_honey.nframes, seL4_PageBits, r)) {
        printf("[honey] client map @0x%lx failed\n", base);
        vspace_free_reservation(cv, r);
        for (size_t j=0;j<made;++j){ vka_cnode_delete(&rop[j]); vka_cspace_free_path(vka,rop[j]); } return 0; }
    if (w)*w=g_honey.w; if (h)*h=g_honey.h; if (stride)*stride=g_honey.stride;
    printf("[honey] view mapped @0x%lx (%zu frames RO)\n", base, g_honey.nframes);
    return base;
}
uint32_t orch_honey_checksum(void){ return g_honey.csum; }
int orch_honey_ready(void){ return g_honey.used; }
```
- [ ] **Step 3: call `orch_honey_init` at boot** — in `src/orch/main.c`, in the post-bootstrap `else` block (where vka is ready, near the L13 STO spawn at ~823 / where the A3 smoke worked), read the `honey-gnome.rgba` CPIO member with **`cpio_get_file`** directly (NOT `spawn_load_elf` — that probes sotfs-graph/rwbinstore/binstore first and is ELF-oriented; the asset is a raw blob):
```c
extern char _cpio_archive[]; extern char _cpio_archive_end[];   /* the symbols orch already uses */
unsigned long hlen = 0;
const void *hbytes = cpio_get_file(_cpio_archive,
                                   (size_t)(_cpio_archive_end - _cpio_archive),
                                   "honey-gnome.rgba", &hlen);
if (hbytes && hlen == 256u*192u*4u) {
    orch_honey_init((const uint8_t *)hbytes, (uint32_t)hlen, 256, 192);
} else {
    printf("[honey] asset not found / wrong size (%lu) · honey disabled\n", hlen);
}
```
Confirm the exact `_cpio_archive`/`cpio_get_file` symbol names against how orch reads its CPIO today (grep `cpio_get_file` / `_cpio_archive` in `src/orch/`). **memcpy the bytes (orch_honey_init copies into the frames) BEFORE the next spawn reuses the staging buffer.**
- [ ] **Step 4:** Add `honey.c` to `src/orch/CMakeLists.txt`. `just build`; boot gate: `[honey] init 256x192 48 frames fnv1a=0x...` present, no regression. Commit `feat(l14a): orch honey pool — draw baked asset + per-client RO view map`.

---

## Phase C — Capture path + sottrace

### Task C1: LUCAS recognizes the capture request → maps the honey view → replies; sottrace event

**Files:** `src/lucas/handlers_net.c` (the wayland forward path); `include/sotguard/event.h`; `src/sottrace/trace.{c,h}`.

- [ ] **Step 1: sottrace event** — `include/sotguard/event.h`: add `SG_EV_HONEY_SCREENSHOT = 20,` after `SG_EV_PERSONA_SERVED = 19` (ring-only — above `SOTGUARD_EMIT_MAX_KIND=SG_EV_HONEY_READ=12`, never hits WAL). Add **`void trace_emit_honey_screenshot(int slot, uint16_t conn_id, uint32_t reply_len)`** to `src/sottrace/trace.{c,h}` (mirror `trace_emit_persona`) + a format-line case ("HONEY_SCREENSHOT served NNN bytes"). **NAME COLLISION: `trace_emit_honey` already exists (trace.h:63 / trace.c:68, backs `SG_EV_HONEY_READ=12`) — do NOT reuse it; the new emitter is `trace_emit_honey_screenshot`.**
- [ ] **Step 2: track the capture obj + recognize the capture request.** SHOULD-FIX-1: the branch must NOT fire on get_registry/bind frames. Mirror L13-B3's `wl_shm_obj_id` tracking: add `uint32_t wl_capture_obj_id;` to the wl-fd state; in the bind-recognition block (handlers_net.c ~671, where `req[2]==2` → wl_shm), also handle **`req[2]==3` → `st->fds[fd].wl_capture_obj_id = req[nwords-1]`** (the bound `sotos_capture` id). Then, inside the existing `if (n_extra==0 && nwords>=2)` block, add the capture branch GATED on the bound obj:
```c
extern uintptr_t orch_honey_map_view(vspace_t*, uintptr_t, uint32_t*, uint32_t*, uint32_t*);
extern int orch_honey_ready(void);
extern void trace_emit_honey_screenshot(int, uint16_t, uint32_t);
else if (st->fds[fd].wl_capture_obj_id != 0
         && obj == st->fds[fd].wl_capture_obj_id
         && opcode == 0 && orch_honey_ready()) {        /* sotos_capture request */
    uint32_t w=0,h=0,stride=0;
    uintptr_t va = orch_honey_map_view(&st->client_vspace_abs, LUCAS_HONEY_VIEW_BASE, &w,&h,&stride);
    if (va) {
        /* BLOCKER-2 fix · va is >32-bit (0x210000000) → send BOTH halves.
         * reply: [vaddr_lo32, vaddr_hi32, w, h, stride] = 5 words / 20 bytes. */
        uint32_t reply[5] = {(uint32_t)va, (uint32_t)(va >> 32), w, h, stride};
        memcpy(st->fds[fd].wl_rx, reply, sizeof reply);
        st->fds[fd].wl_rx_len = sizeof reply; st->fds[fd].wl_rx_cursor = 0;
        trace_emit_honey_screenshot(-1, (uint16_t)st->fake_pid, w*h*4);
        printf("[l14a-capture] pid=%u → honey view @0x%lx %ux%u\n", st->fake_pid, va, w, h);
        return (int64_t)len;   /* write() succeeds; client read()s the 5-word reply */
    }
}
```
Define `#define LUCAS_HONEY_VIEW_BASE 0x210000000UL` (clear of L13's `LUCAS_SHM_POOL_BASE 0x200000000` 64 KiB span + the anon/D3/N3 bands). The fixture's `read()` after the capture `write()` returns these **5** words via the existing `wl_rx` drain path. (Gating on `wl_capture_obj_id` means get_registry/bind frames forward normally to the shadow.)
- [ ] **Step 3:** build + commit `feat(l14a): capture recognition → map honey view into client + HONEY_SCREENSHOT sottrace`.

### Task C2: shadow advertises the capture global + acks/logs capture

**Files:** `src/wayland-shadow/main.c`.

- [ ] **Step 1:** Confirm the shadow advertises `sotos_capture` (name=3) in `get_registry` and records the bound id on `bind`. **NOTE (NIT — avoid documented-dead code):** on the happy path LUCAS recognizes the capture request and early-returns BEFORE the seL4_Call to the shadow (C1), so the shadow never receives the capture request — do NOT add a "honey capture served" handler/log in the shadow (it would be dead). The sottrace `HONEY_SCREENSHOT` marker is emitted LUCAS-side (C1). The shadow's role is: isolation endpoint + advertise the `sotos_capture` global (the honest compositor does not) + handle get_registry/bind. build + commit `feat(l14a): shadow advertises sotos_capture global (isolation endpoint)`.

---

## Phase D — Fixture + gate

### Task D1: Tier-2 capturing fixture `sotos-wl-evil` + a Tier-2 spawn command

**Files:** Create `src/test/sotOs-wl-evil/wl_evil.c` + CMake; embed `wl_evil.bin` in orch's CPIO (`src/orch/CMakeLists.txt`); add a `cmd_wl_evil` + `demo_commands[]` entry in `src/sotshell/main.c`.

- [ ] **Step 1: the fixture** (mirror `src/test/sotOs-wl-shm/wl_shm.c` raw-syscall scaffold): connect `/run/user/1000/wayland-0`; `get_registry`; `bind(name=3 sotos_capture)` (id=3, the bound capture obj); send the `sotos_capture` request via `write()` (wire `[capture_obj_id, hdr(op0)]`); `read()` the **5-word** reply `[vaddr_lo, vaddr_hi, w, h, stride]`; reconstruct `uint64_t vaddr = (uint64_t)lo | ((uint64_t)hi << 32);` (BLOCKER-2 — the honey view is at 0x210000000, > 32 bits); read the honey scene at `vaddr` (`h*stride` bytes); log `[wl-evil] captured %ux%u fnv1a=0x%08x` (same FNV-1a constants `2166136261u`/`16777619u` as `orch_honey`). It does NOT draw — it reads (the inverse of wl-shm). Bound the read loop to `h*stride`.
- [ ] **Step 2: spawn it Tier-2 (BLOCKER-4 — this is the security boundary).** The L13 fixtures auto-run via `demo_commands[]` in `src/sotshell/main.c` (NOT a root spawn). Clone `cmd_wl_shm` (~`src/sotshell/main.c:1955`) into `cmd_wl_evil` with the spawn message set to **`initial_tier = 2`** and **`trusted = 0`** (MUST be 0 — `functor.c:54` `if (st->trusted && tier>0) return;` would otherwise suppress the tier, leaving the fixture Tier-0 → routed to the HONEST compositor = isolation breach), `binname = "wl_evil.bin"`. Register `cmd_wl_evil` in the command dispatch + the name table, and add `"wl-evil"` to `demo_commands[]` immediately after `"wl-shm"`. `st->tier` latches at spawn (`spawn.c:460`) BEFORE the client runs `connect`, so the route is deterministically `SHADOW`. Confirm the boot log shows `[wayland] pid=.. connect tier=2 route=SHADOW`. (Sanity: a Tier-2-born process must still be allowed `connect`/`get_registry`/`bind`/`write`/`read` — verify the functor at `functor.c:22` FUNCTOR_TIER_2 permits these; if a pledge/tier gate blocks them, that's a finding to escalate.)
- [ ] **Step 3: CMake + CPIO embed + `git add -f` the `.bin`** — copy `sotOs-wl-shm`'s `CMakeLists.txt` + `Makefile.fixture`; add `wl_evil.bin` to orch's CPIO (`src/orch/CMakeLists.txt`, BOTH the `ORCH_CHILD_BINS` list AND the MakeCPIO `DEPENDS`, like the other fixture bins — else rebuild-on-change is skipped). `git add -f` the built `.bin`. build. Commit `feat(l14a): sotOs-wl-evil Tier-2 (trusted=0) capturing fixture + cmd`.

### Task D2: boot gate (controller — verify, NO commit)

- [ ] **Step 1:** `ps -C qemu-system-x86_64 --no-headers` → BLOCKED if running. Boot `just run-headless 150 /tmp/l14a-d2.log`.
- [ ] **Step 2 (separate call):**
```bash
echo "honey init:"; LC_ALL=C grep -a "\[honey\] init" /tmp/l14a-d2.log
echo "evil capture:"; LC_ALL=C grep -a "wl-evil] captured" /tmp/l14a-d2.log
echo "routing (evil→SHADOW, wl-shm→compositor):"; LC_ALL=C grep -aE "connect tier=.*route=" /tmp/l14a-d2.log
echo "sottrace honey:"; LC_ALL=C grep -aE "HONEY_SCREENSHOT|l14a-capture" /tmp/l14a-d2.log
echo "L13 honest path still green:"; LC_ALL=C grep -aE "wl-compositor] commit|zero-copy sentinel" /tmp/l14a-d2.log
echo "root-fault (empty):"; LC_ALL=C grep -aE "rootserver/root-task.*fault|Unhandled" /tmp/l14a-d2.log || echo "(clean)"
echo "TLS:"; LC_ALL=C grep -a "handshake OK" /tmp/l14a-d2.log | head -1
echo "VMFault:"; LC_ALL=C grep -ac "FAULT VMFault" /tmp/l14a-d2.log
```
Expected: `[wl-evil] captured 256x192 fnv1a=0x...` **== the `[honey] init ... fnv1a=0x...`** (the Tier-2 client read exactly the planted scene) AND non-zero; the evil fixture logged `route=SHADOW` while the L13 wl-shm logged `route=compositor` (isolation); `HONEY_SCREENSHOT` emitted; the L13 `commit`+sentinel still green (honest path unbroken); root-fault gate empty; TLS OK; VMFault in band.

---

## Final review

Dispatch a final reviewer over `git diff main...l14a-honey-screenshot`: the per-client RO copy-cap minting in `orch_honey_map_view` (no double-map; fresh copies per view; leak on partial failure), the orch self-map via `vspace_reserve_range`, the tier-routing security boundary (Tier-2 can't reach the honest compositor), the asset byte-order (BGRA==XRGB8888) + CPIO read, the capture recognition gating (only on shadow-routed fds), `LUCAS_HONEY_VIEW_BASE` vaddr collisions, and `SG_EV_HONEY_SCREENSHOT` staying ring-only (>WAL ceiling).

## Closure (super-PR + tag — needs explicit operator go-ahead)

`l14a-honey-screenshot` → `release/v0.67.0-wayland-l14a-honey` off `origin/main` → squash → PR → squash-merge → tag **`v0.67.0-wayland-l14a-honey`** → prune. Update memory: `project_wayland_l12_arc.md` (L14a done, L14b next), `project_v1_0_manifesto.md` (Pillar-1 marquee deception lands), `MEMORY.md`. **Do not merge/tag without the operator's go-ahead.**

---

## Self-review (against the spec)

- Inverse-L13 honey frame, orch-owned, RO-mapped into the Tier-2 client → B2 + C1. ✓
- Separate `sotos-wl-shadow` Path-D process + listen EP minted to orch → A1. ✓
- Tier-2 routing by `st->tier` at connect → A2. ✓
- Baked GNOME+Files BGRA asset, embedded in CPIO, drawn once → B1 + B2 Step 3. ✓
- Capture recognition (reverse-L13) + reply vaddr/dims + `HONEY_SCREENSHOT` sottrace → C1. ✓
- Verification: checksum match + isolation control (L13 fixture = Tier-0) + sottrace + regression → D2. ✓
- L14b input injection deferred → not in any task. ✓
- **Placeholder honesty:** B2/honey.c + the asset-gen recipe carry full code; A1/A2/B1-embed/C1/D1 carry exact file:line anchors + the L13/L12 precedents to copy (compositor spawn, L13-A1 mint, L13-B3 recognition, sotOs-wl-shm fixture). Per-client RO-copy + orch self-map are the genuine unknowns for the adversarial pass.

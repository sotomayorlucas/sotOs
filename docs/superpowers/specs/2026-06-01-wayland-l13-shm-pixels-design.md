# Wayland L13 — wl_shm → zero-copy shared frame (real pixels) · Design

**Date:** 2026-06-01
**Branch:** `l13-wayland-shm` (off `main` = v0.65.0)
**Manifesto:** Pillar 1 · Decepción Semántica Completa — graphics (L12→L13→L14 epic)
**Status:** approved design → ready for implementation plan

---

## Goal

One Wayland client's `wl_shm` pixel buffer reaches the compositor over **real shared memory,
zero-copy**: LUCAS turns the client's shm pool into seL4 frames mapped into BOTH the guest and
the compositor vspaces, and the compositor reads the exact pixels the client drew. No display
device exists (the honeypot "screen" is virtual) — the gate is the compositor **reading** a
committed frame and proving it is live shared memory, not a copy.

This is L13 of the graphics epic. L12 (native Wayland compositor: handshake, registry, bind) is
done (v0.56/0.57). **L14 (shadow compositor + Honey Screenshot deception) is a separate later arc
that depends on this pixel path.**

## Background — why this is the crux

The L12 transport (`lucas_wayland_forward`) carries one Wayland wire word per seL4 message
register via a synchronous `seL4_Call` to the compositor — **no shared memory**. A real pixel
buffer is megabytes; it cannot go through message registers. On real Wayland the client does
`memfd_create`+`mmap`, draws, then sends the pool fd over the AF_UNIX socket via `SCM_RIGHTS`
ancillary data, and the compositor `mmap`s it. sotOs must reproduce that with seL4 caps.

Verified current state:
- LUCAS handles `mmap` (`LUCAS_MMAP_BASE 0x40000000`, MAP_ANONYMOUS) and `ftruncate` (no-op);
  **`memfd_create` is NOT handled** (new). `sendmsg` is in `pledge.c` but `SCM_RIGHTS` is not
  implemented (new).
- orch already allocates frames and maps them into a child vspace: `orch_parent_new_pages`
  (`src/orch/spawn.c:185` — `vka_alloc_frame` + `sel4utils_map_page` into a child PD), and
  `tpm.c` maps device frames. The cross-vspace SHM precedent is the procd arc. This is the
  proven mechanism the zero-copy dual-mapping reuses.
- The compositor (`src/wayland-compositor/main.c`) is near-stateless (a `serial` only) and
  advertises `wl_compositor` + `wl_shm` globals already.

## Decisions (settled in brainstorm)

1. **Transport = zero-copy shared seL4 frame.** orch allocates the pool frames; LUCAS maps them
   into the guest on `mmap`, and into the compositor on the `create_pool` fd-transfer. The
   compositor reads pixels directly. (Not copy-on-commit.)
2. **orch-direct frame ownership** (NOT the STO server). orch already has the frame + cross-vspace
   machinery; `STO_GraphicsBuffer` does not exist. orch owning the mapping still gives L14 its
   cap-swap (orch re-maps a different frame for a Tier-2 client). STO registration is deferred
   (YAGNI).
3. **Hand-rolled client fixture** `sotOs-wl-shm` (no libwayland). Emits real LE `wl_shm` wire +
   real `SCM_RIGHTS`, draws a known pattern. Consistent with the L12 hand-rolled fixtures; avoids
   the libwayland-client cross-compile. (A real `weston-simple-shm` is a possible future arc.)

## Architecture

### Data flow (zero-copy)

```
fixture sotOs-wl-shm (guest, Path-D client)
  memfd_create("wl-shm")        → LUCAS: a pool fd backed by orch-owned seL4 frames   [NEW]
  ftruncate(fd, 64*64*4)        → orch: vka_alloc_frame × ceil(size/4096)  (16 KiB = 4 frames)
  mmap(NULL,size,RW,SHARED,fd)  → orch: sel4utils_map_page the frames into the GUEST vspace;
                                  returns the guest vaddr                              [NEW]
  draw(known pattern)           → client writes pixels into ITS mapping
  wl_shm.create_pool(id,fd,size)→ sendmsg w/ fd in SCM_RIGHTS; LUCAS intercepts:       [NEW]
                                  map the SAME frames into the COMPOSITOR vspace,
                                  forward create_pool + the compositor vaddr+size (extra words)
  wl_shm_pool.create_buffer(id,offset,w,h,stride,format)
  wl_compositor.create_surface(id)
  wl_surface.attach(buffer,0,0)
  [fixture writes a SENTINEL pixel: px[0]=0xDEADBEEF]   ← zero-copy proof
  wl_surface.commit()           → compositor READS pixels at its mapping → checksum + gate
```

### Components & responsibilities

**LUCAS (`src/lucas/`)** — new syscall/route handling:
- `memfd_create(name, flags)` → allocate a `lucas_fd_t` pool descriptor; defer frame allocation to
  `ftruncate`. Returns a LUCAS-managed fd.
- `ftruncate(memfd, size)` → ask orch to `vka_alloc_frame` `ceil(size/4096)` frames; record the
  frame caps + size on the fd's pool descriptor.
- `mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_SHARED, memfd, 0)` → ask orch to map the pool frames
  into the guest vspace at a fresh SHM vaddr; return it. (Distinct from the existing MAP_ANONYMOUS
  path; keyed on the fd being a memfd pool.)
- `sendmsg(wl_fd, ..., SCM_RIGHTS=[memfd])` → recognize the ancillary fd as a shm pool; trigger the
  compositor-side mapping and forward the `wl_shm.create_pool` wire message to the compositor with
  the compositor vaddr + size appended as sotOs-internal words. (The byte-exact wl_shm.create_pool
  the client emitted is still real; only the fd is translated to a cap mapping, exactly as real
  Wayland translates it to an mmap.)

**orch (`src/orch/`)** — owns the pool frames:
- `orch_shm_pool_alloc(size)` → `vka_alloc_frame` the frames; keep them in a small pool table keyed
  by a pool id. (Reuses the `orch_parent_new_pages` allocation pattern.)
- `orch_shm_pool_map(pool, pd_cap, vspace)` → `sel4utils_map_page` the frames into a target vspace;
  returns the base vaddr. Called twice per pool: once for the guest (on mmap), once for the
  compositor (on the fd-transfer). Same frame caps → same physical memory → zero-copy.

**compositor (`src/wayland-compositor/main.c`)** — a minimal object table + the L13 requests:
- object table: id → {type, state} for pool / buffer / surface / bound-shm / bound-compositor.
- `wl_shm.create_pool` (record pool vaddr+size), `wl_shm_pool.create_buffer`
  (buffer = pool_vaddr+offset, w, h, stride, format), `wl_compositor.create_surface`,
  `wl_surface.attach` (pending buffer), `wl_surface.commit` (read+checksum the buffer).
- emit `wl_shm.format(ARGB8888=0)` + `format(XRGB8888=1)` after the wl_shm bind; `wl_buffer.release`
  after reading. (Minimal-but-credible.)

**fixture (`src/test/sotOs-wl-shm/`)** — hand-rolled client (prebuilt `.bin`, `git add -f`):
- the L13 request sequence above; draws the known pattern; writes the sentinel after attach,
  before commit; logs its expected checksum.

### Minimal scope (deliberate)

64×64×4 = 16 KiB = 4 frames. Single surface, one frame. NO `wl_surface.damage`, NO `frame`
callbacks, NO `*.destroy`, no multi-buffer/double-buffering. Added only if a real client (weston)
needs them in a future arc.

## Verification (no display)

The gate proves the compositor read exactly what the client wrote, from live shared memory:

1. **Known-pattern checksum.** The fixture draws a deterministic pattern
   (`px[y*64+x] = 0xFF000000 | (x<<16) | (y<<8) | ((x^y)&0xFF)`) and logs the expected FNV-1a
   checksum of the 64·64·4 bytes. On `commit` the compositor computes the same checksum over its
   mapping and prints `w×h`, format, first/last pixels, and the checksum. **Gate:** compositor
   checksum == fixture-logged checksum.
2. **Zero-copy proof (sentinel-after-create_pool).** The fixture writes `px[0]=0xDEADBEEF` AFTER
   `create_pool`/`create_buffer`/`attach` but BEFORE `commit`. If the compositor sees `0xDEADBEEF`
   at commit, it is reading the live shared frame, not a snapshot copied at create_pool time. The
   compositor prints `zero-copy sentinel observed`. orch additionally logs the pool frame caps
   mapped into both vspaces (same caps → same physical frames) as structural evidence.

**Harness:** new fixture spawned in the boot demo + routed to `wayland-0` (like the L12 fixtures);
boot via `just run-headless`; the compositor prints checksum + sentinel marker to serial. Controller
greps with `LC_ALL=C grep -a` and compares to the fixture's expected checksum.

**Regression-delta** per [[project_sandbox_smoke_baseline]]: the root-fault gate
(`rootserver/root-task.*fault|Unhandled`) MUST be 0; guest VMFault count rides ~18-22 (timing-variant,
NOT a regression signal); the TLS probe must still reach `handshake OK`. Per-task boot-eyeball,
branch-only until green. `*.bin` fixtures need `git add -f`.

## Risks / open hardening

- **memfd/mmap(MAP_SHARED) is new in LUCAS** — the existing MAP_ANONYMOUS path must not regress;
  the memfd-pool path is keyed strictly on the fd being a pool descriptor.
- **Guest-vspace mapping address:** the pool maps into a fresh guest SHM vaddr range distinct from
  `LUCAS_MMAP_BASE` anon regions; must not collide with the lazy file-backed mmap spans (N3/D3).
- **`sendmsg`/`SCM_RIGHTS` parsing:** the ancillary `cmsg` layout must be parsed correctly; a real
  client sends a single `SCM_RIGHTS` with one fd. Reject anything else (defensive).
- **Frame lifecycle:** L13 allocates the pool once and never frees it (single frame, process-lifetime).
  `wl_shm_pool.destroy`/buffer release-then-free is deferred to when a real client churns buffers.
- **Mid-syscall seL4_Call safety** (L12 gotcha): LUCAS→orch/compositor Calls do not clobber the
  guest fault reply cap; proven by the L12 gamma path and procd_client.

## Closure

Single work-branch → super-PR squashed to `main` → tag (proposed) **`v0.66.0-wayland-l13-shm`**.
Update memory: `project_wayland_l12_arc.md` (L13 done, L14 next), `project_v1_0_manifesto.md`
(Pillar-1 graphics bump), `MEMORY.md`.

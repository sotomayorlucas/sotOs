# Wayland L14a — Shadow Compositor + Honey Screenshot · Design

**Date:** 2026-06-01
**Branch:** `l14a-honey-screenshot` (off `main` = v0.66.0)
**Manifesto:** Pillar 1 · Decepción Semántica Completa — graphics (the marquee deception; L12→L13→**L14**)
**Status:** approved design → ready for implementation plan

---

## Goal

A sentinel-flagged **Tier-2 (hostile) Wayland client** that captures the screen receives a
planted **Honey Screenshot** — a realistic GNOME corporate-desktop scene — instead of a black
or empty frame. A screen-capturing infostealer therefore exfiltrates **disinformation** (fake
financials, tempting filenames), not a real screen. The hostile client is routed to an isolated
**shadow compositor** so its traffic never touches the honest compositor.

This is **L14a**. **L14b** (synthetic `wl_seat` keystroke/pointer injection to make the scene
look "live") is a separate follow-up arc.

## Background — the inverse of L13

L13 (v0.66) proved the zero-copy shared-frame path: a client **writes** a `wl_shm` pixel buffer,
the compositor **reads** it (orch RO-cap-copies each frame, maps originals RW into the guest +
copies RO into the compositor). **L14a is L13 reversed**: orch **owns** a planted frame (the
GNOME screenshot), and on a capture request maps it **RO into the Tier-2 client**, which
**reads** it. The same `orch_shm_pool` machinery serves both directions.

Verified context:
- Clients carry `st->tier` (legacy int on `lucas_state_t`; `tier==2` = hostile/shadow). The
  **sentinel** promotes it (`lucas_set_tier`, `src/lucas/sentinel.c:60` `if (target > st->tier)`).
- The wayland connect gate (`connect("/run/user/1000/wayland-0")`, `src/lucas/handlers_net.c`)
  records `wayland_route_ep` on the fd; `lucas_wayland_forward` forwards to that EP. So routing
  is a single per-fd EP choice.
- L13 left two carry-overs L14 inherits: the compositor object table is **global** (per-connection
  state deferred); pools are never freed. L14a's shadow is a separate process, sidestepping the
  shared-table issue for hostile clients.
- No screencopy/screenshot path exists anywhere (new).

## Decisions (settled in brainstorm)

1. **Shadow = a separate `sotos-wl-shadow` Path-D process** (root-spawned sibling of the honest
   compositor; listen EP minted to orch). Clean isolation — hostile wayland traffic never reaches
   the honest compositor. (Not a per-connection "shadow mode" on the one compositor.)
2. **Honey scene = GNOME Shell + Files (Nautilus) on a corporate share** — realistic (Wayland-
   coherent: the client connected to a Wayland socket, so the scene must read as real Linux;
   GNOME matches the commercial-distro fingerprint already spoofed by JA3/JA4). Bait content: a
   `\\CORP-FS01` share with `vpn_credentials.txt`, `aws_keys.csv`, `passwords.kdbx`, HR/Payroll/
   Contracts folders.
3. **Fidelity = a baked real GNOME screenshot asset** (raw RGBA), NOT a programmatic render —
   maximum realism. orch memcpy's the asset into the honey frame at boot.
4. **Capture mechanism = minimal sotOs capture** (reverse-L13), NOT real wlr-screencopy. LUCAS
   recognizes the capture request and maps the honey frame RO into the client.
5. **Tier-2 routing = LUCAS picks the route EP by `st->tier` at connect** (`>=2` → shadow EP).

## Architecture

### Data flow (inverse-L13)

```
boot:  orch allocates the honey pool (256x192x4 = 48 frames) and memcpy's the baked GNOME+Files
       RGBA asset into it (drawn once, orch-owned); logs the honey-frame FNV-1a checksum.

root spawns sotos-wl-shadow (Path-D); its listen EP minted to orch (bootstrap wayland_shadow_ep_slot).

Tier-2 client ──connect(wayland-0)──▶ LUCAS: st->tier>=2 ? route_ep=shadow : route_ep=real_compositor
  get_registry / bind ──────────────▶ shadow (advertises a capture-capable global; honest one does NOT)
  capture request     ──────────────▶ LUCAS recognizes it (like create_pool in L13-B3):
                                       orch_shm_pool_map_guest(honey_pool, client_vspace, base) RO
                                       → reply vaddr+w+h+stride in wl_rx; notify shadow (sottrace hook)
        └─ client READS the GNOME scene at the mapped vaddr → what the infostealer exfiltrates.
```

### Components

**`sotos-wl-shadow`** (`src/wayland-shadow/main.c`, new Path-D process) — the isolated wayland
endpoint for Tier-2 clients. Handles `get_registry`/`bind`; advertises a capture-capable global
(e.g. a minimal `sotos_capture` global, name=3) that the honest compositor does not. On the
capture request it acks and emits the sottrace `HONEY_SCREENSHOT_SERVED` event. (The frame
mapping is done by LUCAS, not the shadow — the shadow is a separate vspace and cannot map into
the client; this mirrors L13 where LUCAS did the create_pool mapping.)

**orch** — owns the honey pool. At boot: `orch_shm_pool_alloc(256*192*4)` (a honey-sized pool;
raise the frame cap — see below), map the originals RW into orch's own vspace, `memcpy` the baked
asset in, log the checksum. Reuses `src/orch/shm_pool.{c,h}` from L13; add `orch_honey_*`
accessors / a dedicated honey pool id. Root mints the shadow listen EP to orch
(`g_wayland_shadow_ep`, `orch_wayland_shadow_ep()`), like the compositor's listen EP.

**LUCAS** (`src/lucas/handlers_net.c`) — (a) at the wayland-0 connect, set `wayland_route_ep` by
`st->tier` (>=2 → shadow); (b) recognize the capture request on a shadow-routed fd, call
`orch_shm_pool_map_guest(honey_pool, &st->client_vspace_abs, LUCAS_HONEY_VIEW_BASE)` (RO — pass a
read-only rights variant), and reply the vaddr+dims into `wl_rx` for the client's next `read()`.

**The baked asset** (`src/test/assets/honey-gnome.rgba` or embedded) — a GNOME+Files corporate
desktop, 256×192, raw BGRA (XRGB8888 byte order, matching L13). Generated on the host (render a
polished GNOME+Files HTML mockup → PNG via headless browser → BGRA 256×192 via ImageMagick/PIL),
committed prebuilt (`git add -f`), embedded in orch's CPIO (like the fixture `.bin`s). License-
clean, deterministic.

### Sizing

256×192×4 = 192 KiB = **48 frames**. L13's `ORCH_SHM_MAX_FRAMES=16` is too small → the honey pool
needs a larger cap (`ORCH_HONEY_MAX_FRAMES=64`, or a dedicated honey allocation), a one-time boot
cost (not per-client). **Resolution is a dial:** 256×192 proves the mechanism + presents a
recognizable GNOME scene; full-screen (1920×1080 = 8 MiB ≈ 2000 frames) is a documented future
scaling item — a low-res "preview" capture is still a believable infostealer artifact.

## Verification

Two clients exercise the path AND the isolation:

1. **Tier-2 fixture `sotos-wl-evil`** (new) — pre-marked Tier-2 (`lucas_set_tier(st, 2)` at spawn).
   Connects → LUCAS routes to the shadow → `get_registry`/`bind` → capture request → reads the
   honey frame at the mapped vaddr → logs the FNV-1a of the W·H·4 bytes it read.
2. **Tier-0 control = the L13 `sotos-wl-shm` fixture** (reused) — a normal client that writes a
   frame to the honest compositor. NOT routed to the shadow; its `commit` still works → proves
   isolation + that L13's honest path is unbroken (regression-delta).

**Gate (controller, `LC_ALL=C grep -a`):**
- orch logs the boot honey-frame checksum (the planted scene = what is exfiltrated).
- **Tier-2 fixture read-checksum == orch honey-frame checksum** → it read exactly the planted
  GNOME scene; AND non-zero (not a black screen).
- **Isolation:** log shows the Tier-2 fixture routed to the shadow EP and the Tier-0 (L13)
  fixture to the real compositor; the L13 `commit` (`fnv1a` match + sentinel) still green.
- **sottrace `HONEY_SCREENSHOT_SERVED`** emitted (request-captured → deception-served loop).
- **Regression-delta vs v0.66.0:** root-fault gate (`rootserver/root-task.*fault|Unhandled`) = 0;
  TLS probe still `handshake OK`; guest VMFault ~18-22 (timing-variant, not a signal); clean
  POWEROFF/park. Per [[project_sandbox_smoke_baseline]]. Per-task boot-eyeball, branch-only.

## Risks / hardening

- **The capture-frame RO map into the client** is the novel cross-vspace op (L13 mapped INTO the
  compositor; here INTO a guest sotbox via `st->client_vspace_abs` — which L13-B2 already does for
  the guest pool, so the mechanism is proven). De-risk: the L13 guest map path is the precedent.
- **Shadow process isolation:** a Tier-2 client must NEVER reach the honest compositor — the
  routing is the security boundary; verify the connect-gate tier check cannot be bypassed.
- **Honey-pool exhaustion:** the honey pool is allocated once at boot (shared, read-only, mapped
  per Tier-2 client) — not per-connection-allocated, so no exhaustion vector (unlike L13's per-
  client pools). Mapping it into many clients: bounded by the RO-copy cap-count (L13 carry-over —
  one RO copy-set per client view; document the per-client view cap).
- Neutral framing for the cyber-filter (defensive deception of a contained sandbox) per
  [[feedback_subagent_cyber_filter]]; controller-verify sensitive diffs.

## Out of scope (deferred)

- **L14b:** synthetic `wl_seat` input injection (fake keystrokes/pointer).
- Full-screen resolution; real wlr-screencopy protocol; multiple distinct honey scenes; per-
  connection compositor state (the L13 carry-over — the shadow being a separate process avoids it
  for hostile clients).

## Closure

Single work-branch → super-PR squashed to `main` → tag (proposed) **`v0.67.0-wayland-l14a-honey`**.
Update memory: `project_wayland_l12_arc.md` (L14a done, L14b next), `project_v1_0_manifesto.md`
(Pillar-1 graphics bump — the marquee deception lands), `MEMORY.md`.

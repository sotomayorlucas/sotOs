# Graphics epic L12 → L13 → L14 · pre-brainstorm prep notes

> **Status**: PREP NOTES (not a spec). Authored autonomously (operator asleep)
> as grounding + the key decisions YOU need to make. This epic is large +
> decision-rich + greenfield → it needs a collaborative brainstorm, not a solo
> overnight spec (which would bake in unexamined Wayland-scope assumptions).
> Each of L12/L13/L14 gets its own spec→plan→implementation after we brainstorm.

## Verified current state (greenfield)

- **No graphics anywhere**: zero framebuffer / virtio-gpu / DRM / Wayland code in
  the tree. This is all-new.
- **AF_UNIX is NOT supported**: `lucas_sys_socket/connect/bind` only accept
  AF_INET (`family == 2`); non-AF_INET is rejected (`src/lucas/handlers_net.c`).
  L12-β (the Wayland UNIX socket `/run/user/1000/wayland-0`) is genuinely new.
  `lucas_sys_socketpair` (`:930`) exists and may be a starting point.
- **Reusable**: the Path-D sibling-process pattern (sentinel/phantom/sotinit/
  sotcron · `src/root/main.c`) — a `sotos-wl-compositor` would follow it exactly.
  The VFS (`src/lucas/vfs.h`, shm backend) can register a socket path. STO
  (the cap-based transaction server) is the natural home for graphics buffers
  (L13's `STO_GraphicsBuffer`).

## The epic (HORIZON L12/L13/L14 · dependency chain)

- **L12 · native Wayland compositor** (~10+ dispatches): `sotos-wl-compositor`
  Path-D process; AF_UNIX socket emulation in lucas; `wl_display` handshake;
  `wl_shm` global advertised; `weston-info` lists globals.
- **L13 · wl_shm → STO buffer** (~5-8): lucas intercepts `memfd_create`/`mmap`/
  `SCM_RIGHTS` fd transfer → converts the client shm pool into an
  `STO_GraphicsBuffer` cap the compositor reads; `weston-simple-shm` draws 1 frame.
- **L14 · shadow compositor (Tier-2 deception)** (~8-12): `sotos-wl-shadow`
  Path-D sibling; sentinel-driven cap swap routes a Tier-2 client's `connect` to
  the shadow; honey screenshot (planted scene echoed on commit); synthetic
  `wl_seat` event injection. **Defensive deception** of a contained sandbox.

## Architecture sketch (to validate at the brainstorm)

```
sotos-wl-compositor (Path D)
  └─ listens on a seL4 EP · registers /run/user/1000/wayland-0 in the VFS
lucas (in orch)
  ├─ AF_UNIX socket() / connect("…/wayland-0") → route to compositor EP
  │   (new socket-domain path · today only AF_INET)
  ├─ wl wire protocol carried over the EP (object-id/opcode framing)
  └─ L13: memfd/mmap/SCM_RIGHTS fd → STO_GraphicsBuffer cap → compositor reads pixels
L14: sentinel cap-swap re-points a Tier-2 client's wayland-0 routing → sotos-wl-shadow
```

## The KEY DECISIONS for the brainstorm (yours to make)

1. **Wayland scope / fixture target.** How much of Wayland? Exit at
   `weston-info` (lists globals · L12) vs `weston-simple-shm` (one frame · L13)
   vs a real toolkit app? This sizes the whole epic. (Recommend: target the
   weston-* static demos · they're the minimal real clients.)
2. **AF_UNIX transport.** Build a general AF_UNIX socket layer in lucas, or a
   narrow "wayland-0 path → compositor EP" special-case? (Recommend: narrow
   special-case first · YAGNI · generalize only if a second AF_UNIX user appears.)
3. **wl protocol implementation.** Hand-roll the minimal `wl_display`/`wl_registry`/
   `wl_shm`/`wl_compositor`/`wl_surface` server objects, or vendor `libwayland`
   (another external cross-compile · like the BearSSL question)? (Recommend:
   hand-roll the minimal object set · libwayland is a big cross-compile.)
4. **Where do client pixels live (L13).** STO_GraphicsBuffer cap (cap-based,
   fits the sotOs thesis) vs a plain shared frame. (Recommend: STO cap · it's
   the deception/provenance story.)
5. **L14 input injection scope.** Honey screenshot only, or also synthetic
   keystroke/pointer injection? (The injection is the strongest deception demo
   but the most code.)

## Risks / framing

- **Scope (HIGH):** ~25-30 dispatches across the three · multi-session. L12 alone
  is a new subsystem.
- **External-dep question (like BearSSL):** libwayland vendoring — decide #3
  before any code.
- **L14 is DEFENSIVE deception** (honeypot · deceiving a contained Tier-2 sandbox
  with a fake desktop) — neutral framing for the subagent cyber-filter; controller-
  verify the sensitive parts (cf. the phantom/procd arcs).
- **Boot-load-bearing:** a new Path-D process + a new socket domain in the net
  hot path · per-task boot-eyeball, branch-only until verified.

## Recommended first step (when you're back)

Brainstorm **L12** through the normal collaborative flow, settling decisions
#1-#3 first (they gate everything). Then spec→plan→implement L12, then L13, then
L14. This prep doc + the HORIZON L12/L13/L14 sub-milestones are the starting map.

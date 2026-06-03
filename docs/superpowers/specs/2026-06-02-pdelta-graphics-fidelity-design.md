# Arc δ · Graphics fidelity — full-res Honey Screenshot + xkb keymap + input realism · Design

**Date:** 2026-06-02
**Branch:** `pdelta-graphics-fidelity` (off `main` = v0.73.0, e890e59)
**Program:** third arc of the P1/P3 fidelity-residuals program (α✓→β✓→**δ**→γ→ε/ζ). Hardens the
Pillar-1 GRAPHICS deception (the L12→L14b Wayland epic) so a screen-capturing / input-probing malware
sees a credible, live-looking workstation, not a 256×192 frozen mockup. See [[project_wayland_l12_arc]].
**Status:** design → plan → 5-critic adversarial review → subagent execution → super-PR
**Effort:** ultracode (exhaustive, adversarially verified). Auto-advanced per the operator's standing
program authorization; sequencing chosen by the operator ("δ graphics next, then reassess γ/ε/ζ").

---

## Goal

Close the three *tractable* fidelity residuals of the graphics epic (the pozos — per-connection object
state, real libwayland client, xdg_shell — are explicitly OUT, see Scope):

1. **Full-resolution Honey Screenshot** — the planted GNOME scene is **256×192** (192 KiB), an obvious
   tell (no real screen is that small). Raise it to a real screen resolution with a richer scene.
2. **xkb keymap delivery** — the synthetic `wl_seat` advertises a keyboard but never sends a
   `wl_keyboard.keymap` (a real wl_keyboard MUST send an xkb keymap before any key event; a real toolkit
   client would error). Deliver a real us-layout xkb_v1 keymap blob, RO-mapped into the client.
3. **Input realism (jitter + smooth motion)** — the injected input is a deterministic 8-event batch with
   4 teleporting pointer jumps and instantaneous timing. Replace it with smooth fixed-point pointer
   motion + per-event timing deltas + a plausible jittered key sequence (kinematically credible).

---

## Background (verified against source)

- **Honey pool** (`src/orch/honey.c`): `orch_honey_init(bgra,len,w,h)` allocs `ceil(len/4K)` frames
  (`vka_alloc_frame`), self-maps them RW into orch's PML4 at `0x3000000000` (`sel4utils_map_page` into
  `SEL4UTILS_PD_SLOT` — the `orch_parent_new_pages` idiom), `memcpy`s the asset, computes
  `fnv1a` (`0x3c44f3e1`). `orch_honey_map_view(cv,base,...)` mints a fresh RO cap-copy per frame and
  maps the pool RO into a Tier-2 client at `LUCAS_HONEY_VIEW_BASE=0x210000000`. **`HONEY_MAX_FRAMES=64`**
  caps it; `g_honey.frames[64]` is static BSS, but `ro[HONEY_MAX_FRAMES]`/`rop[HONEY_MAX_FRAMES]` in
  `orch_honey_map_view` are **on the stack** (honey.c:75) — at full-res these must move to static.
- **Asset** (`src/test/assets/gen-honey.py` → `honey-gnome.rgba`, committed `git add -f`, embedded in
  orch's CPIO): PIL paints a GNOME top-bar + Nautilus "CORP-FS01 — Files" window with bait files
  (HR_Confidential, Payroll_2026, vpn_credentials.txt, aws_keys.csv, passwords.kdbx) + dash. BGRA
  byte-order (`B,G,R,X` = XRGB8888 LE). `orch/main.c` reads it via `cpio_get_file` + size-checks
  `256*192*4` + calls `orch_honey_init(..., 256, 192)`.
- **Capture path** (`src/lucas/handlers_net.c`): a Tier-2 client binds `sotos_capture` (shadow global
  name=3), sends opcode 0 → LUCAS calls `orch_honey_map_view` and replies a **5-word tuple**
  `[vaddr_lo32, vaddr_hi32, w, h, stride]`; the fixture reconstructs the 64-bit vaddr, reads `h*stride`
  bytes, fnv1a-checksums. Dims come from the reply — **the fixture is resolution-agnostic** (it reads w/h
  from the tuple), so a resolution change needs no fixture-logic change, only a new expected checksum.
- **wl_seat input** (`handlers_net.c` ~707-796): a Tier-2 client binds `wl_seat` (shadow global name=4),
  sends poll (opcode 1) → LUCAS injects a fixed **8-event batch** `[count=8, 8×(type,a,b)]` = 25 u32 =
  100 B into `wl_rx[256]`; byte-wise fnv1a `0xbfc495ff`. types: 1=pointer motion(x,y), 2=key(code,state).
  No `wl_keyboard.keymap` is ever sent.
- **Gate harness**: prebuilt-committed `.bin` fixtures (`src/test/sotOs-wl-evil/wl_evil.c` → `wl_evil.bin`,
  ~5 KiB) embedded in the root CPIO; **`just build` does NOT rebuild them** — must
  `make -f Makefile.fixture` + `git add -f` the rebuilt `.bin` (the network-arc gotcha). Gates are
  byte-exact fnv1a: orch/LUCAS plant+checksum, the fixture reads+rechecksums, the controller greps the
  serial for a match. `demo_commands` spawns `wl_evil` at `initial_tier=2, trusted=0` → routed to the
  shadow compositor.

---

## Components

### Component 1 — Full-resolution Honey Screenshot (256×192 → 1280×720)
- **Resolution target: 1280×720** (HD, 3.6 MB = 900 frames). A real, common workstation/VM resolution —
  14× the pixels of 256×192, a decisive fidelity jump — while staying *boot-safe* (900 frames + 3.6 MB
  CPIO; 1920×1080 = 2025 frames / 8 MB is the stretch, deferred to avoid boot/CPIO risk). The resolution
  is a **single constant pair** (`gen-honey.py` W/H + the `orch_honey_init(...,W,H)` call + the
  `orch/main.c` size-check) so it can be dialed down the **fallback ladder** (1280×720 → 1024×768 →
  800×600) if a boot test shows frame-alloc / boot-time trouble.
- **`HONEY_MAX_FRAMES` 64 → 1024** (covers 900; `g_honey.frames[1024]` ≈ 24 KiB BSS, fine).
- **Move `ro[]`/`rop[]` in `orch_honey_map_view` from stack to `static`** (orch is single-threaded; one
  view minted at a time) — at 900 frames the stack arrays would be ~36 KiB and risk a stack overflow.
- **Richer scene** in `gen-honey.py` at 1280×720: a subtle wallpaper gradient, a proper GNOME top bar
  (Activities / clock / status tray), a Files window with title-bar chrome + sidebar + the bait-file grid,
  a bottom dash with app icons, and a mouse cursor. Keep PIL (dependency-free, reproducible —
  **no Chromium**, per the investigation's bloat/availability flag). Re-emit `honey-gnome.rgba`,
  `git add -f`, re-embed in the CPIO. Print the new fnv1a (the gate value).
- **`orch/main.c`** size-check `256*192*4` → `W*H*4`; `orch_honey_init(...,W,H)` → the new W,H.

### Component 2 — xkb keymap delivery (a real wl_keyboard.keymap)
- **Bake a real us-layout xkb_v1 keymap blob** (`src/test/assets/keymap-us.xkb`, committed `git add -f`,
  embedded in the CPIO) — the standard textual `xkb_keymap { xkb_keycodes ... xkb_symbols ... }` (a real
  client would `mmap` it and feed it to libxkbcommon). ~30–60 KiB → 8–16 frames.
- **New `orch_keymap` pool** (`src/orch/keymap.c/.h`) — a near-clone of `orch_honey` (alloc frames,
  self-map RW, memcpy the blob, fnv1a, `orch_keymap_map_view` RO into the Tier-2 client at a fresh base
  `LUCAS_KEYMAP_VIEW_BASE` clear of `0x210000000`). DRY note: the two pools share the same idiom; factor
  the common bits if cheap, else accept a small clone (the honey one is ~100 lines).
- **The keymap event:** when the Tier-2 client sends `wl_seat.get_keyboard` (a new recognized opcode on
  the bound `wl_seat` object), LUCAS replies a tuple `[vaddr_lo32, vaddr_hi32, size, format=1]` (format 1
  = `WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1`) — the sotOs-bespoke equivalent of the SCM_RIGHTS keymap fd (sotOs
  has no real fd; the capture path already delivers a vaddr-handle, so this is consistent). Emit a trace
  event (reuse/extend the input trace, e.g. a `SG_EV_INPUT_INJECT` variant or a dedicated marker).
- **Fixture:** `wl_evil` adds a `get_keyboard` step before polling input — reads the keymap tuple,
  maps/reads `size` bytes, fnv1a-checksums (a new gate value). Note: this makes the wl_keyboard handshake
  *protocol-correct* (a real toolkit wouldn't error); our fixture validates by checksum, not by parsing.

### Component 3 — Input realism (smooth motion + timing jitter)
- Replace the 8-event batch with a **realistic stream** (still deterministic+seeded for gateability —
  seed from a fixed constant, NOT rdtsc, so the fnv1a is reproducible):
  - **Smooth pointer motion:** a Bresenham/lerp path of ~24–40 `wl_fixed` (24.8) steps between waypoints
    (small per-step deltas, not 4 teleports). Each step carries a **timestamp** (ms) with a small
    deterministic jitter (e.g. 8–16 ms/step → ~human pointer speed).
  - **Key sequence:** a plausible short sequence (e.g. typing a path) with **per-key timing deltas**
    (deterministic jitter ~40–120 ms), correct down/up pairing, using **real Linux keycodes** (fix the
    current keycode-39 mislabel; map to a coherent layout).
  - Event record gains a **timestamp field** (the wire format grows; keep within `wl_rx` capacity — the
    256 B buffer holds ~36 events; a longer stream needs either a bigger buffer or a bounded step count
    that fits. Pick a step count that fits `wl_rx` OR enlarge `wl_rx` — a plan decision, bounds-checked).
- Recompute the L14b fnv1a gate over the new batch; `wl_evil` reads the longer stream + rechecksums.

---

## Verification — the gate (controller, regression-delta vs v0.73.0)

The existing fnv1a harness, with **three updated expected values**:
1. **Full-res honey:** boot → orch logs `[honey] init 1280x720 900 frames fnv1a=0x<new>`; `wl_evil`
   (Tier-2) captures → `[wl-evil] captured 1280x720 fnv1a=0x<new>`; the two match. (Compute the expected
   value from `gen-honey.py`'s printed fnv1a.)
2. **Keymap:** `wl_evil` does `get_keyboard` → reads the blob → `[wl-evil] keymap <size> fnv1a=0x<km>`;
   matches orch's `[keymap] init ... fnv1a=0x<km>`.
3. **Input realism:** `wl_evil` polls → reads the smooth/timed stream → `[wl-evil] input <N> events
   fnv1a=0x<new>`; matches LUCAS's `[l14b-inject] ... fnv1a=0x<new>`.
- **Rebuild `wl_evil.bin`** (`make -f Makefile.fixture` + `git add -f` — `just build` won't) after the
  fixture changes; **boot-test Component 1 FIRST** (the 900-frame honey init) before wiring 2+3, to catch
  any frame-alloc / boot-time / stack issue early and exercise the fallback ladder if needed.
- Regression green: TLS `0xc02f`, the OTHER graphics gates (L13 zero-copy 64×64 still passes — untouched;
  L14a/L14b are the ones we re-baseline), `[p2b] fork-bomb frozen`, churn `250/250`, `invisible=YES`,
  root-fault 0, clean boot.

## Risks (for the 5-critic adversarial review)
1. **Boot/alloc cost of 900 frames** — `vka_alloc_frame`×900 from orch's root untyped + 900 RO cap-copies
   per view + 900-page client map. Could exhaust untyped or slow boot. MUST boot-test Component 1 alone
   first; fallback ladder (1024×768 / 800×600 / 640×480) if it fails. Confirm the root vka has ≥3.6 MB.
2. **Stack overflow** — `ro[]`/`rop[]` in `orch_honey_map_view` at `HONEY_MAX_FRAMES`=1024 on the stack =
   ~40 KiB → MUST be `static` (and the same for the keymap view). Critics verify no other
   `HONEY_MAX_FRAMES`-sized stack array remains.
3. **CPIO / git bloat** — a 3.6 MB raw `honey-gnome.rgba` (+ a ~60 KiB keymap) committed + embedded.
   Acceptable for a honeypot image but confirm the build/MakeCPIO tolerates it and the image still boots.
4. **fnv1a re-baseline correctness** — three gates change; each new expected value must be computed from
   the actual regenerated artifact (gen-honey.py prints honey; a host script prints keymap + batch), not
   guessed. A stale expected value = false-red or false-green.
5. **`wl_rx` capacity** — a longer input stream (smooth motion) must fit the 256 B buffer or the buffer
   must grow; bounds-checked. The keymap blob is NOT in `wl_rx` (it's RO-mapped like honey) — keep them
   separate.
6. **Prebuilt-.bin staleness** — the #1 graphics gotcha: edit `wl_evil.c` but forget to rebuild
   `wl_evil.bin` → the OLD fixture runs → false result. The plan rebuilds + `git add -f` explicitly.
7. **The keymap "fd" is a bespoke vaddr-handle**, not a real SCM_RIGHTS fd — consistent with sotOs's
   capture path, but document it's a deception shortcut (a real client mmaps an fd; ours reads a mapped
   blob). Not protocol-pure, but sufficient for the honey/hostile-client goal.
8. **Don't perturb the honest path / L13** — the changes are Tier-2/shadow-only (honey, keymap, input);
   the honest compositor + L13 zero-copy gate must stay green.

## Scope (out — the pozos, deferred)
- Per-connection compositor object state (the global `g_objs[32]` most-recent-wins) — needs concurrency
  test infra; a separate arc.
- A real libwayland client fixture + xdg_shell + wl_surface ops + wl_output — 500–1000+ LOC each, genuine
  multi-day pozos.
- 1920×1080 (vs 1280×720) — deferred to avoid boot/CPIO risk; trivial constant bump later.
- Chromium/headless-browser photorealistic asset render — PIL is dependency-free + reproducible; a real
  render is a CPIO/bloat/licensing risk.
- Continuous async input refresh (~30 fps live stream) / real-time clock — out of scope (one-shot poll).

## Closure
Super-PR → `v0.74.0-graphics-fidelity` + tag (divergence guard: reset local main to origin/main after
squash, recreate the tag on the merge commit, force-push). Memory: [[project_wayland_l12_arc]] (δ
fidelity: full-res honey + xkb keymap + input realism), [[project_v1_0_manifesto]] (Pillar 1 graphics ↑).

# Wayland L14b — Synthetic wl_seat Input Injection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use `- [ ]`.

**Goal:** A Tier-2 (hostile) client that binds `wl_seat` receives a deterministic batch of injected synthetic `wl_pointer.motion` + `wl_keyboard.key` events (LUCAS-side, tier-guarded), so the L14a honey desktop looks actively used. Gate: the fixture reads exactly the injected sequence (count+checksum match).

**Architecture:** Parallels L14a. The shadow advertises `wl_seat` (registry name=4); LUCAS tracks the bound id (`wl_seat_obj_id`, like `wl_capture_obj_id`) and, on a poll request from a Tier-2 client, synthesizes a fixed event batch into `wl_rx`; the client's `read()` drains it. Reuses the L14a transport + tier-guard + sottrace patterns.

**Branch:** `l14b-input-injection` (off `main` = v0.67.0; spec committed on it).

> **The deterministic batch (LUCAS and the fixture MUST agree byte-for-byte):** `wl_rx` framing =
> `[count, then count × (type,a,b) u32 triples]`. type 1 = pointer motion (a=x, b=y); type 2 = key
> (a=keycode, b=state 1=press/0=release). The fixed 8-event sequence: motion(100,100),
> motion(120,110), motion(140,90), motion(160,120), key(38,1 'l'), key(38,0), key(39,1 's'),
> key(28,1 Enter). count=8 → 1 + 8*3 = 25 words = 100 bytes (wl_rx is 256 — fits). The gate
> checksum is FNV-1a over those 25 words (the whole batch incl. count).

---

## Operational constraints
- Never `pkill` the operator's QEMU (`ps -C qemu-system-x86_64 --no-headers`; BLOCKED if running).
- Regression per [[project_sandbox_smoke_baseline]]: root-fault 0; L13 + **L14a honey capture** + TLS still green; VMFault band. `LC_ALL=C grep -a`. One call per boot/verify/commit. `*.bin` `git add -f`.

---

## Task A: shadow advertises wl_seat (name=4) + fix obj typing + sottrace event

**Files:** `src/wayland-shadow/main.c`; `include/sotguard/event.h`; `src/sottrace/trace.{c,h}` (`include/sottrace/trace.h`).

- [ ] **Step 1: shadow GLOBALS** — add `{ 4, "wl_seat", 8, 1 }` to the shadow's GLOBALS array (ifacelen=8 incl NUL for "wl_seat"). In the shadow's `bind` handler, fix the L14a NIT: instead of `obj_add(bound, name==1?WL_COMPOSITOR_OBJ:WL_SHM)`, type by name: `name==1→WL_COMPOSITOR_OBJ, name==2→WL_SHM, name==3→WL_CAPTURE_OBJ, name==4→WL_SEAT_OBJ`. Add the `WL_CAPTURE_OBJ`/`WL_SEAT_OBJ` enum values to the shadow's `wl_otype`. (The shadow only acks bind; the typing is for correctness/future dispatch.)
- [ ] **Step 2: sottrace event** — `include/sotguard/event.h`: add `SG_EV_INPUT_INJECT = 21,` after `SG_EV_HONEY_SCREENSHOT = 20` (ring-only, > `SOTGUARD_EMIT_MAX_KIND`=12). Add `void trace_emit_input_inject(int slot, uint16_t conn_id, uint32_t n_events);` to `include/sottrace/trace.h` + `src/sottrace/trace.c` (mirror `trace_emit_honey_screenshot`; conn_id=0 convention; ev kind = SG_EV_INPUT_INJECT, len=n_events) + a format-line case ("INPUT_INJECT N events").
- [ ] **Step 3: build + commit** (`just build`; boot deferred to D). Commit `feat(l14b): shadow advertises wl_seat (name=4) + SG_EV_INPUT_INJECT sottrace`.

## Task B: LUCAS — track wl_seat bind + inject the event batch on poll (tier-guarded)

**Files:** `src/lucas/state.h`; `src/lucas/handlers_net.c`.

- [ ] **Step 1:** `src/lucas/state.h`: add `uint32_t wl_seat_obj_id;` to the wl-fd state (near `wl_capture_obj_id`). Zeroed by the existing fd memset.
- [ ] **Step 2:** In `lucas_wayland_forward_ex` bind-recognition (where `req[2]==2/==3` set `wl_shm_obj_id`/`wl_capture_obj_id`), add `req[2]==4 → st->fds[fd].wl_seat_obj_id = req[nwords-1]`.
- [ ] **Step 3:** Add the poll-injection branch in the same `if (n_extra==0 && nwords>=2)` else-if chain, AFTER the capture branch, tier-guarded:
```c
extern void trace_emit_input_inject(int, uint16_t, uint32_t);
else if (st->tier >= 2
         && st->fds[fd].wl_seat_obj_id != 0
         && obj == st->fds[fd].wl_seat_obj_id
         && opcode == 1) {                         /* wl_seat poll (sotOs) */
    /* deterministic synthetic input batch: [count, count*(type,a,b)] */
    static const uint32_t EV[8][3] = {
        {1,100,100},{1,120,110},{1,140,90},{1,160,120},  /* pointer motion path */
        {2,38,1},{2,38,0},{2,39,1},{2,28,1},             /* keys: l(press/rel), s, Enter */
    };
    uint32_t batch[1 + 8*3]; batch[0] = 8;
    for (int e = 0; e < 8; ++e) { batch[1+e*3]=EV[e][0]; batch[2+e*3]=EV[e][1]; batch[3+e*3]=EV[e][2]; }
    memcpy(st->fds[fd].wl_rx, batch, sizeof batch);      /* 100 bytes ≤ wl_rx[256] */
    st->fds[fd].wl_rx_len = sizeof batch; st->fds[fd].wl_rx_cursor = 0;
    /* FNV-1a over the batch bytes — the gate value (matches the fixture) */
    uint32_t h=2166136261u; const uint8_t *p=(const uint8_t*)batch;
    for (size_t i=0;i<sizeof batch;i++){ h^=p[i]; h*=16777619u; }
    trace_emit_input_inject(-1, 0, 8);
    printf("[l14b-inject] pid=%u 8 events fnv1a=0x%08x\n", st->fake_pid, h);
    return (int64_t)len;
}
```
- [ ] **Step 4: build + commit** `feat(l14b): LUCAS injects deterministic synthetic wl_seat input on Tier-2 poll`.

## Task C: extend the sotOs-wl-evil fixture (bind wl_seat + poll + read events)

**Files:** `src/test/sotOs-wl-evil/wl_evil.c` (extend); rebuild the `.bin`.

- [ ] **Step 1:** After the existing L14a capture flow (the fixture's `_start` is straight-line ending in one `SYS_exit` at `wl_evil.c:200` — appending more requests is reachable), add:
  1. **bind `wl_seat`** (name=4). "wl_seat" is 7 chars + NUL = 8 bytes → nstr=2 (NOT 4 like "sotos_capture") → the frame is **8 words/32 bytes**, NOT 10: `[reg=2, (32<<16)|0, name=4, slen=8, "wl_seat\0" (2 words), version=1, new_id=4]`. (Do NOT copy the name=3 `b[10]` template verbatim — version/new_id sit at different offsets.) new_id=4 is free (display=1, registry=2, capture=3).
  2. **poll** via `write()`: `[wl_seat_obj_id (=4), (8<<16)|1]` (2 words, opcode 1).
  3. `read()` into a 256-byte buffer in ONE read() — the deterministic 100-byte batch drains in a single call (`wl_rx_len=100`, the drain returns all available). Parse `count=buf[0]`, then `count*3` words follow.
  4. **FNV-1a over the (1+count*3)*4 = 100 BYTES** of the batch — cast to `const uint8_t*`, iterate **byte-by-byte** (NOT word-wise), seed `2166136261u`, mult `16777619u` — IDENTICAL to the existing capture checksum loop at `wl_evil.c:189-194`. (A word-wise hash gives a different value → would never match LUCAS's byte-wise `[l14b-inject]` value → gate defeated.) Log `[wl-evil] input %u events fnv1a=0x%08x` (count, checksum).
- [ ] **Step 2:** `cd src/test/sotOs-wl-evil && make -f Makefile.fixture`; `git add -f wl_evil.bin`; `just build`; commit `feat(l14b): wl-evil fixture binds wl_seat + reads injected input`.

## Task D: boot gate (controller — verify, NO commit)

- [ ] **Step 1:** `ps -C qemu-system-x86_64 --no-headers` → BLOCKED if running. Boot `just run-headless 160 /tmp/l14b-d.log`.
- [ ] **Step 2 (separate call):**
```bash
echo "LUCAS injected:"; LC_ALL=C grep -a "l14b-inject" /tmp/l14b-d.log
echo "evil received:"; LC_ALL=C grep -a "wl-evil] input" /tmp/l14b-d.log
echo "sottrace:"; LC_ALL=C grep -a "INPUT_INJECT" /tmp/l14b-d.log
echo "L14a capture still green:"; LC_ALL=C grep -a "wl-evil] captured" /tmp/l14b-d.log
echo "L13 honest:"; LC_ALL=C grep -a "wl-compositor] commit" /tmp/l14b-d.log | head -1
echo "root-fault (empty):"; LC_ALL=C grep -aE "rootserver/root-task.*fault|Unhandled" /tmp/l14b-d.log || echo "(clean)"
echo "TLS:"; LC_ALL=C grep -a "handshake OK" /tmp/l14b-d.log | head -1
echo "VMFault:"; LC_ALL=C grep -ac "FAULT VMFault" /tmp/l14b-d.log
```
Expected: `[l14b-inject] pid=.. 8 events fnv1a=0x...` and `[wl-evil] input 8 events fnv1a=0x...` with **matching** fnv1a (the client received exactly the injected synthetic input); `INPUT_INJECT` emitted; the L14a `[wl-evil] captured fnv1a=0x3c44f3e1` still present (honey capture unbroken); L13 commit green; root-fault 0; TLS OK; VMFault band.

**Isolation by construction (NOT a runtime grep):** the poll-injection branch is `st->tier>=2`-guarded (handlers_net.c, parallel to the L14a capture guard), and the only client exercising wl_seat is the Tier-2 `sotos-wl-evil` fixture. No Tier-0 client is spawned to attempt injection, so the "Tier-0 gets no injection" invariant holds by construction (the guard + no honest-compositor wl_seat global), asserted structurally, not by observation.

---

## Final review
Dispatch a reviewer over `git diff main...l14b-input-injection`: the poll branch tier-guard + gating on `wl_seat_obj_id` (not firing on other frames); the batch fits `wl_rx` (100 ≤ 256); the fixture's decode matches LUCAS's framing byte-for-byte (the fnv1a will only match if they agree); the shadow obj-typing fix doesn't break L14a; no L13/L14a/honest regression; `SG_EV_INPUT_INJECT` ring-only.

## Closure (super-PR + tag — authorized by the operator's "todo L14, hasta terminar")
`l14b-input-injection` → `release/v0.68.0-wayland-l14b-input` off `origin/main` → squash → PR → squash-merge → tag **`v0.68.0-wayland-l14b-input`** → prune. Update memory: `project_wayland_l12_arc.md` (L14 COMPLETE), `project_v1_0_manifesto.md`, `MEMORY.md`.

## Self-review
- wl_seat global + obj-typing fix → A. ✓  · sottrace SG_EV_INPUT_INJECT=21 → A2. ✓
- LUCAS wl_seat_obj_id track + tier-guarded poll injection + deterministic batch → B. ✓
- fixture binds wl_seat + reads + checksums → C. ✓
- gate: inject==received fnv1a + isolation + L14a/L13 intact → D. ✓
- Out of scope (keymap, jitter, periodic stream) → not implemented. ✓
- Batch framing identical in B (inject) and C (decode) — the fnv1a match enforces it. ✓

# Wayland L14b — Synthetic wl_seat Input Injection · Design

**Date:** 2026-06-02
**Branch:** `l14b-input-injection` (off `main` = v0.67.0)
**Manifesto:** Pillar 1 · graphics deception — completes the L14 shadow/honey arc
**Status:** design (driven decisively per operator's "todo L14, sin frenar"; on record for redirect)

---

## Goal

Make the Honey Screenshot desktop appear **actively used**: a Tier-2 (hostile) Wayland client
that binds `wl_seat` receives **injected synthetic keyboard + pointer events**. A malware that
keylogs, watches for user presence, or waits for "idle" sees a live operator typing and moving
the mouse — reinforcing the L14a deception that this is a real workstation.

Builds on L14a (v0.67): the Tier-2 client is already routed to `sotos-wl-shadow` and reads the
planted GNOME scene. L14b adds the input stream.

## Background

Wayland input: a client binds `wl_seat`, calls `wl_seat.get_keyboard`/`get_pointer`, and receives
asynchronous `wl_keyboard.key` / `wl_pointer.motion`/`button` events from the compositor. There is
NO real input device here (headless honeypot) — the events are synthesized. sotOs's transport is
the L12/L13/L14a `write()`→`lucas_wayland_forward`→reply-in-`wl_rx`, `read()`-drains-`wl_rx` model;
input events ride the same `wl_rx` path (LUCAS queues events; the client's `read()` drains them).

Verified context (L14a, in tree): the shadow (`src/wayland-shadow/main.c`) advertises globals incl.
`sotos_capture` (name=3); LUCAS tracks bound globals per-fd (`wl_shm_obj_id`, `wl_capture_obj_id`)
and recognizes requests gated on those ids + `st->tier>=2`; replies land in `st->fds[fd].wl_rx`
(256 B); `SG_EV_HONEY_SCREENSHOT=20` is the last sottrace kind.

## Decisions (driven; parallels L14a)

1. **Input via `wl_seat` global name=4** advertised by the shadow (the honest compositor does not).
   The Tier-2 client binds it (tracked via a new `wl_seat_obj_id`). Minimal: pointer motion + key.
2. **No xkb keymap fd.** Real `wl_keyboard` sends a keymap over a fd (`wl_keyboard.keymap` +
   SCM_RIGHTS) — skipped. A hand-rolled fixture receives raw `key` events without it; injecting the
   keymap is out of scope (a fidelity item if a real toolkit client ever runs).
3. **Deterministic injected sequence** (gateable): a fixed cursor path (`wl_pointer.motion` ×N) +
   a fixed "typed" key sequence (`wl_keyboard.key` press/release ×M). One batch per client poll.
   Human-like jitter/timing/randomness is a later fidelity dial.
4. **Injection is LUCAS-side** (LUCAS holds `wl_rx` + the client vspace), like L14a's capture reply.
   **Tier-guarded** (`st->tier>=2`) — only hostile clients get injected input (defense-in-depth).
5. **Trigger = a client poll request** (`wl_seat`-bound obj, a sotOs `poll` opcode), one-shot batch
   for the gate. (A periodic timer-driven stream is a fidelity follow-up.)

## Architecture

```
Tier-2 client (already routed to sotos-wl-shadow by L14a tier-routing)
  bind(wl_seat, name=4)  ──▶ LUCAS tracks wl_seat_obj_id = bound new_id  (mirror wl_capture_obj_id)
  poll request (obj==wl_seat_obj_id, op=1)  ──▶ LUCAS (tier>=2): build a deterministic event batch
        into wl_rx: [N_events, then per event: type, arg0, arg1, ...]  (a sotOs-framed batch)
        + SG_EV_INPUT_INJECT sottrace
  read()  ──▶ drains wl_rx → the client parses the synthetic wl_pointer.motion / wl_keyboard.key events
```

### Components

**shadow (`src/wayland-shadow/main.c`)** — add `wl_seat` (name=4) to GLOBALS `{4,"wl_seat",8,1}`;
record the bound id on bind (and fix the L14a NIT: type the bound obj correctly — add a
`WL_SEAT_OBJ`/`WL_CAPTURE_OBJ` enum instead of the current mis-type-as-WL_SHM).

**LUCAS (`src/lucas/handlers_net.c`)** — add `uint32_t wl_seat_obj_id;` to the wl-fd state; track it
on `bind` with `req[2]==4`; add a `poll` recognition branch (gated on `st->tier>=2 && obj==wl_seat_obj_id
&& opcode==<poll>`): synthesize a deterministic event batch into `wl_rx`, emit `SG_EV_INPUT_INJECT`.
The batch is a fixed sotOs framing the fixture decodes (e.g. a count + a flat array of
`(type, a, b)` triples: type 1 = pointer motion (x,y), type 2 = key (keycode, state)).

**sottrace** — `SG_EV_INPUT_INJECT = 21` (ring-only, > WAL ceiling) + `trace_emit_input_inject`.

**fixture (`src/test/sotOs-wl-evil/wl_evil.c`, extend)** — after the L14a capture, also bind
`wl_seat` (name=4), send the poll request, read the event batch, log
`[wl-evil] input %u events fnv1a=0x%08x` (count + checksum of the decoded events). (Keep the
existing capture flow; add the seat flow after it.)

## Verification

The L14a Tier-2 fixture (`sotos-wl-evil`) is extended to also bind `wl_seat` + poll + read the
injected events.

**Gate (controller):**
- LUCAS logs the injected batch (count + a checksum of the synthesized events) — the deterministic
  sequence it built.
- The fixture's `[wl-evil] input N events fnv1a=0x...` **matches** LUCAS's injected count+checksum
  (it received exactly the synthetic input).
- **Isolation:** a Tier-0 client (no shadow route, no `wl_seat` global, tier-guarded branch) gets
  NO injection. The L14a capture still works (`[wl-evil] captured fnv1a=0x3c44f3e1`).
- **`SG_EV_INPUT_INJECT`** emitted.
- **Regression-delta vs v0.67.0:** root-fault 0; L13/L14a/TLS still green; VMFault band; clean boot.

## Out of scope (fidelity follow-ups)

- xkb keymap fd (real `wl_keyboard.keymap`); human-like timing/jitter/randomness; periodic
  timer-driven input stream; `wl_pointer.button`/axis/scroll; multiple seats. L14b ships the
  deterministic injection mechanism; realism is a dial.

## Closure

Single work-branch → super-PR squashed to `main` → tag **`v0.68.0-wayland-l14b-input`** → prune.
Update memory: `project_wayland_l12_arc.md` (L14 complete), `project_v1_0_manifesto.md`, `MEMORY.md`.

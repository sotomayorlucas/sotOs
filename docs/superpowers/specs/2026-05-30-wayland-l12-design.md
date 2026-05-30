# L12 Wayland compositor · design

> **Status**: L12-alpha shipped · L12-beta implemented locally · next cut is L12-gamma.
> **Scope**: native sotOs Wayland substrate, deliberately narrow for the first
> arc. L12 exits when a real Wayland-ish client can connect to
> `/run/user/1000/wayland-0`, perform the minimal `wl_display` / `wl_registry`
> round trip, and list `wl_compositor` + `wl_shm`. L13 owns shm pixels; L14 owns
> graphical deception.

## Decisions

1. **Fixture target**: L12 targets a `weston-info`-equivalent global-listing
   gate. `weston-simple-shm` is L13 because it needs fd transfer + shm buffer
   semantics.
2. **AF_UNIX transport**: implement a narrow special case first:
   `connect(AF_UNIX, "/run/user/1000/wayland-0")` routes to the compositor EP.
   Do not build a general AF_UNIX subsystem until there is a second consumer.
3. **Protocol implementation**: hand-roll the minimal server object set. Do not
   vendor `libwayland` for L12; the external cross-compile cost is not justified
   before the protocol surface is proven.
4. **Pixels**: L13 will map `wl_shm` pools into STO graphics buffers. L12 may
   advertise `wl_shm`, but it does not implement pixel import.
5. **L14 input**: defer. Honey screenshot first; pointer/keyboard injection is a
   later L14 enhancement after the shadow compositor is routable.

## Architecture

```
root
  configures + spawns sotOs-wl-compositor as a Path-D sibling
  mints its listen EP into:
    - the compositor CSpace as argv[1]
    - orch CSpace as bootstrap wayland_listen_ep_slot

orch / LUCAS
  keeps wayland_listen_ep_slot as the route target
  L12-beta: socket(AF_UNIX) + connect(path=wayland-0) creates a connected fd
  L12-gamma: send/recv on that fd carries minimal Wayland wire bytes

sotOs-wl-compositor
  receives small request frames on its listen EP
  replies with deterministic minimal protocol payloads
```

The first slice is intentionally just the Path-D process and route anchor. It
does not alter socket behavior yet.

## Milestones

### L12-alpha · Path-D compositor scaffold

- New target `sotOs-wl-compositor`.
- Root configures it before orch, mints a listen EP into the child, mints a copy
  into orch, includes the target in root's CPIO, and spawns it after existing
  Path-D services.
- `orch_bootstrap_info_t` gains `wayland_listen_ep_slot`; orch bootstrap reserves
  that slot and logs whether the compositor route is active.
- Gate: boot log contains `[wl-compositor] alive` and `[orch] wayland listen EP`.

### L12-beta · narrow AF_UNIX route

- LUCAS accepts `socket(AF_UNIX, SOCK_STREAM, 0)`.
- `connect()` parses `sockaddr_un`; the one supported path is
  `/run/user/1000/wayland-0`.
- A connected fd records domain/path and the compositor route slot.
- Gate: static fixture `wayland_connect.bin` first proves an unsupported
  AF_UNIX path is refused, then reaches `connect()` success on
  `/run/user/1000/wayland-0`.

### L12-gamma · minimal wl_display sync

- Define a compact IPC framing for compositor requests/responses.
- Implement enough wire handling for `wl_display.sync` and callback done.
- Gate: static client exits after a sync callback.

### L12-delta · registry globals

- Implement `wl_display.get_registry`, `wl_registry.bind`, and advertise
  `wl_compositor` + `wl_shm` with stable version numbers.
- Gate: local `weston-info`-equivalent fixture prints those globals.

## Non-goals

- No general AF_UNIX implementation in L12-alpha/beta.
- No `SCM_RIGHTS`, `memfd_create`, pixel import, or STO graphics buffer until L13.
- No shadow routing or planted frames until L14.
- No external `libwayland` vendoring unless the hand-rolled surface proves
  untenable.

## Verification

Use fresh-image boots and regression-delta, not absolute smoke all-green. For
L12-alpha, require:

- clean build
- `[root] wayland configured`
- `[root] wayland spawned`
- `[wl-compositor] alive`
- `[orch] wayland listen EP slot=... (active)`
- `PHANTOM·tls` still completes 3/3 boots; if L12-alpha's extra Path-D process
  re-exposes the known redirected-recv timing window, widen the spin-yield bound
  to 300k as the already-designed hardening.
- existing boot gates around procd/sotnet/poweroff do not regress

For L12-beta, additionally require:

- `[wayland-connect] bad path refused OK`
- `[wayland-connect] connect OK`
- `[wayland] ... /run/user/1000/wayland-0 ... -> OK`
- TLS probe still reaches `handshake OK` and `app-data OK`

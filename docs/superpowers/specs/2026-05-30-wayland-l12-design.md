# L12 Wayland compositor · design

> **Status**: L12-alpha + L12-beta committed on branch · L12-gamma designed (this
> doc, decisions 6-7 + the gamma milestone below) · next step is the gamma impl.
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
6. **wl transport** (L12-gamma): MR-carried frames over a synchronous
   `seL4_Call` from LUCAS to the compositor listen EP. No shared memory in L12 —
   the tiny `sync`/registry control frames fit in the IPC message-register
   array (`seL4_MsgMaxLength` words; our frames are 3-6 words).
   The compositor stays a `seL4_Recv`/`seL4_Reply` server; LUCAS shuttles bytes.
   L13 pixel pools go via `STO_GraphicsBuffer` caps, a separate path, not here.
7. **Wire fidelity** (L12-gamma): real Wayland little-endian wire format —
   8-byte header `[object_id u32][ (size_u16<<16) | opcode_u16 ]`, args 4-byte
   aligned. After a `sync` the compositor emits BOTH `wl_callback.done` and
   `wl_display.delete_id`, exactly like a real server, so a real libwayland
   client could speak it unchanged and L12-delta/weston-info is set up cleanly.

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
  L12-gamma: write/read on that fd carries minimal Wayland wire bytes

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

Exit: a Wayland-ish client does `connect(wayland-0)` → `write()` a real
`wl_display.sync` request → `read()` receives byte-exact `wl_callback.done` +
`wl_display.delete_id` → exits 0. Synchronous, MR-carried, no SHM, no fd
passing, no persistent object table (that is L12-delta).

**Wire frames** (little-endian, native x86-64 order):

- Request — `wl_display.sync(new_id callback)`: `id=1, opcode=0, arg=new_id(2)`,
  size 12 → `01 00 00 00 | 00 00 0C 00 | 02 00 00 00` (3 words).
- Reply ev.1 — `wl_callback.done(serial)`: `id=2 (the new_id), opcode=0,
  arg=serial`, size 12.
- Reply ev.2 — `wl_display.delete_id(2)`: `id=1, opcode=1, arg=2`, size 12.

Request is 3 words; the reply is 6 words (24 B) — both fit in message registers.

**Data flow**

1. `write(fd, buf, 12)` on a wayland-connected fd → LUCAS copies the request
   words into MRs and `seL4_Call(wayland_route_ep, label=opcode, length=3)`.
2. Compositor (its existing Recv/Reply loop) parses the header; `id==1 &&
   opcode==0` → `sync`. Reads `new_id`, increments a monotonic `serial`, writes
   the 6 reply words into MRs (`length=6`), `seL4_Reply`.
3. LUCAS copies the 6 words into a per-fd `wl_rx` buffer and returns `12`.
4. `read(fd, buf, n)` drains `wl_rx` via a cursor (partial reads ok); returns 0
   (EOF) once drained.

**Components / files**

- `src/wayland-compositor/main.c` — replace the `-ENOSYS` body with a header
  parser + `sync` handler (emit `done` then `delete_id`); add the `serial`
  counter. Recv/Reply loop unchanged.
- `src/lucas/state.h` — `lucas_fd_t` gains `uint8_t wl_rx[64]; uint16_t
  wl_rx_len, wl_rx_cursor;` (zeroed on connect + on close).
- `src/lucas/handlers_net.c` — new `lucas_wayland_forward(st, fd, buf, len)`
  (does the `seL4_Call`, fills `wl_rx`) and `lucas_wayland_drain(st, fd, buf,
  count)`. Lives beside the connect route logic.
- `src/lucas/handlers_fs.c` — add `case LUCAS_FD_SOCKET:` to `lucas_sys_write`
  and `lucas_sys_read` that delegate to the helpers when `wayland_connected`;
  otherwise `-EBADF`. TCP socket behavior (sendto/recvfrom) is untouched.
- `src/test/sotOs-wayland-sync/` — new raw-syscall fixture `wayland_sync.bin`:
  connect → write 12 B → read → byte-exact assert `done(id=2,op=0)` +
  `delete_id(id=1,op=1,arg=2)` → exit 0. `Makefile.fixture` + `CMakeLists.txt`
  + README; registered in `src/test/CMakeLists.txt`.
- `src/sotshell/main.c` — add `wayland-sync` to the scripted demo (spawns
  `wayland_sync.bin`), mirroring how L12-beta added `wayland-connect`.

**Error handling**

- `write` `len` not a multiple of 4, or `> sizeof(wl_rx)` → `-EINVAL`.
- Non-`sync` request (`id!=1` or `opcode!=0`) → compositor replies empty
  (`length=0`); LUCAS returns `-EPROTO`. (registry is L12-delta.)
- `read` with no pending `wl_rx` → 0 (EOF).
- Socket-case write/read on a non-wayland-connected fd → `-EBADF`.

Gate: static client exits 0 after a byte-exact sync callback;
`[wayland-sync] callback done OK` on the serial.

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

For L12-gamma, additionally require:

- `make -C src/test/sotOs-wayland-sync -f Makefile.fixture` builds the fixture
- `[wayland-sync] callback done OK` (byte-exact `done` + `delete_id`)
- the compositor logs the `sync` request with its monotonic serial
- TLS probe still reaches `handshake OK` + `app-data OK` on 3/3 boots
- clean POWEROFF, fault count 0, no regression in procd/sotnet gates
- the redirected-recv spin bound is already at 1,000,000 (L12-beta); the gamma
  `sync` is a one-shot in a different sotbox and should not perturb the TLS
  responder timing. If a boot-eyeball shows it re-exposes that window, the
  already-designed hardening (widen the spin bound) is the fix — decided after
  eyeballing the serial, not blind.

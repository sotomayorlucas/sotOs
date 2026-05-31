# sottrace v1 (for N2) — Design Spec

**Date:** 2026-05-31
**Status:** Approved (brainstorming) → ready for implementation plan
**Branch:** `sottrace-v1` (off `main` = v0.59.0-sottrace-observability)
**Builds on:** sottrace v0 (`docs/superpowers/specs/2026-05-31-sottrace-design.md`)

## Goal

Make an **inbound adversary connection observable** in sotOs's trace plane — the first concrete use of sottrace for N2 (the inbound honeypot). v1 is a thin **end-to-end vertical slice**: an adversary connects inbound → a honey-service sotbox accepts → the trace plane records `accept → recv → close` with **full forensic payload capture**, attributed per-connection. It is verifiable on its own (a real accepted connection produces real trace output), not a set of producers waiting on future transport.

## Scope decisions (locked in brainstorming)

- **Shape:** thin vertical slice (minimal inbound transport + observation), NOT producers-only and NOT the original backlog.
- **Liveness:** TSC-paced non-blocking poll in `orch_fault_loop` (the sotcron pattern), NOT a honey-sotbox busy-spin and NOT a new hardware-timer IRQ (none exists).
- **Payload:** full forensic capture (separate per-connection capture store), NOT metadata-only and NOT a capped inline preview.
- **Honey fixture:** static backend (`/etc/*` honey) in v1; the sotFS honey-detection gap (`backends_sotfs op_read`) is a follow-up.
- **`conn_id`:** `uint16_t` in the struct's free `reserved` field (zero struct growth). A `uint32_t` would break the 96B `_Static_assert` and cascade to every ring + the IPC reply.
- **Port:** single port 80 for v1 (defer `bind`/`listen` multi-port plumbing).

## Non-goals (explicitly deferred / cut)

- **Cut for v1:** cross-vspace SHM live-tail (the gated serial drain already gives live visibility at ~zero cost); TSC per-syscall latency (conflicts with the 96B size budget); expression filters (a scale feature — v1 has at most a couple of sessions); PHANTOM_REDIRECT trace (phantom is outbound-only and runs in the net-phantom vspace, not orch — cross-vspace wall).
- **Deferred to later arcs:** the inbound→persona **deception responder** (v1 is *observation*, not a new fake service — the honey service is a passive sink); sotFS honey-detection + trace; multi-port `bind`/`listen`; the full 5-site deferred-syscall exit pairing (v1 wires only the recvfrom path, needed for payload).

## Architecture

The slice has three layers, bottom-up. Most of v1 is **wiring existing pieces**; the genuinely new code is the liveness poll, the forensic capture store, the honey-service fixture, and three trace producers.

### Layer A — inbound transport (prerequisites; nothing is observable without these)

The full passive-open TCP state machine ALREADY exists and works (do NOT rebuild): `tcp_passive_open` (`src/sotnet/tcp_server.c:146`) → `tcp_server_on_syn` (`:56`, SYN→SYN_RCVD+SYN-ACK, random ISN) → `tcp_server_on_ack` (`:108`, →ESTABLISHED + `tcp_audit_open`) → `tcp_accept_dequeue` (`:175`). `tcp_handle_packet` (`src/sotnet/tcp.c:294`) routes a bare-SYN to the server path when a listener matches. `lucas_sys_listen/accept/accept4` are wired (`src/lucas/dispatch.c:356-357`).

Three gaps to close:

1. **Accepted-fd data path (1 line).** `lucas_sys_accept` (`src/lucas/handlers_net.c:225-288`) allocates `new_fd` via `alloc_sotnet_fd` (`:244`) but never sets `st->fds[new_fd].tcp_conn`. `lucas_tcp_send`/`lucas_tcp_recv` guard on `tcp_conn==NULL` → read/write on an accepted fd returns EBADF. **Fix:** after the dequeue, `st->fds[new_fd].tcp_conn = conn;` (mirrors connect at `:460`).

2. **QEMU `hostfwd`.** All run recipes use `-netdev user,id=net0` with no `hostfwd` (`justfile:47,83,118,147,172`) → no external inbound SYN reaches the guest. **Fix:** add `hostfwd=tcp::18080-:80` to a new `run-honeypot` recipe (which must NOT carry `run-headless`'s `pkill qemu` line).

3. **Transport liveness.** `sotnet_poll` runs only from `bootstrap.c:460` and inside connect/recv spins. While orch blocks in `seL4_Recv`, an inbound SYN is never drained, and a *parked* honey service never wakes. **Fix:** convert `orch_fault_loop` (`src/orch/fault_loop.c`) from a blocking `seL4_Recv` to a **non-blocking `seL4_NBRecv` + `sotnet_poll()` + TSC-paced `tcp_timer_tick()` loop**, mirroring sotcron's proven non-blocking loop (`src/sotcron/main.c:241`, "polling loop · seL4_NBRecv returns immediately"). TSC helpers exist: `sotcron_tsc_now()`, `g_tsc_per_second`, `g_boot_tsc` (`src/sotcron/tsc.c`, `calendar.c`). Pace `tcp_timer_tick` to ~once/100ms by TSC delta to avoid hammering it; call `sotnet_poll` every iteration. **Cost:** orch busy-polls while sotboxes are alive — acceptable for the demo, and identical to how sotcron already runs. When `NBRecv` returns a real fault, dispatch it exactly as today (`lucas_handle_one_fault` + the -2/-3/1 result handling).

### Layer B — the honey-service sotbox

A new fixture (`src/test/sotOs-honey-service/`, basename `honey_service.bin`) spawned **Tier-0e + trusted** (like the egress probe, so it's exempt from deception interception and its accepted-conn data path isn't shadowed). It runs: `socket()` → `bind(80)` (no-op today, fine) → `listen(80)` → loop `{ fd = accept(); while ((n = recv(fd, buf, sz)) > 0) { /* optional canned banner via send() */ } close(fd); }`. Because Layer A's poll keeps the stack live, the service may **park** on `accept()`/`recvfrom()` (deferred SaveCaller) instead of busy-spinning. v1 therefore adds **accept park/wake**, mirroring the existing recvfrom BG2 park/wake (`lucas_recv_wake_waiter` / the iomux pattern): `lucas_sys_accept` parks (returns the deferred sentinel) when the accept queue is empty; the `tcp_server_on_ack` ESTABLISHED transition wakes it. The honey service is the **owning pid** for attribution (events tag `fake_pid`, not `origin_pid==0`).

### Layer C — observation (the sottrace producers + forensic capture)

**Schema (extend the shared `sotguard_event_t`):**
- New kinds (`include/sotguard/event.h`, all ≥16, above `SOTGUARD_EMIT_MAX_KIND=SG_EV_HONEY_READ` so they're sottrace-ring-only, never `sotguard_emit`/WAL): `SG_EV_INBOUND_ACCEPT=16`, `SG_EV_CONN_CLOSE=17`, `SG_EV_MIRROR_DROP=18`.
- **`conn_id`:** repurpose the free `uint16_t reserved` field of `sotguard_event_t` as `uint16_t conn_id` (zero struct growth — keeps the 96B `_Static_assert`). Add a monotonic `uint16_t conn_id` counter to `tcp_conn` (`include/sotnet/tcp_conn.h`), stamped at passive-open. Every event for a connection carries it → stitches the session.
- The existing `net` union arm (`{uint32_t ip_be; uint16_t port_be; uint16_t pad; uint64_t len;}`) carries the remote addr for ACCEPT and the byte counts for CLOSE.

**Producers (all run on the orch thread; ring-store-only, mid-fault-safe):**
- `trace_emit_accept(slot, fake_pid, conn_id, remote_ip_be, remote_port_be, local_port_be)` — hook in `lucas_sys_accept` after the dequeue (attributed to the honey service's slot/pid), kind `SG_EV_INBOUND_ACCEPT`.
- `trace_emit_close(slot, fake_pid, conn_id, rx_bytes, tx_bytes)` — hook at the TERMINAL close transitions in `src/sotnet/tcp_close.c` (passive: LAST_ACK→CLOSED in `tcp_close_on_finack`, before `tcp_conn_free`; active: FIN_WAIT_2→TIME_WAIT in `tcp_close_on_fin`), kind `SG_EV_CONN_CLOSE`. Closes the session window with final rx/tx.
- `trace_emit_mirror_drop(slot, fake_pid, path)` — one one-liner after each of the 5 `is_shadow` printf gates in `src/lucas/backends_sotfs.c` (≈ lines 548/711/878/924/969), kind `SG_EV_MIRROR_DROP`. A Tier-2 adversary's silently-dropped persistence write (crontab/.service) becomes visible to the defender, invisible to the adversary.
- One `sottrace_format_line` case per new kind; one wire-mapping case per kind in the orch `ORCH_OP_QUERY_TRACE_RING` handler (`a`/`b` carry remote-ip/port for ACCEPT, rx/tx bytes for CLOSE).

**Forensic payload capture (the new store, separate from the event rings):**
- Full payload can't fit in the 96B event, so a dedicated per-connection capture store in orch BSS: `static sottrace_capture_t g_trace_capture[TCP_CONN_MAX]` (= 8), each `{ uint16_t conn_id; uint16_t in_use; uint32_t len; uint32_t dropped; uint8_t buf[SOTTRACE_CAPTURE_CAP]; }` with `SOTTRACE_CAPTURE_CAP = 4096` (~32 KB total BSS).
- Captured at the **TCP ingest chokepoint** `tcp_data_on_segment` (`src/sotnet/tcp_data.c`) so it records **everything the adversary sent**, even bytes the honey service never `recv`'d. A capture slot is lazy-bound to a `conn_id` on first append; the store is a **self-reclaiming 8-session LRU** (the oldest is evicted when full) so a payload stays readable *after* its connection closes — it is NOT released on close (`tcp_conn_free` zeros `conn_id` before any release hook could read it, so release-on-reuse can't work). Past `CAP`, stop appending and bump `dropped` (keep the *first* N bytes + an accurate truncation count).
- Lives in `src/sottrace/` (the capture store + accessors). It is written from sotnet (orch thread) — same single-writer invariant as the rings; the write is a bounded `memcpy`, no blocking.
- **Dump:** a new `sottrace payload <conn_id>` sotShell sub-command via a new opcode `ORCH_OP_QUERY_TRACE_PAYLOAD` (next free after v0's 32/33 → **34**), paginated (the capture exceeds one IPC reply): request carries `conn_id` + a byte offset; orch replies with up to ~900 bytes/page; the shell prints hex+ASCII and loops pages. Ends with a `(N bytes truncated)` note if `dropped>0`.

### Layer D — the static honey-read CI fixture

A Tier-2 sotbox fixture (clone the `sentinel-test` pattern, `src/test/`) that, after being promoted to Tier-2, reads `/etc/passwd` through the guest VFS so `op_read`'s honey block (`src/lucas/backends_static.c:461`) fires `trace_emit_honey` end-to-end — closing the v0 demo-coverage gap and giving a regression gate. (The realistic sotFS honey path `backends_sotfs op_read` has no honey detection — a documented follow-up, not v1.)

## Data flow (one adversary session)

```
host curl :18080 ─hostfwd→ guest:80
  → virtio-net RX → sotnet_poll (driven by orch_fault_loop NBRecv poll)
  → tcp_handle_packet → tcp_server_on_syn → SYN-ACK
  → tcp_server_on_ack → ESTABLISHED, assign conn_id, bind capture slot, tcp_audit_open
  → wake the parked honey-service accept()
  → lucas_sys_accept: fd.tcp_conn=conn; trace_emit_accept(conn_id, remote) ──► sottrace ring
  → adversary bytes → tcp_data_on_segment: append to g_trace_capture[conn_id]
  → honey service recv() drains conn->rx_buf (optional canned banner via send())
  → FIN → tcp_close_on_fin: trace_emit_close(conn_id, rx/tx bytes) ──► sottrace ring
operator: `sottrace`            → sees ACCEPT + CLOSE (conn_id-correlated)
operator: `sottrace payload N`  → sees the captured adversary bytes
```

## Error / edge handling

- **Accept queue empty:** `lucas_sys_accept` parks (deferred); woken by `tcp_server_on_ack`. No busy-spin.
- **TCP_CONN_MAX=8** (one slot is LISTEN): a SYN flood or many probes saturate the table and starve the listener (`tcp_handle_packet` accepts a SYN from any source IP, no rate limit). v1 notes this; raising the cap / reaping is a follow-up. Capture slots are bounded to the same 8.
- **Capture overflow:** stop at `CAP`, bump `dropped`, surface in the dump. Never overflow the buffer.
- **Liveness poll starvation:** the NBRecv loop must still service faults promptly — dispatch a real fault immediately when `NBRecv` returns non-empty; only poll the stack when it returns empty.
- **Live drain default OFF** (unchanged from v0) → a normal boot stays regression-delta 0. Inbound events go to the rings silently unless `sottrace on`.
- **printf discipline / serial:** one complete `\n`-terminated line per event; `LC_ALL=C grep -a` for verification.

## Testing / success criteria

1. **Inbound observed end-to-end:** boot the honeypot recipe; drive an inbound connection (host→hostfwd, or a synthetic in-guest TCP peer if hostfwd is environmentally flaky); `sottrace` shows `INBOUND_ACCEPT` (remote ip/port + conn_id) then `CONN_CLOSE` (rx/tx bytes) **for the same conn_id**.
2. **Forensic payload:** `sottrace payload <conn_id>` prints the exact bytes the adversary sent (verified against the known probe payload), with a correct truncation note if over 4 KB.
3. **MIRROR_DROP:** a Tier-2 box's shadow write (persistence install) emits a `MIRROR_DROP` line.
4. **Honey read:** the static honey fixture emits a `HONEY` line (v0 producer exercised end-to-end).
5. **Liveness:** the honey service parks on accept and is woken by the inbound connection (no busy-spin burning its syscall budget); the boot reaches the connection without a sotbox spinning at that instant.
6. **No regression:** clean POWEROFF; regression-delta 0 with live drain off; v0 host unit test still green; the new capture-store has a host unit test (append/cap/dump).
- Judged by **boot + eyeball the serial** (not exit code / substring alone), regression-delta vs parent.

## File map

**Create:**
- `src/test/sotOs-honey-service/honey_service.c` (+ build) — the listen/accept/recv honey daemon fixture.
- `src/test/sotOs-honey-read/` (clone the egress-probe/sentinel-test pattern) — the Tier-2 static honey-read fixture.
- `src/sottrace/capture.c` + decls in `include/sottrace/trace.h` — `g_trace_capture`, `sottrace_capture_bind/append/release/dump`.

**Modify:**
- `include/sotguard/event.h` — `SG_EV_INBOUND_ACCEPT/CONN_CLOSE/MIRROR_DROP` (16/17/18); rename `reserved` → `conn_id`.
- `include/sottrace/trace.h` — `trace_emit_accept/close/mirror_drop` decls + capture API + `ORCH_OP`/format additions.
- `src/sottrace/trace.c` — the three emitters + format cases.
- `include/sotnet/tcp_conn.h` — monotonic `conn_id` on `tcp_conn`.
- `src/sotnet/tcp_server.c` — assign `conn_id` at passive-open; wake parked accept at ESTABLISHED.
- `src/sotnet/tcp_data.c` — forensic-capture append in `tcp_data_on_segment`; cumulative rx/tx byte counters.
- `src/sotnet/tcp_close.c` — `trace_emit_close` at the terminal close transitions (`tcp_close_on_finack` LAST_ACK + `tcp_close_on_fin` FIN_WAIT_2).
- `src/lucas/handlers_net.c` — accepted-fd `tcp_conn` wire-up; accept park/wake; `trace_emit_accept`.
- `src/lucas/backends_sotfs.c` — `trace_emit_mirror_drop` at the 5 `is_shadow` gates.
- `src/orch/fault_loop.c` — NBRecv + `sotnet_poll` + TSC-paced `tcp_timer_tick` liveness loop.
- `src/orch/main.c` — `ORCH_OP_QUERY_TRACE_PAYLOAD` handler.
- `include/orch/proto.h` — `ORCH_OP_QUERY_TRACE_PAYLOAD=34` + payload reply struct.
- `src/sotshell/main.c` — `sottrace payload <id>` sub-command + the honey fixtures in `demo_commands[]`.
- `justfile` — a `run-honeypot` recipe with `hostfwd`.
- `src/orch/CMakeLists.txt` — the new fixtures' CPIO entries + `src/sottrace/capture.c` if not auto-globbed.

## v2 / follow-up backlog

inbound→persona deception responder (give the adversary a convincing fake service) · sotFS honey-detection + trace at `backends_sotfs op_read` · multi-port `bind`/`listen` · TCP_CONN_MAX raise + reap + SYN-flood guard · the full 5-site deferred-exit pairing · cross-vspace SHM live-tail · TSC wall-clock correlation · expression filters.

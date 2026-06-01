# N2-T · Inbound Framed/Multiplexed Transport — Design Spec

**Date:** 2026-05-31
**Status:** Approved (brainstorming) → ready for implementation plan
**Branch:** `n2-transport` (off `main` = v0.61.0-sottrace-hardening)
**Part of:** N2 (the inbound honeypot · v1.0 Pillar 1 · network). N2 was decomposed into **N2-T (transport · this spec)** then **N2-R (persona responder · next arc)**.

## Goal

Build the **transport foundation** for an inbound persona responder: a framed, conn-multiplexed byte channel that carries an inbound adversary connection's request bytes to the net-phantom responder process and routes its reply back to the correct connection — proven with a trivial **echo** responder serving **two concurrent connections** without crossing their bytes. No personas/protocols yet (that is N2-R, layered on this proven transport).

## Why this is its own sub-project

N2's combined scope (framed/multiplexed pipe + HTTP multi-turn + SSH persona) is the size of the sottrace-v1 arc. The framed/multiplexed channel is the **foundational, higher-risk** piece (correct demux, no byte-mixing across connections, safe partial-frame handling). Proving it with an echo before layering protocol/persona logic isolates transport bugs from protocol bugs. N2-R is then almost entirely protocol logic on top of a proven transport.

## Regression-safety: a SEPARATE inbound byte-pipe

The existing byte-pipe (`BYTEPIPE_C2P_VADDR=0xA00000000` / `BYTEPIPE_P2C_VADDR=0xB00000000`, `include/sotnet/bytepipe.h`) carries the **shipped outbound** deception (the Tier-2 sendto → phantom → TLS/fake-C2 responder, v0.53–v0.55). Reframing *that* region would regress shipped functionality. N2-T therefore adds a **NEW, separate inbound pipe region pair** at new vaddrs; the outbound pipe is untouched. The inbound region carries framed (length-prefixed, conn-tagged) messages; the outbound region keeps its raw-stream protocol. This makes the framing purely additive — zero outbound regression by construction.

## Architecture

### Existing pieces reused (do NOT rebuild)
- The SPSC ring mechanism: `bytepipe_ring_t` + `bytepipe_push`/`bytepipe_pull`/`bytepipe_producer_init` (`include/sotnet/bytepipe.h`). The producer owns `w` (release-published after the full push); each consumer keeps a private read cursor and drains `[rd, w)`. Cursor-is-truth, so a lost doorbell never loses bytes.
- The doorbell pattern: net-phantom's responder loop is `seL4_Recv(recv_ep)`-driven (`src/net-phantom/main.c`); orch Sends a doorbell after pushing.
- The inbound TCP server + accept (v1): `tcp_passive_open` (`src/sotnet/tcp_server.c:146`), `tcp_server_on_syn/on_ack`, the accepted-conn `conn_id` + `rx_bytes`/`tx_bytes` (`include/sotnet/tcp_conn.h`).
- orch's drain-in-poll-loop idiom: `orch_bytepipe_drain_p2c()` (`src/orch/main.c:301`, called pre-Recv in the main loop) + the v1 NBRecv liveness loop in `orch_fault_loop` (which also pumps `sotnet_poll`).

### New: the inbound pipe region
A second ring pair at NEW fixed vaddrs (above the outbound 0xA/0xB and procd's region; collision-free):
```c
#define BYTEPIPE_IN_C2P_VADDR  0xC00000000UL   /* orch writes (inbound requests), responder reads */
#define BYTEPIPE_IN_P2C_VADDR  0xD00000000UL   /* responder writes (replies), orch reads */
```
Same `bytepipe_ring_t` layout, same region size (4 pages / 16 KiB each). Mapped at BOOTSTRAP the same way the outbound pipe is (RW in the producer's vspace, RO in the consumer's) — follow the existing outbound mapping/delegation code in orch's BOOTSTRAP + net-phantom's spawn args. orch is the `in_c2p` producer + `in_p2c` consumer; net-phantom is the `in_c2p` consumer + `in_p2c` producer (mirror of outbound).

### New: framing (the crux)
The inbound rings carry length-prefixed, conn-tagged frames over the byte stream. A new header (in a new `include/sotnet/bytepipe_frame.h` or alongside bytepipe.h):
```c
typedef struct {
    uint16_t conn_id;     /* the accepted-conn id this frame belongs to */
    uint16_t local_port;  /* the listen port the adversary hit (host order) — for N2-R persona-by-port; N2-T ignores it */
    uint32_t len;         /* payload byte count following this header */
} bytepipe_frame_hdr_t;   /* 8 bytes */
/* wire: [bytepipe_frame_hdr_t][len bytes payload], pushed as one contiguous run */
```
- **Produce a frame:** push the 8-byte header then the `len` payload bytes in a single logical push (so `w` is published only after the whole frame is in the ring → consumers never see a torn frame). Provide `bytepipe_push_frame(ring, conn_id, local_port, data, len)`.
- **Consume frames (safe partial handling):** `bytepipe_pull_frame(ring, &rd, out_hdr, out_buf, max)` — peek: if `(w - rd) < 8` → no complete header yet, return 0 (leave cursor). Read the header (without advancing past it until the whole frame is available); if `(w - rd) < 8 + hdr.len` → frame incomplete, return 0 (leave cursor at the header). Else copy the payload, advance `rd` past `8 + len`, return the frame. **Never advance the read cursor past a partial frame.** (Implementation detail: peek via a non-advancing read of `r->data[(rd+i) % N]`; only commit `rd += 8 + len` once the full frame is confirmed available.)
- One producer per ring + one-frame-at-a-time push ⇒ frames are contiguous and never interleave mid-frame. Multiple conns' frames interleave at frame granularity; the consumer demuxes by `conn_id`.

### New: the conn↔pipe bridge
- **Inbound request → in_c2p** (orch/sotnet): in `tcp_data_on_segment` (`src/sotnet/tcp_data.c`) for an accepted conn on a persona LISTEN port, push a frame `{conn->conn_id, local_port, payload, data_len}` to `in_c2p` and ring net-phantom's doorbell. (Gate on "is this an accepted persona-port conn" — a small predicate: the conn's local port is in the N2 LISTEN set AND it was passively opened. Reuse the v1 forensic-capture call site, which is already at this exact in-order-payload point.)
- **in_p2c reply → tcp_send_data** (orch): in the orch poll loop, drain `in_p2c` frame by frame; for each `{conn_id, reply}`, look up the conn by `conn_id` (a small `tcp_conn_by_id(conn_id)` helper scanning `g_tcp_conns`) and `tcp_send_data(conn, reply, len)`. If no conn matches (closed) → drop the frame. This is the inbound analogue of `orch_bytepipe_drain_p2c`; add a sibling `orch_bytepipe_drain_in_p2c()` called in the same place(s).

### New: LISTEN setup (orch, boot)
At BOOTSTRAP (after the network is up), orch calls `tcp_passive_open` for the N2 persona ports — **:80 and :22** — and records them in an `n2_listen_ports[]` set used by the bridge predicate (§ the bridge). No guest sotbox owns these; the stack accepts inbound SYNs (the v1 server path) and the bridge ferries bytes. (N2-T uses these only to test multiplexing across ports; the `local_port` is carried for N2-R.)

### New: echo responder (net-phantom inbound mode)
A new branch in net-phantom's loop (`src/net-phantom/main.c`): on the inbound doorbell, `bytepipe_pull_frame` from `in_c2p` in a loop; for each frame `{conn_id, local_port, bytes}`, `bytepipe_push_frame` an **echo** `{conn_id, bytes}` to `in_p2c`. Log `[phantom-srv] inbound echo · conn=%u port=%u %u bytes`. This is throwaway — N2-R replaces it with the persona engine. Its sole purpose: prove the multiplexed transport end-to-end.

### Doorbell
Add an inbound doorbell signal. Simplest: reuse net-phantom's existing `recv_ep` with a distinct opcode/MR marking "inbound drain" (vs the existing outbound redirect doorbell), so net-phantom's `seL4_Recv` loop branches to the inbound-echo path. orch Sends this doorbell after each `in_c2p` push. (orch needs the phantom event-EP cap — it already has it for the outbound doorbell; reuse it.) orch drains `in_p2c` by poll (no doorbell needed orch-side, mirroring the outbound p2c drain).

## Data flow (one inbound request, echoed)
```
adversary ─hostfwd→ guest:80  →  tcp_server (accept, conn_id=N)
  → tcp_data_on_segment: push frame{N, 80, "ping"} → in_c2p ; doorbell → net-phantom
  → net-phantom: pull frame{N,80,"ping"} ; push echo frame{N,"ping"} → in_p2c
  → orch poll: drain in_p2c → frame{N,"ping"} → tcp_conn_by_id(N) → tcp_send_data(conn, "ping")
  → adversary receives "ping"
Two concurrent conns (id=N, id=M) interleave frames in the rings; demux by conn_id keeps N's bytes ≠ M's.
```

## Error / edge handling
- **Frame > ring data area (16320 B):** `bytepipe_push_frame` caps payload to fit; N2-T requests are small. (N2-R's personas are also small; large payloads are a v-next concern.)
- **Ring full / producer laps consumer:** the underlying `bytepipe_pull` snap-forward applies; a lapped reader resyncs to the newest window. A snapped reader could land mid-frame → the deframer must resync to a frame boundary. Mitigation for N2-T: keep frames small + drain promptly (orch poll every loop iter; net-phantom on every doorbell) so lapping doesn't happen at N2-T's volume. Document the resync-on-lap limitation as a v-next hardening item (frame a magic/sync marker if needed later).
- **conn_id not found on in_p2c drain:** conn closed before its reply — drop the reply frame.
- **Partial frame:** the deframer leaves the cursor at the header and retries next drain (§ framing).
- **Single net-phantom consumer:** the inbound echo runs on net-phantom's single thread; serialized per doorbell — fine.
- **Live drain (sottrace):** unchanged from v1; default off → boots stay regression-clean.

## Testing / success criteria
1. **Multiplex/demux (the headline):** `just run-honeypot` (hostfwd to :80 + :22) + **two concurrent `ncat` clients**, each sending a DISTINCT payload (e.g. `AAAA…` and `BBBB…`); each client receives back **its own** payload, not the other's. This proves conn_id demux (no byte-mixing).
2. **Cross-port:** one client to :80, one to :22 — both echo correctly (the `local_port` is carried + distinct).
3. **Stack observation (v1, still works):** sottrace shows ACCEPT + CONN_CLOSE + the captured request for each conn.
4. **No outbound regression (critical):** a boot exercising the outbound fake-C2/TLS persona path (the existing demo) still works — the inbound pipe is a separate region, the outbound pipe + responder are untouched.
5. **Clean POWEROFF / 0 panics**, regression-delta vs parent, judged by eyeballing the serial (`LC_ALL=C grep -a`). Host `ncat` (nmap) — use `ncat --send-only -w N`, not `nc -N`.
6. A host unit test for the framing (`bytepipe_push_frame`/`bytepipe_pull_frame`): interleave frames for two conn_ids, assert deframing returns each whole frame with the right conn_id + payload, and that a partial frame yields 0 until complete.

## File map
**Create:**
- `include/sotnet/bytepipe_frame.h` — `bytepipe_frame_hdr_t` + `bytepipe_push_frame`/`bytepipe_pull_frame` (inline, over the existing `bytepipe_ring_t`).
- `src/test/bytepipe_frame_unit/bytepipe_frame_unit.c` — host unit test for framing/deframing/partial/multiplex.

**Modify:**
- `include/sotnet/bytepipe.h` — the inbound region vaddrs (`BYTEPIPE_IN_C2P_VADDR`/`BYTEPIPE_IN_P2C_VADDR`) + region constants if shared.
- `src/root/bytepipe_shm_map.c` / `src/root/main.c` — **root** maps the inbound pipe region pair (mirror `root_map_bytepipe_shm`, same RW/RO direction) + sets `bytepipe2_ready` + passes it to phantom via argv. (The mapping is done by root, NOT orch — same as the outbound pipe.)
- orch BOOTSTRAP (`src/orch/main.c`) — `bytepipe_producer_init` the inbound c2p (orch is its producer); `orch_bytepipe_drain_in_p2c()` + its call sites in the poll loop; `orch_inbound_push` (the in_c2p push + inbound doorbell). LISTEN :80/:22 is in `src/orch/bootstrap.c` after DHCP.
- `src/sotnet/tcp_data.c` — the inbound-request push-to-`in_c2p` at the in-order payload point (alongside the v1 capture call).
- `src/sotnet/tcp.c` / `tcp_conn.h` — a `tcp_conn_by_id(uint16_t)` helper.
- `src/net-phantom/main.c` — map the inbound pipe (its spawn args / vaddrs), the inbound-doorbell branch + the echo responder loop.
- `src/net-phantom/CMakeLists.txt` / orch CMake — link `bytepipe_frame.h` consumers (header-only, likely no change).
- `justfile` — `run-honeypot` already has hostfwd :18080→:80; add a second `hostfwd=tcp::18022-:22` for the :22 multiplex test.

## N2-R (next arc) + v-next backlog
- **N2-R:** replace the echo with the net-phantom inbound **persona** mode — persona by `local_port` (80→HTTP/Nginx multi-turn, 22→SSH banner+version+KEXINIT+disconnect), reuse/extend `persona_template`, + a `PERSONA_SERVED` sottrace event.
- **v-next:** resync-on-lap framing robustness (sync marker); large-payload framing (> ring); true concurrency stress (many conns); unify inbound + outbound pipes if a single framed channel is later wanted.

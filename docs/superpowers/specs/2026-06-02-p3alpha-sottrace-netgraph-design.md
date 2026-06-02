# Arc α · sottrace-Pro finish — capture direction + network graph · Design

**Date:** 2026-06-02
**Branch:** `p3a-sottrace-netgraph` (off `main` = v0.71.0)
**Program:** first of the P1/P3 fidelity-residuals program (α→β→γ→δ→ε→ζ). This arc closes the
Pillar-3 residuals so sottrace-Pro is complete.
**Status:** approved design → ready for implementation plan

---

## Goal

Finish sottrace-Pro: (1) the forensic payload capture records **direction** (client→honeypot
request vs honeypot→client response), so `sottrace payload` shows both halves of a session;
(2) a **network graph** — `tools/sottrace_netgraph.py` renders the captured connections as a
Graphviz process↔peer graph (the C2/comms view complementing the disk-mutation graph),
covering inbound persona connections AND outbound (egress/C2) connections.

## Background (verified)

- `sottrace_capture_append(conn_id, data, len)` (`src/sottrace/capture.c`) appends to one
  per-conn buffer; called ONLY on RX (`src/sotnet/tcp_data.c:153`, inbound payload) — so the
  store today holds only the client→honeypot direction.
- The persona TX reply is sent by `tcp_send_data` (tcp_data.c:53) driven from
  `orch_bytepipe_drain_in_p2c` (`src/orch/main.c:387`, with `trace_emit_persona` at :391) — no
  capture of the response bytes.
- In-ring net events (drained to serial): `SG_EV_INBOUND_ACCEPT` (trace.c:101, 5-tuple),
  `SG_EV_CONN_CLOSE` (:111, byte totals), `SG_EV_PERSONA_SERVED` (port + bytes). `NET_CONNECT/
  SEND/RECV` (outbound/egress) go to the SEPARATE sotguard bus — NOT the trace rings — so the
  egress C2 leg needs a new `trace_emit_net` into the rings (the same lesson as `trace_emit_fs`
  in P3).
- `sotguard_event_t.detail.net = {ip_be, port_be, pad, len}` (96B record; the `pad` already
  holds the listen port for INBOUND_ACCEPT per the P3 review).

## Component 1 — capture direction

- Extend the store: `sottrace_capture_t` gains a second stream — keep `buf`/`len`/`dropped` as
  the **IN** (client→honeypot) stream and add `buf_out`/`len_out`/`dropped_out` for the **OUT**
  (honeypot→client) stream (each `SOTTRACE_CAPTURE_CAP`=4096; 8 slots × 8 KiB = 64 KiB static,
  fine). (Two streams, not interleaved tags — simplest + the host reads each cleanly.)
- `sottrace_capture_append(uint16_t conn_id, int dir, const uint8_t *data, uint32_t len)` —
  `dir` ∈ {`SOTTRACE_DIR_IN`=0, `SOTTRACE_DIR_OUT`=1}; routes to the IN or OUT stream. The RX
  call site (tcp_data.c:153) passes `SOTTRACE_DIR_IN`; ADD an OUT capture at the persona reply
  send (orch/main.c:387, after `tcp_send_data` succeeds: `sottrace_capture_append(fh.conn_id,
  SOTTRACE_DIR_OUT, rbuf, sent)`).
- `sottrace_capture_get` returns the struct (both streams); the orch `ORCH_OP_QUERY_TRACE_PAYLOAD`
  handler + `cmd_sottrace_payload` page out IN then OUT, framed `[payload] IN ...` / `[payload]
  OUT ...` so the operator sees request vs response. (Reuse the existing paging; add a
  direction selector to the request, or emit IN fully then OUT.)

## Component 2 — `trace_emit_net` (egress conns into the rings)

- `void trace_emit_net(int slot, uint32_t pid, uint16_t conn_id, uint16_t type, uint32_t ip_be,
  uint16_t port_be, uint64_t bytes)` in trace.c (type ∈ `SG_EV_NET_CONNECT/SEND/RECV`) — build
  the event into the slot's ring (mirror the other `trace_emit_*`). Declare it.
- Call it from the EGRESS path (a sotbox's outbound `connect`/`send` — find the egress connect
  + tcp_send_data-on-an-egress-conn call sites in handlers_net.c / the egress path) with the
  peer ip/port + conn_id + a fallback slot=-1/pid=0 when no caller (mirroring the P3
  trace_emit_fs NULL-fallback). Add a `sottrace_format_line` case for NET_CONNECT/SEND/RECV
  (`[sottrace] tsc=... pid=... NET CONNECT <ip>:<port> ...`) so they drain.

## Component 3 — `tools/sottrace_netgraph.py` (host → Graphviz)

- stdlib; parse the serial log for the in-ring net events:
  - `INBOUND_ACCEPT from <ip>:<port> -> :<lport>` (conn_id) — an attacker→honeypot edge.
  - `PERSONA <proto> :<port> served <n> bytes` (conn_id) — annotate the inbound conn with the
    persona + response bytes.
  - `NET CONNECT/SEND/RECV <ip>:<port>` (pid, conn_id) — a sotbox→peer (C2) edge.
  - `CONN_CLOSE` (conn_id, byte totals) — finalize edge byte counts.
- Emit `sottrace.netgraph.dot`: peer nodes (`ip:port`, C2/non-RFC1918 highlighted red), the
  honeypot node, process nodes (pid for egress); edges labeled direction + bytes + persona/proto.
  Print `[netgraph] <C> conns, <P> peers, <E> edges`.

## Verification — the gate (controller, regression-delta vs v0.71.0)

`just run-honeypot-pcap` + a host `ncat` to :80/:443 (as in P3) → the serial log:
- `sottrace payload <conn>` shows BOTH `[payload] IN` (the GET request) AND `[payload] OUT`
  (the nginx 200 response). (Direction works.)
- `tools/sottrace_netgraph.py <log>` → `sottrace.netgraph.dot` with the inbound conn edge
  (10.0.2.2 → honeypot:80, persona HTTP, bytes). If an egress conn is present, its C2 edge too.
- Regression green (TLS 0xc02f, honey 0x3c44f3e1, L14b 0xbfc495ff, p2b fork-bomb, churn 250/250,
  the P3 correlate/graph/cert all still pass), root-fault 0, 0 panics.

## Risks (for the 5-critic adversarial review)

1. Capture struct growth (2 streams × 4096 × 8 slots = 64 KiB BSS) — confirm the build/image
   tolerates it; or halve to 2048/stream.
2. The OUT capture site (orch/main.c:387) — `rbuf`/`sent` scope + it fires per segment (the
   reply is segmented); capture the whole reply once or accumulate.
3. `trace_emit_net` egress call sites — does an egress conn have a conn_id (the P3 review found
   `tcp_conn_alloc` memsets conn_id=0 for egress)? If egress conns have conn_id=0, the netgraph
   egress edge can't key on conn_id → key on pid+peer instead, or assign egress conn_ids.
4. The `cmd_sottrace_payload` IN/OUT paging change must not break the existing P3 payload dump.
5. Egress in the gate is flaky (the documented virtio-net RX issue) → the gate's HARD assertion
   is the INBOUND netgraph edge + the IN/OUT payload; egress C2 edge is best-effort.

## Scope (out)
- Crypto-attested cert (the black-box doc cert stands — YAGNI).
- Per-packet timing in the netgraph (the correlate tool covers wire timing).

## Closure
Super-PR → `v0.72.0-sottrace-netgraph` + tag. Memory: `project_sottrace_v0` (direction + netgraph),
`project_v1_0_manifesto` (Pillar 3 → ~90%).

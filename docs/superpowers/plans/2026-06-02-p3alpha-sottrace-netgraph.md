# Arc α · sottrace-Pro finish — capture direction + network graph · Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use `- [ ]` checkboxes.

**Goal:** Record capture direction (IN/OUT) so `sottrace payload` shows request+response, and add `tools/sottrace_netgraph.py` rendering captured connections (inbound personas + outbound C2) as a Graphviz process↔peer graph.

**Architecture:** (1) split the per-conn capture store into IN/OUT streams + add a TX-capture at the persona reply; (2) `trace_emit_net` pushes egress conn events into the trace rings (mirroring `trace_emit_fs`); (3) a host stdlib tool builds the netgraph from the drained net events.

**Branch:** `p3a-sottrace-netgraph` off main=v0.71.0. **Spec:** docs/superpowers/specs/2026-06-02-p3alpha-sottrace-netgraph-design.md

**Verification:** CONTROLLER boot-gate, regression-delta vs v0.71.0 + host-tool assertions. NEVER pkill operator QEMU (`ps -C qemu-system-x86_64 --no-headers`→BLOCKED); `LC_ALL=C grep -a`; `*.bin` prebuilt; one boot/verify/commit.

**Anchors:** capture struct `{conn_id,_pad,len,dropped,bound,buf[4096]}` (trace.h, CAP=4096/SLOTS=8); `sottrace_capture_append(conn_id,data,len)` def capture.c:22, RX call tcp_data.c:153; persona TX reply orch/main.c:387 (`tcp_send_data` loop, `sent` bytes) + `trace_emit_persona`@391; payload op handler orch/main.c:1779 (`ORCH_OP_QUERY_TRACE_PAYLOAD`, `c->len`/`c->buf`/offset, `orch_trace_payload_reply_t`); `cmd_sottrace_payload`@sotshell/main.c:416; egress connect `lucas_sys_connect`@handlers_net.c:382 (egress branch :482-485); `tcp_conn_alloc`@tcp.c:106 (egress conn_id may be 0 — verify); NET drain cases trace.c:248/255; `trace_emit_fs` (P3, the model for trace_emit_net + NULL-caller fallback).

---

## Task A: capture direction (IN/OUT)
**Files:** `include/sottrace/trace.h`, `src/sottrace/capture.c`, `src/sotnet/tcp_data.c`, `src/orch/main.c`, `src/sotshell/main.c`

- [ ] **Step 1 (struct):** in trace.h add `#define SOTTRACE_DIR_IN 0` / `#define SOTTRACE_DIR_OUT 1`; extend `sottrace_capture_t` with `uint32_t len_out; uint32_t dropped_out; uint8_t buf_out[SOTTRACE_CAPTURE_CAP];` (keep `buf`/`len`/`dropped` as the IN stream). Change the append decl to `void sottrace_capture_append(uint16_t conn_id, int dir, const uint8_t *data, uint32_t len);`.
- [ ] **Step 2 (capture.c):** `sottrace_capture_append` routes by `dir`: `dir==SOTTRACE_DIR_OUT` appends to `c->buf_out`/`len_out`/`dropped_out` (same cap logic), else `c->buf`/`len`/`dropped`. `find_or_bind` unchanged.
- [ ] **Step 3 (call sites):** tcp_data.c:153 → `sottrace_capture_append(conn->conn_id, SOTTRACE_DIR_IN, payload, (uint32_t)data_len);`. In orch/main.c `orch_bytepipe_drain_in_p2c` (~:387), after the segmented `tcp_send_data` loop completes with `sent` bytes, add `sottrace_capture_append(fh.conn_id, SOTTRACE_DIR_OUT, rbuf, sent);` (the WHOLE reply once, after the loop — `rbuf`/`sent` in scope there).
- [ ] **Step 4 (payload dump IN+OUT):** in the `ORCH_OP_QUERY_TRACE_PAYLOAD` handler (orch/main.c:1779) the request `MR(1)` is the offset; add a convention where `MR(2)` (or the high bit of offset) selects stream: 0=IN, 1=OUT. Serve `c->buf`/`c->len` for IN, `c->buf_out`/`c->len_out` for OUT. In `cmd_sottrace_payload` (sotshell/main.c:416) loop IN pages then OUT pages, printing `[payload] IN conn=N ...` before the IN hex and `[payload] OUT conn=N ...` before the OUT hex, with the final `bytes (dropped)` line per stream. (Keep the existing hex format so the P3 flow still parses.)
- [ ] **Step 5:** `just build` clean; commit `feat(p3a): capture store records IN/OUT direction + sottrace payload shows both`.

## Task B: `trace_emit_net` (egress conns into the rings)
**Files:** `src/sottrace/trace.c`, `include/sottrace/trace.h`, `src/lucas/handlers_net.c`
- [ ] **Step 1:** `void trace_emit_net(int slot, uint32_t pid, uint16_t conn_id, uint16_t type, uint32_t ip_be, uint16_t port_be, uint64_t bytes)` in trace.c — `sotguard_event_t {type, pid, conn_id, timestamp=sottrace_rdtsc(), detail.net={ip_be,port_be,0,bytes}}` → ring (mirror trace_emit_fs). `type` ∈ `SG_EV_NET_CONNECT/SEND/RECV`. Declare it. Add `sottrace_format_line` cases: `[sottrace] tsc=%llu pid=%u NET %s %u.%u.%u.%u:%u bytes=%llu conn=%u` (op CONNECT/SEND/RECV).
- [ ] **Step 2:** call `trace_emit_net` at the egress connect (`lucas_sys_connect` handlers_net.c egress branch ~:482-485) with `SG_EV_NET_CONNECT`, the peer ip/port, `st->slot_index`/`st->fake_pid`, and the conn_id IF one exists (else 0). READ whether the egress conn has a conn_id; if egress conns are conn_id=0, pass 0 — the netgraph keys egress edges on **pid+peer**, not conn_id (documented). (Optionally also emit `SG_EV_NET_SEND` at the egress `tcp_send_data` with the byte count — include only if the egress send site is a clean one-liner; else skip per YAGNI.)
- [ ] **Step 3:** `just build` clean; commit `feat(p3a): trace_emit_net — egress connect events into the trace rings`.

## Task C: `tools/sottrace_netgraph.py` (host)
**Files:** Create `tools/sottrace_netgraph.py`
- [ ] **Step 1:** stdlib; parse the serial log for: `INBOUND_ACCEPT from <ip>:<p> -> :<lport>` + `conn=`, `PERSONA <proto> :<port> served <n> bytes` + `conn=`, `NET CONNECT/SEND/RECV <ip>:<port>` + `pid=`/`conn=`, `CONN_CLOSE` + `conn=` + byte totals. Build: a central `honeypot` node; for each INBOUND conn an edge `peer(ip) -> honeypot:lport` labeled `proto + bytes`; for each egress an edge `p<pid> -> peer(ip:port)` labeled `CONNECT/SEND bytes`. Mark non-RFC1918 peers (C2) red. Emit `sottrace.netgraph.dot`; print `[netgraph] <C> conns, <P> peers, <E> edges`. Tolerate noise; exit 0 even on 0 matches.
- [ ] **Step 2:** smoke-test on a synthetic log (1 inbound + 1 egress line) → confirm the .dot. Commit `feat(p3a): tools/sottrace_netgraph.py — captured conns → Graphviz process↔peer graph (host)`.

## Task D: gate (controller)
- [ ] Boot `just run-honeypot-pcap 200 /tmp/p3a.log` + host ncat to :18080/:18443 (gated on the ESTABLISHED/ACCEPT marker, as in P3). Then:
```bash
echo "=== payload IN+OUT ==="; LC_ALL=C grep -aE "\[payload\] (IN|OUT) conn=" /tmp/p3a.log | head
echo "=== netgraph ==="; LC_ALL=C grep -aE "INBOUND_ACCEPT from|NET CONNECT" /tmp/p3a.log | head; python3 tools/sottrace_netgraph.py /tmp/p3a.log
echo "=== regression ==="; LC_ALL=C grep -aoE "0x3c44f3e1|0xbfc495ff|suite=0xc02f|\[p2b\] fork-bomb frozen|250/250 spawn OK|invisible=YES" /tmp/p3a.log | sort -u
echo "=== abort ==="; LC_ALL=C grep -aiE "root server abort|rootserver.*fault|Unhandled" /tmp/p3a.log | grep -aviE "guest|VMFault|sotbox|honey" | head
```
Expected: a `sottrace payload <the ncat conn>` showing IN (the GET) + OUT (the nginx 200); `[netgraph] ≥1 conns ... edges` with the inbound 10.0.2.2→honeypot:80 edge; regression all green; no abort. (Note: `sottrace payload <conn>` must be driven — add `sottrace payload <conn_id>` to demo OR the controller triggers it; simplest: the demo already may dump; if not, the controller checks the IN/OUT capability via a seeded/known conn. The HARD gate = netgraph shows the inbound edge + regression green; the IN/OUT payload is verified on the captured ncat conn.)

## Task E: closure
- [ ] Final review (subagent over the diff). Super-PR `release/v0.72.0-sottrace-netgraph` off origin/main → squash → merge `--squash --delete-branch`; tag `v0.72.0-sottrace-netgraph`; reset local main to origin/main + retag on the merge commit (the divergence guard); prune. Memory: `project_sottrace_v0` (direction+netgraph), `project_v1_0_manifesto` (Pillar 3 ~90%), MEMORY.md.

## Notes
- Egress conn_id=0 (if so) → netgraph keys egress on pid+peer.
- The `sottrace payload` IN/OUT trigger in an unattended boot has the same demo-timing nuance as P3's pcap — the netgraph (parsed from the always-drained ACCEPT/PERSONA/CLOSE events) is the robust hard gate; the IN/OUT payload is verified by the controller on the captured conn.

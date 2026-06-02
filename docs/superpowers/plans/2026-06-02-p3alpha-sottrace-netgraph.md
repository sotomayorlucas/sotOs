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
- [ ] **Step 3 (call sites — incl. the 4 unit-test callers, else a silent build break):** (a) tcp_data.c:153 → `sottrace_capture_append(conn->conn_id, SOTTRACE_DIR_IN, payload, (uint32_t)data_len);`. (b) `src/test/sottrace_capture_unit/sottrace_capture_unit.c` — the 4 existing 3-arg callers (lines 7,8,14,20) → add `SOTTRACE_DIR_IN` (this dir is NOT in `just build`, so the arity break is SILENT — must update by hand). (c) orch/main.c `orch_bytepipe_drain_in_p2c` (~:387): add `sottrace_capture_append(fh.conn_id, SOTTRACE_DIR_OUT, rbuf, (uint32_t)sent);` inside/after the frame send — it fires **per in_p2c frame and ACCUMULATES into the OUT stream** (a multi-frame TLS reply is chunked; the append accumulates — do NOT claim "once"). NOTE: the OUT stream is WIRE bytes — plaintext for :80, BearSSL ciphertext for :443; the gate drives the IN/OUT assertion against the :80 conn only.
- [ ] **Step 4 (payload dump IN+OUT — offset-high-bit selector, NO MR length change):** the payload Call sends MessageInfo length=2 (sotshell/main.c:422, only MR0=conn_id + MR1=offset transfer) — reading MR(2) is a STALE register. Instead encode the stream in MR(1)'s high bit: cap=4096 so bit31 of offset is always free. `cmd_sottrace_payload` (sotshell/main.c:416): loop IN with `offset` (bit31=0), then loop OUT with `offset | 0x80000000`; print `[payload] IN conn=N ...`/`[payload] OUT conn=N ...` headers + per-stream `bytes (dropped)`. Handler (orch/main.c:1779): `uint32_t raw=GetMR(1); int dir=(raw>>31)&1; uint32_t offset=raw & 0x7fffffff;` then serve `c->buf`/`c->len` (IN) or `c->buf_out`/`c->len_out` (OUT). Keep length=2. (No machine consumer parses the payload hex — the P3 correlate/graph key on the ACCEPT/`conn=`/`G ` lines, NOT payload — so the IN/OUT framing breaks nothing; update the tools/ README sample line to the framed form for honesty.)
- [ ] **Step 5:** `just build` clean. ALSO host-compile+run the unit test to exercise the new arity + OUT stream: `cc -I include src/sottrace/capture.c src/test/sottrace_capture_unit/sottrace_capture_unit.c -o /tmp/scu && /tmp/scu` — add an assertion that `append(c, DIR_OUT, x, n)` then `get(c)->len_out == n` and `->len` (IN) is unaffected. Commit `feat(p3a): capture store records IN/OUT direction + sottrace payload shows both`.

## Task B: `trace_emit_net` (egress conns into the rings)
**Files:** `src/sottrace/trace.c`, `include/sottrace/trace.h`, `src/lucas/handlers_net.c`
- [ ] **Step 1:** `void trace_emit_net(int slot, uint32_t pid, uint16_t conn_id, uint16_t type, uint32_t ip_be, uint16_t port_be, uint64_t bytes)` in trace.c — `sotguard_event_t {type, pid, conn_id, timestamp=sottrace_rdtsc(), detail.net={ip_be,port_be,0,bytes}}` → ring (mirror trace_emit_fs). `type` ∈ `SG_EV_NET_CONNECT/SEND/RECV`. Declare it. Add a `sottrace_format_line` case that decomposes ip_be **LSB-first** + bswaps port_be EXACTLY as the ACCEPT case (trace.c:249-253) so the IP/port render correctly: `[sottrace] tsc=%llu pid=%u NET %s %u.%u.%u.%u:%u bytes=%llu conn=%u`.
- [ ] **Step 2:** call `trace_emit_net(st->slot_index, (uint32_t)st->fake_pid, conn_id_or_0, SG_EV_NET_CONNECT, ip_be, port_be, 0)` at the egress connect (`lucas_sys_connect` handlers_net.c egress branch ~:482-485). **Read the peer from the LOCAL `sa` struct (sa.addr_be / sa.port_be — network order, decoded at ~:467-472), NOT `st->fds[fd].connect_peer_ip_be`** (that fd-cache is written LATER ~:498, still 0 at the egress branch). `st` is always valid here → unconditional `st->slot_index`/`st->fake_pid` (no NULL-fallback — that only matters for no-`st` sites like tcp_close, which this task doesn't touch). Egress conns are conn_id=0 (verify tcp_conn_alloc) → pass 0; the netgraph keys egress on **pid+peer**, not conn_id. **SKIP the per-write `SG_EV_NET_SEND/RECV` emit** (YAGNI — under the always-ON live drain each would be one serial line per write()/read() = flood). Only `NET_CONNECT` (one per connect()) is mandatory.
- [ ] **Step 3:** `just build` clean; commit `feat(p3a): trace_emit_net — egress connect events into the trace rings`.

## Task C: `tools/sottrace_netgraph.py` (host)
**Files:** Create `tools/sottrace_netgraph.py`
- [ ] **Step 1:** stdlib; parse the REAL drained serial strings (NOT the enum names — mirror `tools/sottrace_correlate.py:119-124`):
  - inbound: `r"\bconn=(\d+)\s+ACCEPT\s+from\s+(\d+\.\d+\.\d+\.\d+):(\d+)\s+->\s+:(\d+)"` (trace.c:250).
  - persona: `r"\bconn=(\d+)\s+PERSONA\s+(\w+)\s+:(\d+)\s+served\s+(\d+)\s+bytes"` (trace.c:277).
  - close: `r"\bconn=(\d+)\s+CLOSE\s+rx=(\d+)\s+tx=(\d+)"` (trace.c:256).
  - egress: the EXACT `trace_emit_net` NET string from Task B Step 1 (e.g. `r"pid=(\d+)\s+NET\s+(CONNECT|SEND|RECV)\s+(\d+\.\d+\.\d+\.\d+):(\d+)"` — match whatever Task B emits).
  Build: a central `honeypot` node; for each ACCEPT conn an edge `peer(ip) -> honeypot:lport` labeled `proto + bytes` (bytes from the matching CLOSE/PERSONA); for each egress NET an edge `p<pid> -> peer(ip:port)` labeled `CONNECT bytes`. Mark **non-RFC1918** peers (NOT 10/8, 172.16/12, 192.168/16) red (C2). Emit `sottrace.netgraph.dot`; print `[netgraph] <C> conns, <P> peers, <E> edges`. Tolerate noise; exit 0 on 0 matches.
- [ ] **Step 2:** smoke-test on a SYNTHETIC log that exercises both branches deterministically (the live gate's only inbound peer is 10.0.2.2/RFC1918 + egress is flaky): feed one `... conn=9 ACCEPT from 10.0.2.2:5555 -> :80`, one persona+close for it, AND one fabricated `... pid=7 NET CONNECT 203.0.113.5:443 ...` → ASSERT the .dot has the inbound edge, the public peer `203.0.113.5` is RED, and the RFC1918 peer is NOT red, and the parsed ip:port round-trips the input. Commit `feat(p3a): tools/sottrace_netgraph.py — captured conns → Graphviz process↔peer graph (host)`.

## Task D: gate (controller)
- [ ] Boot `just run-honeypot-pcap 200 /tmp/p3a.log` + host ncat to :18080/:18443 (gated on the ACCEPT marker, as in P3). Then:
```bash
echo "=== netgraph (HARD gate) ==="; LC_ALL=C grep -aE "ACCEPT from|NET CONNECT" /tmp/p3a.log | head; python3 tools/sottrace_netgraph.py /tmp/p3a.log
echo "=== payload IN/OUT (best-effort — needs a sottrace payload <conn> trigger) ==="; LC_ALL=C grep -aE "\[payload\] (IN|OUT) conn=" /tmp/p3a.log | head
echo "=== regression ==="; LC_ALL=C grep -aoE "0x3c44f3e1|0xbfc495ff|suite=0xc02f|\[p2b\] fork-bomb frozen|250/250 spawn OK|invisible=YES" /tmp/p3a.log | sort -u
echo "=== abort ==="; LC_ALL=C grep -aiE "root server abort|rootserver.*fault|Unhandled" /tmp/p3a.log | grep -aviE "guest|VMFault|sotbox|honey" | head
```
**HARD gate (binary pass/fail):** `[netgraph] ≥1 conns` with the inbound `10.0.2.2 → honeypot:80` edge (parsed from the always-drained ACCEPT/PERSONA/CLOSE) + regression all green (TLS 0xc02f, honey 0x3c44f3e1, L14b 0xbfc495ff, p2b, churn 250/250, P3 invisible=YES) + no abort. **Best-effort (NON-gating):** the IN/OUT payload — `sottrace payload <conn>` is NOT auto-run in the unattended boot (no stdin harness, conn_id order-dependent), so the IN/OUT split is verified by the Task-A unit test (Step 5) + the synthetic netgraph assert (Task C Step 2); a live IN/OUT dump is opportunistic only. (To make it live-gateable later: add a `sottrace payload-last` verb driven on the LRU `bound` order — deferred, not required for α.)

## Task E: closure
- [ ] Final review (subagent over the diff). Super-PR `release/v0.72.0-sottrace-netgraph` off origin/main → squash → merge `--squash --delete-branch`; tag `v0.72.0-sottrace-netgraph`; reset local main to origin/main + retag on the merge commit (the divergence guard); prune. Memory: `project_sottrace_v0` (direction+netgraph), `project_v1_0_manifesto` (Pillar 3 ~90%), MEMORY.md.

## Notes
- Egress conn_id=0 (if so) → netgraph keys egress on pid+peer (verify tcp_conn_alloc).
- The live drain is already **ON at boot** (g_trace_live=1 set in orch/main.c:648, P3) — so ACCEPT/PERSONA/CLOSE/NET stream to serial immediately; the netgraph parses that always-on stream → robust hard gate. (The "default-OFF" framing elsewhere is stale.)
- `trace_emit_net` at the connect site uses `st->slot_index`/`fake_pid` unconditionally (st always valid); the `-1/pid=0` NULL-fallback (from trace_emit_fs's caller-side pattern) is NOT needed here.
- The `[payload]` hex has no machine consumer (P3 keys on ACCEPT/`conn=`/`G ` lines) — the IN/OUT framing breaks nothing; update the tools/ README sample to the framed form.

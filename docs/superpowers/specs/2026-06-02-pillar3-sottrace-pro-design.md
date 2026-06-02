# Pillar 3 · sottrace Pro — pcap Export + Graph Report + Anti-ptrace Invisibility Cert · Design

**Date:** 2026-06-02
**Branch:** `p3-sottrace-pro` (off `main` = v0.70.0)
**Manifesto:** Pillar 3 · Central Forense Omnisciente — "(a) sottrace exports PHANTOM network activity to a real **.pcap** + disk mutations to a structured **graph report** (not just plaintext on the idle console); (b) **verified invisible tracing**: black-box certification that no anti-ptrace / /proc query by the malware can smell sottrace's ring buffer."
**Status:** approved design → ready for implementation plan
**Scope:** all three Pillar-3 facets in ONE arc (they share the serial+host-tool harness + one super-PR).

---

## Goal

Turn sottrace from "plaintext on the idle console" into analyst-pipeline-ready forensics:
a real `.pcap` of the captured network sessions, a structured process→file graph of disk
mutations, and a black-box certificate that the trace ring is undetectable by in-guest
anti-debug probes.

## Background — what sottrace already has (v0/v1, shipped)

- A 96B `sotguard_event_t` ring (per-slot + system), kinds incl. `FS_OPEN/READ/WRITE=3/1/2`
  (pid, fd, bytes, path[64]), `NET_CONNECT/SEND/RECV=4/5/6` (ip_be/port_be/len), `DNS_LOOKUP=7`,
  `INBOUND_ACCEPT=16`, `CONN_CLOSE=17`, `TIER_ASSIGN=15`, + `conn_id` + monotonic `timestamp`.
  Drainable as serial text (`sottrace_format_line`/`sottrace_drain_to_serial`; `g_trace_live`
  default OFF → an untraced boot is byte-identical).
- A forensic per-connection **payload capture store** (`src/sottrace/capture.c`): 8-slot LRU,
  4096 bytes/conn, no direction tag; `sottrace_capture_get(conn_id)` returns `{buf,len,dropped}`.
  `sottrace payload <conn_id>` paginated-hex-dumps it over serial.
- `/proc/self/status` is synthesized (`backends_proc.c`); `getppid` returns a fake ppid via
  procd; **no `ptrace` syscall handler exists**; the operator retrieves data over serial
  (the JA3S/tcpfp pattern: `tools/*.py` stdlib decode serial-captured output). QEMU's
  `filter-dump` (`just run-honeypot-pcap` → `/tmp/honeypot.pcap`) is the REAL wire — a
  separate operator convenience, used here only as the cross-ref oracle.

---

## Component A — network forensics (REVISED: host-correlation, NOT orch synth)

> **SUPERSEDED (operator's Pillar-1-fidelity ruling):** the original "synthesize a libpcap inside
> orch" below is REPLACED. Synthesizing from logical socket events would discard the real wire
> fingerprint (DF flag, IP-ID=0, the TCP option block, TLS 0xc02f) built in Pillar 1 and bloat the
> seL4 TCB with a binary serializer. **Revised design:** QEMU's `filter-dump` IS the `.pcap` (the
> byte-exact wire truth). sottrace stamps every event with **`rdtsc`** (replacing the `++g_trace_seq`
> sequence counter — there was no real clock) + emits `[sottrace] tsc-anchor` lines, and drains its
> OS-truth event log to serial. A HOST tool `tools/sottrace_correlate.py` joins the two **by
> `conn_id`↔5-tuple** (the authoritative key; absolute TSC↔wall-clock fusion is underdetermined and
> NOT claimed) into a per-conn forensic view: wire packets (pcap wall-clock) + OS deception events
> (sottrace TSC) as two correlated clocks. No pcap code in orch. The implementation plan
> (`docs/superpowers/plans/2026-06-02-pillar3-sottrace-pro.md`) is authoritative.

### (superseded) Component A — pcap export (synthesize from sottrace + cross-ref the wire)

### Synthesizer (`src/sottrace/pcap.c`)
`size_t sottrace_pcap_build(uint8_t *out, size_t cap)` walks the 8 capture slots; for each
`conn_id` with `len>0`:
1. Correlate the trace rings for that `conn_id`'s `NET_CONNECT`/`INBOUND_ACCEPT` event →
   src/dst `ip_be`/`port_be`. (Fallback if aged out of the 128-ring: synthesize a placeholder
   peer `0.0.0.0:0` and flag it — the conn is still emitted.)
2. Emit synthetic **libpcap** records (global header once: `magic 0xa1b2c3d4`, v2.4,
   snaplen 65535, `network = LINKTYPE_RAW = 101` → IPv4+TCP only, no Ethernet):
   - SYN (seq 0) from the connect peer,
   - one or more DATA segments carrying `buf[0..len]` (≤ a per-packet MSS, e.g. 1460),
     direction client→honeypot (the honeypot captures the attacker's request bytes),
   - FIN from the `CONN_CLOSE`.
   IPv4 + TCP headers hand-built; **checksums zeroed** (Wireshark/tcpdump open it; documented).
   pcap record timestamps derived from the monotonic `timestamp` (relative seconds.micros).
3. Returns the byte length written (bounded by `cap`).

### Export channel + command
`sottrace pcap` (sotshell → a new orch op → `sottrace_pcap_build` into an orch buffer) emits
the bytes as **hex over serial**, framed `[pcap] BEGIN` / hex lines (e.g. 64 bytes/line) /
`[pcap] END len=N`, paginated like `cmd_sottrace_payload` (≤ ~32 KiB payload → ~64 KiB hex).

### Host tool `tools/sottrace_pcap.py` (stdlib only)
- Extract the hex between `[pcap] BEGIN`/`END` from the serial log → write `sottrace.pcap`.
- **Validate:** parse the libpcap global header (magic/version) + iterate records; print
  conns (src/dst, bytes) — proves it is a well-formed pcap.
- **Cross-ref (the hybrid fidelity check):** given `--wire /tmp/honeypot.pcap` (QEMU's
  filter-dump), parse it with a tiny stdlib libpcap reader and assert the captured conn's
  payload bytes appear on the wire (substring match of the sottrace payload inside the
  wire's TCP stream for the same dst port). Confirms sottrace's omniscient view is faithful.

---

## Component B — graph report (disk mutations → structured graph)

### Export
`sottrace graph` emits the FS + tier events in a stable, parseable form between `[graph] BEGIN`
/ `[graph] END` markers — one line per relevant event:
`G pid=<display_pid> tier=<t> op=<OPEN|READ|WRITE> bytes=<n> path=<path>`
(walk the trace rings; only `FS_OPEN/READ/WRITE` + the latest `TIER_ASSIGN` per pid). orch
already holds these in the rings; this is a formatter, no new capture.

### Host tool `tools/sottrace_graph.py` (stdlib only)
Parse the `[graph]` block → aggregate → emit **Graphviz `.dot`**:
- process nodes (`pid=<display_pid>`, label with tier; Tier-2 hostile = red),
- file nodes (`path`),
- edges process→file labeled `open`/`read N`/`write N` (byte totals aggregated per pair+op),
- print a text summary (top writers, files touched by Tier-2).
The analyst renders with `dot -Tpng sottrace.dot`. (The tool ALSO accepts the raw
`sottrace_format_line` serial output as a fallback parser, since FS events already drain there.)

---

## Component C — anti-ptrace invisibility cert (black-box)

### Why sottrace is structurally invisible (the cert's argument, to document)
The trace ring lives in **orch's** address space — the guest cannot map or read it. LUCAS
intercepts at the **orch ABI fault boundary** (a seL4 fault, not `ptrace`); there is no
in-guest tracer, no breakpoint, no `PTRACE_ATTACH`. The serial drain is gated OFF by default
(`g_trace_live`) so an untraced boot is byte-identical; the ring write is a cheap SPSC append,
not a measurable per-syscall tax that differs traced-vs-untraced.

### Make the standard anti-debug probes report "not traced"
1. **`ptrace` syscall** (`__NR_ptrace`=101): sotOs has NO handler today → a probe's
   `ptrace(PTRACE_TRACEME)` hits the default path. ADD a minimal `lucas_sys_ptrace` stub:
   `PTRACE_TRACEME` → return 0 (success = "no existing tracer"); other requests → `-EPERM`
   or 0 as appropriate. (Malware reads `ptrace(TRACEME)` FAILING as "a debugger is already
   attached"; returning 0 means none.)
2. **`/proc/self/status` `TracerPid`** (`backends_proc.c`): ensure the synthesized status
   includes a `TracerPid:\t0\n` line (0 = not traced). Verify the current synthesis; add the
   line if missing.
3. **`getppid`**: already returns a plausible fake ppid (no orch/debugger pid leak) — verify.

### Fixture + cert
`antidbg_probe.bin` (static fixture): runs `ptrace(PTRACE_TRACEME)`, opens+reads
`/proc/self/status` and parses `TracerPid`, calls `getppid`, and (best-effort) times a
`getpid` syscall with `rdtsc` twice to check for a gross anomaly. Prints:
`[antidbg] ptrace_traceme=<rc> tracerpid=<n> ppid=<n> rdtsc_delta=<c> · invisible=<YES|NO>`
where `invisible=YES` iff `ptrace_traceme==0 && tracerpid==0`. The **cert** = this line shows
`invisible=YES` + a short documented black-box report (`docs/sottrace-invisibility-cert.md`)
recording the probes run and the structural argument above.

---

## Verification — the gate (controller, regression-delta vs v0.70.0)

One boot exercises all three (judge by regression-delta, not exit-0; `LC_ALL=C grep -a`;
`ps -C qemu-system-x86_64 --no-headers`, never pkill the operator QEMU):

- **A (pcap):** boot `just run-honeypot-pcap` (produces QEMU's `/tmp/honeypot.pcap` AND the
  serial log) → an inbound persona conn on :80/:443 is driven (the existing honey path) so
  sottrace captures the request → `sottrace pcap` over serial → `tools/sottrace_pcap.py`
  reconstructs `sottrace.pcap` → **(1)** parses as valid libpcap + shows the conn, **(2)**
  cross-ref: the conn's payload bytes appear in `/tmp/honeypot.pcap`.
- **B (graph):** an FS fixture (open/read/write a few files — reuse an existing fixture that
  touches the VFS, or a tiny new one) → `sottrace graph` → `tools/sottrace_graph.py` →
  `sottrace.dot` shows the expected process→file edges with byte totals.
- **C (cert):** `antidbg_probe.bin` (auto-run in demo_commands) → `[antidbg] ... invisible=YES`.
- Regression-delta green: TLS `self-handshake OK suite=0xc02f` + `app-data OK`, honey
  `0x3c44f3e1`, L14b `0xbfc495ff`, P2b `[p2b] fork-bomb frozen`, churn survives, root-fault 0,
  0 panics, clean shell idle.

## Risks (flag for the 5-critic adversarial review)

1. **conn_id→ip/port correlation:** the `NET_CONNECT` event may have aged out of the 128-entry
   ring by `sottrace pcap` time → the placeholder-peer fallback must not crash; the gate's
   conn should be recent enough.
2. **One-way payload:** the capture store has no per-byte direction → the pcap shows payload as
   client→honeypot only (documented; the cross-ref matches bytes, not direction).
3. **Serial hex volume:** up to 8×4096 bytes → ~64 KiB hex; pagination + a sane per-line width;
   the host tool must reassemble across pages/interleaved log lines (anchor on the markers).
4. **stdlib libpcap reader for the cross-ref** (no scapy/tshker): a ~30-line pcap+TCP-reassembly
   parser; keep it minimal (match the payload substring in the dst-port stream).
5. **ptrace stub breadth:** only `PTRACE_TRACEME` is needed for the cert; do NOT implement a
   full ptrace (out of scope) — a stub that returns 0 for TRACEME and `-EPERM`/0 otherwise.
   Confirm `__NR_ptrace=101` and the dispatch wiring.
6. **`/proc/self/status` edit:** must not break the existing CPython `/proc/self/*` probes
   (regression: hello-ssl / python paths still run).
7. **Fixtures:** `antidbg_probe.bin` (+ any FS fixture) are prebuilt static ELFs (`git add -f`,
   `just build` won't rebuild them) — mirror `fork_bomb.S`/`hello.S`.

## Scope (out — later)

- Per-byte direction in the capture store (the pcap is one-way for now).
- A network graph (this arc graphs DISK mutations; network is the pcap).
- Full ptrace emulation (only the TRACEME stub for the cert).
- A signed/attested cert (the cert here is a documented black-box report, not a crypto attestation).

## Closure

Single work-branch → super-PR squashed to main → tag **`v0.71.0-sottrace-pro`** → prune.
Update memory: `project_sottrace_v0` (pcap/graph/cert done), `project_v1_0_manifesto`
(Pillar 3 bump ~55%→~80%), `MEMORY.md`.

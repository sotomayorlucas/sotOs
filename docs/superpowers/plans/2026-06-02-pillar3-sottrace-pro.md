# Pillar 3 · sottrace Pro — Implementation Plan (REVISED: host-correlation, no orch pcap synth)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make sottrace analyst-pipeline-ready: the REAL wire (`.pcap`) stays QEMU's byte-exact `filter-dump` (preserving the Pillar-1 TCP/TLS fingerprint), sottrace emits a TSC-stamped OS-truth event log, and a HOST tool correlates the two (by conn_id↔5-tuple + a TSC↔wall-clock anchor) into a unified forensic timeline — plus a process→file disk-mutation graph and a black-box anti-ptrace invisibility cert.

**Architecture:** NO pcap synthesizer in orch (that would discard the Pillar-1 wire fidelity + bloat the TCB). Instead: (Net) QEMU filter-dump = the pcap; sottrace drains a TSC-stamped event log over serial; `tools/sottrace_correlate.py` joins them on the host. (Disk) a new `trace_emit_fs` (in-orch, in the LUCAS FS handler) pushes FS mutations into the SPSC trace ring with the resolved path + TSC → `tools/sottrace_graph.py` → Graphviz. (Cert) `ptrace(TRACEME)→0` + a full `/proc/self/status` backend with `TracerPid: 0` + an `antidbg_probe` fixture.

**Tech Stack:** C (orch/sottrace/lucas), `rdtsc`, python3 stdlib host tools, hand-written `.S`/freestanding-C fixtures.

**Branch:** `p3-sottrace-pro` off `main` = v0.70.0 (`097d570`).

**Spec:** `docs/superpowers/specs/2026-06-02-pillar3-sottrace-pro-design.md` (NOTE: the spec's Component-A pcap-synth is SUPERSEDED by this host-correlation design per the operator's Pillar-1-fidelity argument; the spec will be amended in Task 0).

**Verification model:** bare-metal seL4 — the only host unit test (`src/test/sottrace_unit`) is not wired to a boot gate (Task A1 relaxes its strict-`>` timestamp asserts to `>=` for rdtsc ties). "Tests" = CONTROLLER boot-gates judged by **regression-delta vs v0.70.0** + the host tools' assertions. Implementer subagents edit + `just build` + commit; the controller runs every boot. CAVEATS: NEVER `pkill` the operator QEMU (`ps -C qemu-system-x86_64 --no-headers` → BLOCKED); judge by regression-delta; `LC_ALL=C grep -a`; ONE call per boot/verify/commit; `*.bin` fixtures prebuilt + `git add -f`; host python3 **stdlib only**.

**Verified anchors:**
- timestamp TODAY = `ev.timestamp = ++g_trace_seq;` (a monotonic SEQUENCE counter, trace.c:35/49/.../141) — NOT wall-clock, NOT TSC. `sottrace_format_line` prints `seq=%llu` (trace.c:185+). `rdtsc` is available + used (bootstrap.c:343 `asm volatile("rdtsc":"=A"(ts))`).
- the trace rings: `g_trace_rings[SOTTRACE_NRINGS]`, `sotguard_event_t entries[SOTTRACE_RING_N=128]`, newest-first walk idiom ~trace.c:158-164; drain at trace.c:265 (`sottrace_drain_to_serial`). `g_trace_live` gates the live drain (default OFF). Emitters `trace_emit_*` are orch-thread / mid-fault-safe (trace.h:56).
- FS events: `SG_EV_FS_OPEN/READ/WRITE` go to the SEPARATE sotguard bus via `sotguard_emit` (sentinel.c:95), NOT the trace rings, and `detail.fs.path` is zeroed there → the graph needs a NEW `trace_emit_fs` into the trace rings. FS syscalls are handled in-orch by `src/lucas/handlers_fs.c` (LUCAS), which has the resolved path + pid + bytes + tier.
- ptrace: NO handler; sysno 101 not in `safe_noop[]` (dispatch.c:250) → default `sys_enosys`=-ENOSYS today (dispatch.c:416). `LX_SYS_*` are raw Linux x86_64 numbers (getppid=110). `__NR_ptrace`=101.
- `/proc/self/status`: `op_open` (backends_proc.c:60-159) does NOT handle `/self/status` → falls to `return -2` (-ENOENT); op_read guard rejects kinds != 1/4 (:175); :193 is op_stat. There is NO status body today — Task C must implement it.
- ORCH opcodes: `ORCH_OP_PHANTOM_INBOUND=35` is TAKEN (proto.h:358); `ORCH_OP_QUERY_TRACE_PAYLOAD=34`. Lowest free = **36, 37**. (Only Component B needs an op; Net needs NONE.)
- gate boot: `just run-honeypot-pcap` (hostfwd :80/:22/:443 + `filter-dump`→`/tmp/honeypot.pcap` = LINKTYPE_ETHERNET, no pkill). host tool pattern: `tools/ja3s.py` (stdlib). fixture build: `src/test/fork_bomb/fork_bomb.S` + `Makefile.fixture` + `CMakeLists.txt` + `src/test/CMakeLists.txt` `add_subdirectory` + `ORCH_CHILD_BINS`/`MakeCPIO` in `src/orch/CMakeLists.txt`.

---

## File Structure
- **Modify `src/sottrace/trace.c`** — `rdtsc()` stamp (replace `++g_trace_seq`); keep a `seq` for strict order; `trace_emit_fs(slot, pid, op, bytes, path)`; `sottrace_emit_tsc_anchor()`; `sottrace_graph_build()` formatter; print TSC in `sottrace_format_line`.
- **Modify `include/sottrace/trace.h`** — decls for the above.
- **Modify `src/lucas/handlers_fs.c`** — call `trace_emit_fs` at the open/read/write + mirror-drop decision points.
- **Modify `src/orch/main.c` / `src/sotshell/main.c`** — emit the TSC anchor at boot + on shell idle/close; `sottrace graph` command + `ORCH_OP_QUERY_TRACE_GRAPH=36`; ensure `sottrace on` (live drain) is enabled in the gate path.
- **Modify `include/orch/proto.h`** — `ORCH_OP_QUERY_TRACE_GRAPH 36`.
- **Modify `src/lucas/handlers_proc.c`+`dispatch.c`+`include/lucas/syscalls.h`** — `lucas_sys_ptrace` (TRACEME→0).
- **Modify `src/lucas/backends_proc.c`** — implement `/proc/self/status` (op_open kind + body w/ `TracerPid: 0` + op_read + op_fstat).
- **Create `tools/sottrace_correlate.py`, `tools/sottrace_graph.py`** — host (stdlib).
- **Create `src/test/antidbg_probe/`** (`.S`/`.c` + `.bin` + CMakeLists) + `docs/sottrace-invisibility-cert.md`.
- **Amend `docs/superpowers/specs/2026-06-02-pillar3-sottrace-pro-design.md`** — supersede Component-A pcap-synth with host-correlation (Task 0).

---

## Task 0: amend the spec (record the pivot)
- [ ] Edit the spec Component-A section: replace "synthesize a libpcap in orch" with "QEMU filter-dump IS the pcap (Pillar-1 fidelity preserved); sottrace emits a TSC-stamped OS-event log; `tools/sottrace_correlate.py` joins them on the host by conn_id↔5-tuple + a TSC↔wall-clock anchor." Note the rationale (no orch serializer; preserve DF/IP-ID/TCP-options/0xc02f). Commit `docs(p3): amend spec — host-correlation supersedes orch pcap-synth`.

## Task A1: rdtsc clock + TSC anchor (sottrace)
**Files:** `src/sottrace/trace.c`, `include/sottrace/trace.h`
- [ ] **Step 1: a `static inline uint64_t sottrace_rdtsc(void)`** in trace.c: `uint32_t lo,hi; asm volatile("rdtsc":"=a"(lo),"=d"(hi)); return ((uint64_t)hi<<32)|lo;` (the `=A` form bootstrap.c uses is 32-bit-EAX:EDX; use the explicit `=a`/`=d` 64-bit form). Keep `static uint64_t g_trace_seq;`.
- [ ] **Step 2:** replace every `ev.timestamp = ++g_trace_seq;` (12 sites, trace.c:35-141) with `ev.timestamp = sottrace_rdtsc();` (TSC cycles). TSC is monotonic so `sottrace_recent`'s `>`-sort (trace.c:169-175) still holds for DISPLAY, but adjacent tight-loop emits can land in the SAME tick (ties). **Two follow-on fixes:** (a) the existing host unit test `src/test/sottrace_unit/sottrace_unit.c:36` asserts strict `>` on timestamps → relax those asserts to `>=` (ties are legal under rdtsc); (b) the `sottrace recent` printer in `src/sotshell/main.c:466-511` prints `seq=%llu` → relabel to `tsc=%llu` (it now carries the raw TSC, consistent with the live-drain formatter). (Remove the plan's earlier "NO unit harness" phrasing — sottrace_unit exists; it's just not wired to a boot gate.)
- [ ] **Step 3: `void sottrace_emit_tsc_anchor(void)`** — `printf("[sottrace] tsc-anchor tsc=%llu\n", (unsigned long long)sottrace_rdtsc());` (a serial line the host stamps with its own wall-clock on read). Declare it. Update `sottrace_format_line` to print `tsc=%llu` instead of `seq=%llu` (so every event line carries the TSC).
- [ ] **Step 4:** build + commit `feat(p3): rdtsc TSC stamp + tsc-anchor (replaces seq counter)`.

## Task A2: inbound-bridge ACCEPT event + idle-loop drain + anchors (the correlation-enablers)
**Files:** `src/sotnet/tcp_server.c`, `src/orch/main.c`, `src/sotshell/main.c`

**BLOCKER-1 fix — emit INBOUND_ACCEPT on the orch inbound bridge.** `trace_emit_accept` today is
called ONLY from the guest `accept()` handler (handlers_net.c:301, removed from the demo), so a host
ncat to :18080 served by orch's bridge emits no ACCEPT → the correlate tool has NO conn_id→5-tuple
key. The conn fields are set at `tcp_server.c:96-98`.
- [ ] **Step 1:** at `src/sotnet/tcp_server.c:146` (the ESTABLISHED path, currently a bare
  `[tcp-server] ESTABLISHED` printf), add `trace_emit_accept(-1 /* system ring */, conn->conn_id, conn->remote_ip_be, conn->remote_port_be, conn->local_port_be);`
  — pass `conn->local_port_be` (the REAL per-conn destination port from the SYN), NOT a hardcoded 80.
  (Verify `trace_emit_accept`'s signature at trace.c:89 + that the format line trace.c:219-225 renders
  remote ip/port + lport; conn->remote_ip_be/remote_port_be/local_port_be exist at tcp_server.c:96-98.)

**BLOCKER-2 fix — drain in the idle loops that serve inbound TCP.** `sottrace_drain_to_serial()` is
called ONLY inside `orch_fault_loop` (fault_loop.c:40); when a host ncat is served, orch is in the
LISTEN-ep IDLE loop (main.c:685-695, no sotbox faulting) so PERSONA_SERVED/ACCEPT are pushed to the
ring but NEVER streamed. `sottrace_drain_to_serial` self-gates on `g_trace_live` (trace.c:266).
- [ ] **Step 2:** add `sottrace_drain_to_serial();` to BOTH idle branches that service inbound TCP:
  the listen-ep idle branch (main.c near :690, after `tcp_timer_tick`) and the shell-command-window
  idle branch — so live OS events reach serial even with no sotbox faulting.

- [ ] **Step 3 (anchors):** call `sottrace_emit_tsc_anchor()` once early in orch bootstrap (after
  serial is up) and once at first shell idle — two anchors for the host's per-clock reference.
- [ ] **Step 4 (drain ON):** enable the live drain in the gate path — auto-`sottrace on`
  (`g_trace_live=1` via `cmd_sottrace_live`/`ORCH_OP_TRACE_LIVE`) early in demo_commands. Deception
  events then stream with `tsc=` + conn_id.
- [ ] **Step 5:** build + commit `feat(p3): inbound-bridge INBOUND_ACCEPT + idle-loop drain + TSC anchors`.

## Task A3: `tools/sottrace_correlate.py` (host)
**Files:** Create `tools/sottrace_correlate.py`
- [ ] **Step 1:** stdlib tool. Inputs: `--log <serial.log>` + `--pcap /tmp/honeypot.pcap`. (1) read the QEMU pcap — handle BOTH linktypes by reading the global-header `network` field @offset 20: linktype 1 (Ethernet) → strip the 14-byte L2 header; linktype 101 (RAW) → IP at offset 0; then IPv4+TCP → (5-tuple, pcap-wall-clock ts, payload). (2) parse the serial log OS events: `[sottrace] tsc=<T> pid=<p> <TYPE> ... conn=<id> ...` incl. INBOUND_ACCEPT (carries remote ip/port + lport). (3) **JOIN by conn_id↔5-tuple — the ONLY authoritative key** (NOT absolute time): map each sottrace `conn_id` to a pcap flow via the INBOUND_ACCEPT's (remote ip, lport); for each conn emit a per-conn block merging the wire packets (ordered by pcap wall-clock) and the OS events (ordered by sottrace TSC) as **two correlated-but-separate clocks** — do NOT claim a single fused absolute timeline (the affine TSC→wall map is underdetermined: the serial log carries no host wall-clock per anchor, so the slope can't be recovered). (4) emit `timeline.txt` (per conn: the wire packet list + the interleaved-by-relative-order OS events, with a header stating "packets in pcap-wall-clock, OS events in TSC order, joined by conn_id"). Print `[correlate] N packets, M events, K conns joined`.
- [ ] **Step 2:** the libpcap reader is linktype-aware (read the network field; Ethernet=strip 14B, RAW=IP@0). The `tsc-anchor` lines are emitted + parsed but used only as an OPTIONAL coarse ordering hint (the contract is conn_id-join, not fused time) — document this in the tool's header + `timeline.txt`. Orphan OS events with no conn_id (MIRROR_DROP, HONEY_SCREENSHOT) are listed in a separate "OS-only events (TSC order)" section, not interleaved into a packet timeline.
- [ ] **Step 3:** commit `feat(p3): tools/sottrace_correlate.py — join QEMU pcap + sottrace TSC log (host)`.

## Task B1: `trace_emit_fs` (in-orch) + `sottrace graph`
**Files:** `src/sottrace/trace.c`, `include/sottrace/trace.h`, `src/lucas/handlers_fs.c`, `include/orch/proto.h`, `src/orch/main.c`, `src/sotshell/main.c`
- [ ] **Step 1: `void trace_emit_fs(int slot, uint32_t pid, uint16_t op, uint64_t bytes, const char *path)`** in trace.c — build a `sotguard_event_t {type=op (SG_EV_FS_OPEN/READ/WRITE), pid, timestamp=rdtsc, detail.fs={.bytes=bytes, .path=copied<=63}}` and push into the slot's trace ring (mirror the other `trace_emit_*`). Declare it.
- [ ] **Step 2 (BLOCKER-3 fix — emit at the BACKEND layer, NOT handlers_fs):** `lucas_fd_t` (state.h:71-125) carries NO VFS file path (its `unix_path` is AF_UNIX-only), and the open() path string is gone by read/write time — so handlers_fs.c cannot attach a path to READ/WRITE. The path lives on the BACKEND handle. Emit `trace_emit_fs` from the sotfs/static backend ops, mirroring the EXISTING path-bearing emitters: `trace_emit_honey` at `backends_static.c:473` (uses `h->entry->path`, guarded `cursor==0` at :462) and `trace_emit_mirror_drop` at `backends_sotfs.c:553/717/886/934/981`. Concretely: in the sotfs/static `op_open` emit `SG_EV_FS_OPEN` with the handle's path; in `op_read`/`op_write` emit `SG_EV_FS_READ`/`WRITE` **guarded `cursor==0`** (ONCE per open, not per chunk — the VFS bounces ≤4096 B/read, and a 128-entry ring would otherwise lap and EVICT the conn's own INBOUND_ACCEPT, the only conn_id→5-tuple record). Get `slot`/`pid` via `lucas_get_current_caller()->slot_index`/`->fake_pid` (as the honey/mirror emitters do). Keep the existing `trace_emit_mirror_drop` calls; add the open/read/write ones beside them. (No `g_trace_live` gate at emit time — the drain is gated.)
- [ ] **Step 3: `size_t sottrace_graph_build(char*, size_t)`** — walk all rings, for each `SG_EV_FS_OPEN/READ/WRITE` append `G pid=%u tier=%d op=%s bytes=%llu path=%s` (tier = latest TIER_ASSIGN for that pid, else 0). + `ORCH_OP_QUERY_TRACE_GRAPH=36` handler (static buf, build on offset==0, page out) + `cmd_sottrace_graph` (prints `[graph] BEGIN`/text pages/`[graph] END`). Register `sottrace graph`.
- [ ] **Step 4:** build + commit `feat(p3): trace_emit_fs (in-orch, with path+TSC) + sottrace graph emit`.

## Task B2: `tools/sottrace_graph.py` (host → Graphviz)
**Files:** Create `tools/sottrace_graph.py`
- [ ] **Step 1:** stdlib; parse `G pid= tier= op= bytes= path=` lines (from `[graph]` block OR the live drain) → aggregate per (pid,path,op) → emit `sottrace.dot` (process box nodes [Tier-2 = red], file ellipse nodes, edges `op N B`). Print `[ok] sottrace.dot: P procs, F files, E edges`.
- [ ] **Step 2:** commit `feat(p3): tools/sottrace_graph.py — FS events → Graphviz process->file graph`.

## Task C1: ptrace stub + `/proc/self/status` backend
**Files:** `include/lucas/syscalls.h`, `src/lucas/dispatch.c`, `src/lucas/handlers_proc.c`, `src/lucas/backends_proc.c`
- [ ] **Step 1: ptrace** — `syscalls.h` `#define LX_SYS_ptrace 101`; `handlers_proc.c` `lucas_sys_ptrace(st, request, ...)` → `request==0 (TRACEME) ? 0 : -1` (exact 6-uint64 signature matching the dispatch typedef); extern + `case LX_SYS_ptrace:` in dispatch.c. (Pre-state was -ENOSYS, an anomaly; →0 matches clean untraced Linux.)
- [ ] **Step 2: `/proc/self/status` backend** in `backends_proc.c` — add a `/self/status` case in `op_open` (new handle kind, e.g. 5) that `snprintf`s a credible body into the handle (mirror EXACTLY how `/self/maps` (kind 4) stages + returns its synthesized bytes — re-read that path; use its same buf/len mechanism, not an assumed `h->buf`): `Name:\tsotsh\nState:\tR (running)\nTgid:\t<PID>\nPid:\t<PID>\nPPid:\t1\nTracerPid:\t0\nUid:\t0 0 0 0\nGid:\t0 0 0 0\nVmRSS:\t  2048 kB\nThreads:\t1\n`. **`<PID>` MUST be `st->display_pid`** (what `getpid` returns, handlers_proc.c:241 — lazily seeded via `sotos_pid_display`; NOT `fake_pid`, or a prober comparing status-Pid to getpid() spots the mismatch). **`PPid:\t1`** literal (state.h has NO `st->ppid` field — do NOT reference one; 1 is self-consistent + credible). Extend op_read to serve kind 5 (mirror kind-4 maps). Classify kind 5 as REG in op_fstat (nonzero size). Must NOT disturb `/self/cmdline`(1)/`/self/maps`(4) (CPython regression).
- [ ] **Step 3:** build + commit `feat(p3): ptrace(TRACEME)->0 + /proc/self/status backend (TracerPid:0)`.

## Task C2: `antidbg_probe` fixture + cert doc
**Files:** Create `src/test/antidbg_probe/` + `docs/sottrace-invisibility-cert.md`; modify `src/test/CMakeLists.txt`, `src/orch/CMakeLists.txt`, `src/sotshell/main.c`
- [ ] **Step 1: the fixture.** READ `src/test/lucas_hello/` — if a freestanding-C fixture pattern exists use C (easier to open+read+parse `/proc/self/status`), else hand-write `.S` mirroring `fork_bomb.S`. It must: `ptrace(101, 0,0,0)` (TRACEME), `open("/proc/self/status")`+`read`+find `TracerPid:` value, `getppid(110)`, then `write(1, "[antidbg] ptrace_traceme=<r> tracerpid=<n> ppid=<n> · invisible=<YES|NO>\n")` with YES iff `traceme==0 && tracerpid==0`. Build → `antidbg_probe.bin` (`git add -f`); verify `file` → static ET_EXEC, no PT_INTERP.
- [ ] **Step 2:** bundle (`ORCH_CHILD_BINS`/`MakeCPIO` + `add_subdirectory`); `"antidbg"` dispatch (spawn it, trusted=0/tier=0/pledge=ALL) + insert in `demo_commands[]`.
- [ ] **Step 3: `docs/sottrace-invisibility-cert.md`** — the structural argument (ring in orch's address space; intercept at the seL4 fault ABI not ptrace; drain gated OFF default → byte-identical; SPSC append is not a measurable per-syscall tax; pre-stub ptrace was ENOSYS — itself an anomaly — now →0 matching clean Linux) + the probe result + verdict.
- [ ] **Step 4:** build + commit `test(p3): antidbg_probe fixture + invisibility cert doc`.

## Task D: the gate (controller)
- [ ] **Step 1:** one boot drives all three. **Gate the ncat on a deterministic boot marker** (the orch N2 LISTEN line), NOT a fixed sleep — the guest self-poweroffs ~5s after the demo completes (sotshell main.c:4140-4161), so the live honeypot window is boot-start → demo-end, not the full 200s. Drive the conn AS SOON AS the listener is up + while the demo is still running (so the live-drain idle loop, fixed in A2, flushes the events):
```bash
ps -C qemu-system-x86_64 --no-headers && { echo BLOCKED; exit 1; }
just run-honeypot-pcap 200 /tmp/p3.log >/dev/null 2>&1 &
# wait for the listener marker (bounded), then drive an inbound conn:
for i in $(seq 1 60); do LC_ALL=C grep -aqE "LISTEN|listening|:80" /tmp/p3.log && break; sleep 1; done
for p in 18080 18443; do printf 'GET /p3probe HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 4 ncat 127.0.0.1 $p 2>/dev/null || true; done
wait
```
(If the VM poweroffs before the ncat lands, the controller re-runs with the ncat gated tighter on the marker, or keeps the VM alive via an interactive stdin byte. The graph + cert do NOT depend on the conn — only the correlate join does.)
- [ ] **Step 2: assertions (regression-delta vs v0.70):**
```bash
echo "=== anchors + OS events present ==="; LC_ALL=C grep -aE "\[sottrace\] tsc-anchor|tsc=[0-9]+ .*conn=" /tmp/p3.log | head
echo "=== A correlate ==="; python3 tools/sottrace_correlate.py --log /tmp/p3.log --pcap /tmp/honeypot.pcap
echo "=== B graph ==="; LC_ALL=C grep -aE "\[graph\] (BEGIN|END)|G pid=" /tmp/p3.log | head; python3 tools/sottrace_graph.py /tmp/p3.log
echo "=== C cert ==="; LC_ALL=C grep -aE "\[antidbg\].*invisible=YES" /tmp/p3.log
echo "=== regression ==="; LC_ALL=C grep -aE "0x3c44f3e1|0xbfc495ff|self-handshake OK|app-data OK|\[p2b\] fork-bomb frozen" /tmp/p3.log
echo "=== root-fault 0 ==="; LC_ALL=C grep -aiE "rootserver.*fault|root-task.*fault|Unhandled" /tmp/p3.log | grep -aviE "guest|VMFault|sotbox|honey" | head
```
Expected: ≥2 `tsc-anchor` lines + conn-tagged OS events; `sottrace_correlate.py` reports `[correlate] ... conns joined` (≥1 conn joined — the ncat conn appears in BOTH the pcap and the sottrace log); `[graph]`/`G pid=` lines + `sottrace.dot` with edges; `[antidbg] ... invisible=YES`; regression green; root-fault 0. If the ncat conn isn't captured/correlated, the controller iterates the drive (port :18080 vs :18443, timing); the graph + cert do not depend on the conn.

## Task E: Closure
- [ ] Final code review (subagent over the branch diff vs v0.70.0).
- [ ] Super-PR `release/v0.71.0-sottrace-pro` off origin/main → squash → merge `--squash --delete-branch`; tag `v0.71.0-sottrace-pro`; **reset local main to origin/main + retag on the merge commit if main diverges (the P2b lesson)**; prune.
- [ ] Memory: `project_sottrace_v0` (pcap-via-QEMU + correlate + graph + cert; rdtsc clock), `project_v1_0_manifesto` (Pillar 3 bump), `MEMORY.md`.

---

## Notes / follow-ups
- The pcap is QEMU's wire (byte-exact); sottrace adds the OS-truth overlay via correlation — no orch serializer.
- TSC↔wall-clock: two `tsc-anchor` lines + the pcap's wall-clock span give the affine map; the conn_id↔5-tuple join is the primary key for socket events; orphan OS events (MIRROR_DROP, HONEY_SCREENSHOT) are placed via the TSC map.
- pcapng Packet Comments output is optional polish; `timeline.txt` is the hard deliverable.
- Out of scope: full ptrace; per-byte capture direction; network graph; crypto-attested cert.

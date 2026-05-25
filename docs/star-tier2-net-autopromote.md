# STAR Tier-2 Network Auto-Promote · TCP_OPEN + DNS_HIT Chains and Deferred Items

**Status:** memo · pure docs · companion to the STAR Tier-2 network
auto-promote batch (Unit A · TCP-OPEN-AUTOPROMOTE; Unit B · DNS-PID-PREWORK;
Unit C · this memo).

**Date:** 2026-05-25

---

## 1. TL;DR

This batch closes two of the four gaps enumerated in
`docs/star-tier2-auto-promote.md` "What's NOT Auto-Promoting Yet":

- **TCP_OPEN auto-promote** · Unit A threads the originating sotbox `pid`
  through `lucas_sys_connect` → `tcp_active_open` → `tcp_audit_open`, then
  adds a sentinel rule that promotes the sotbox to Tier-2 the moment a
  connect lands on a non-local destination IP.  The chain is **fully
  live** end-to-end: the next `sendto` from the promoted sotbox routes
  through the phantom data path (Phase 3-A/B/C/D, already verified in
  v0.15.0).
- **DNS_HIT prework** · Unit B threads `pid` through `dns_lookup` →
  `sotnet_dns_sentinel_notify` and lands a sentinel rule that promotes on
  `pid >= 1 && DNS_HIT`.  The rule is **dormant today** because the only
  caller of `dns_lookup` is the operator-driven shell command
  (`sotos> dns lookup ...`), which passes `pid=0` for "no per-sotbox
  attribution".  A future PR (~80 LOC) will add a DNS interceptor inside
  `lucas_sys_sendto` that parses sotbox-issued UDP/53 packets and calls
  `dns_lookup` with the real `st->fake_pid`; that activates the rule.

Both units leave the existing audit-only behaviour intact when `pid==0`:
operator-issued lookups and orch-bootstrap TCP probes still hit the audit
log without ever triggering an automatic functor transition.

The remaining gaps from the parent memo (CURVATURE auto-promote,
NET_PRECOMMIT ABORT → phantom redirect, per-listener passive-open policy)
are listed in section 5.

---

## 2. TCP_OPEN · Full Auto-Promote Chain

Every arrow below is a real call site; the `file:line` tag points at the
exact code that takes the step.  This is the chain **after Unit A lands** ·
the only call sites that change vs. v0.15.0 are the three that have
`(Unit A)` next to them.  All sentinel/orch/functor sites are unchanged.

```
sotbox connect()
  │  (lucas state in scope · st->fake_pid known)
  ▼
lucas_sys_connect(st, fd, addr, ...)
  │   passes (dst_ip_be, dst_port_be, st->fake_pid)
  │   (src/lucas/handlers_net.c:269 · Unit A · pid arg added)
  ▼
tcp_active_open(dst_ip_be, dst_port_be, pid)
  │   (src/sotnet/tcp_client.c:38 · Unit A · pid param added)
  │   ALLOC tcp_conn; conn->origin_pid = pid
  │   (struct tcp_conn gains origin_pid field · include/sotnet/tcp_conn.h)
  │
  ▼  SYN sent ... SYN-ACK received
tcp_client_on_synack(conn, frame, len)
  │   (src/sotnet/tcp_client.c:128)
  ▼
tcp_audit_open(conn)
  │   (src/sotnet/tcp_audit.c:37)
  │   MR(0) = conn->origin_pid    (src/sotnet/tcp_audit.c:65 · Unit A · was 0)
  │   MR(1) = SENTINEL_EV_TCP_OPEN     (= 7 · include/orch/proto.h:53)
  │   MR(2) = conn->remote_ip_be
  │   MR(3) = (remote_port_be << 16) | local_port_be
  │
  ▼  seL4_Call(sentinel_ep, ORCH_OP_SENTINEL_EVENT, length=4)
sentinel-ext main loop
  │   (src/sentinel/main.c:171-186)
  │   kind == SENTINEL_EV_TCP_OPEN branch · Unit A adds:
  │       if (pid >= 1 && first_octet(remote_ip_be) != 10 && !promoted[pid]):
  │           promoted[pid] = true
  │           seL4_SetMR(0, pid); seL4_SetMR(1, 2);
  │           seL4_Call(orch_ep, ORCH_OP_PROMOTE_TIER, length=2)
  │   (audit-log line preserved · the existing printf above still fires)
  │
  ▼  badge=0xA005 on the orch callback EP (Path D)
orch ORCH_OP_PROMOTE_TIER handler
  │   (src/orch/main.c:347-369)
  │   sentinel-driven branch · pmain_tier == 2
  ▼
lucas_set_tier(st, 2)
  │   (src/lucas/functor.c:35-48)
  │   st->functor = &LUCAS_F_2 · is_shadow = true
  │   (src/lucas/functor.c:19-24)
  │
  ▼  next sendto() from the sotbox
lucas_sys_sendto · is_shadow branch
  │   (src/lucas/handlers_net.c:327-336)
  │   phantom_record_redirect(pid, dst_ip_be, dst_port_be, len)
  ▼
phantom data path (Phase 3-A/B/C/D · verified since v0.14.0)
  │
  ▼
sotbox sees synthetic phantom response on next recvfrom
```

Notes on the chain:

- The `pid` is plumbed **down** to the connection record · `tcp_audit_open`
  reads it from `conn->origin_pid`.  This keeps the audit hook uniform
  across both the active-open (`tcp_client.c:128`) and passive-open
  (`tcp_server.c:131`) call sites; the passive-open path keeps emitting
  `pid=0` (see section 5).
- `tcp_audit_open` still emits unconditionally · the
  `pid >= 1 && first_octet != 10` filter lives in sentinel-ext so policy
  changes don't touch the network stack.
- The 100-tick spin loop in `lucas_sys_connect` (handlers_net.c:277-301)
  drives `tcp_client_on_synack` which fires the audit · by the time
  `lucas_sys_connect` returns, the functor swap is already committed and
  the sotbox's next sendto is the first one with `is_shadow=true`.

---

## 3. DNS_HIT · Current Chain (Unit B Prework) + Future Chain

### 3.1 Today (Unit B landed · operator-driven only)

```
operator > dns lookup foo
  │
  ▼  (src/sotshell/main.c:686 · cmd_dns_lookup)
dns_lookup(pid=0, domain, &ip)
  │   (src/sotnet/dns.c:56-72 · Unit B adds pid param · operator passes 0)
  │   on honey-domain match:
  ▼
sotnet_dns_sentinel_notify(pid=0, domain, ip_be)
  │   (src/orch/backends_sotnet.c:35-55 · Unit B adds pid param)
  │   MR(0) = pid = 0
  │   MR(1) = SENTINEL_EV_DNS_HIT    (= 6 · include/orch/proto.h:47)
  │   MR(2) = ip_be
  │   MR(3..9) = domain bytes 0..55 packed
  │
  ▼  seL4_Call(sentinel_ep, ORCH_OP_SENTINEL_EVENT, length=10)
sentinel-ext SENTINEL_EV_DNS_HIT branch
  │   (src/sentinel/main.c:126-142)
  │   Unit B adds:
  │       if (pid >= 1 && !promoted[pid]):     // <-- DORMANT TODAY (pid==0)
  │           promoted[pid] = true
  │           seL4_Call(orch_ep, ORCH_OP_PROMOTE_TIER, pid, 2)
  │   Existing audit-log line preserved.
  ▼
log line only · NO promotion fires because pid==0
```

The rule is wired but does not trip.  This is intentional: the
operator-issued `dns lookup` command is a diagnostic probe (does the
honey table contain this domain?) and must not promote anybody.  The
existing audit-only behaviour is unchanged for the operator path.

### 3.2 Future (deferred · ~80 LOC follow-up PR)

```
sotbox sendto(fd, buf, len, dest=UDP:53)
  │
  ▼  (src/lucas/handlers_net.c lucas_sys_sendto)
[NEW · DNS interceptor (~80 LOC)]
  │   if (dest_port_be == htons(53)):
  │       parse 12-byte DNS header from buf
  │       extract QNAME (dotted-label encoding)
  │       call dns_lookup(st->fake_pid, qname, &ip)
  │       optionally synthesize a DNS response packet pointing at phantom IP
  │       deliver via lucas_recv_wake_waiter pattern (sotnet.c)
  ▼
dns_lookup(pid=st->fake_pid, qname, &ip)
  │   (now caller passes a real sotbox pid)
  ▼
sotnet_dns_sentinel_notify(pid=st->fake_pid, ...)
  │   MR(0) = real pid
  ▼
sentinel-ext DNS_HIT branch
  │   pid >= 1 → promote_path fires
  ▼
lucas_set_tier(st, 2) · phantom routing engages
```

The interceptor is the only missing piece.  All the plumbing below it
(dns_lookup signature, sentinel notify signature, sentinel rule) is what
Unit B installs today, dormant.  The interceptor is deferred because it
needs a real DNS-header parser (truncation, compression pointers,
malformed packet handling), a QID/flags-preserving synthesis path so the
sotbox resolver accepts the reply, and the reserved `FAKE_DNS` persona
slot from `docs/star-tier2-auto-promote.md` section 4.

---

## 4. Why the Non-Local-IP Filter for TCP_OPEN

Sentinel-ext promotes on `first_octet(remote_ip_be) != 10`, not on
"any TCP open".  Three reasons:

- **10.x.x.x is the local virtio-net subnet.**  The phantom server lives
  at 10.0.2.15 (persona table in `docs/star-tier2-auto-promote.md`
  section 4; DNS seed in `src/sotnet/dns.c:42`).  Promoting on a
  phantom-bound connect would be a feedback loop · a Tier-2 sotbox
  reaching the phantom is the desired post-promotion state.
- **Non-local connect is a high-precision exfil signal.**  A pledged
  sandbox allowed to open INET sockets but reaching out to an arbitrary
  remote IP is doing something the operator did not authorise.  This is
  the inverse of the pledge-violations signal: pledge measures intent,
  TCP_OPEN-non-local measures actual bytes-on-wire to non-trusted.
- **Threshold is "any one connect" not "N connects".**  Outbound from a
  sandboxed Python script to `1.2.3.4` is high-confidence malicious by
  default · no false-positive pattern legitimately needs that from
  inside a Tier-0 sandbox.  Pledge uses count-based threshold (>= 3)
  because checks are advisory and a noisy script may trip the mask a
  couple of times at startup; TCP_OPEN to remote IP has no such noise
  floor.

The filter is the only knob a deployment would tune.  Tightening it to
RFC 1918 ranges broadens trusted scope; loosening to "any remote IP"
re-introduces the feedback loop.

---

## 5. What's Still Deferred

Even after this batch lands, the gaps below remain.  Natural inbox for
the next STAR network-auto-promote iteration.

- **DNS sotbox-side interceptor** · the missing ~80 LOC inside
  `lucas_sys_sendto` that detects `dest_port_be == htons(53)`, parses
  the 12-byte DNS header + QNAME, calls `dns_lookup(st->fake_pid,
  qname, ...)`, and optionally synthesises a phantom-IP DNS response.
  Out of scope for this batch; Unit B's dormant rule activates the
  moment this lands.
- **CURVATURE auto-promote** · `SENTINEL_EV_CURVATURE`
  (`src/sentinel/main.c:108-121`) stays audit-only until the
  Ollivier-Ricci density metric stabilises on real workloads.
- **NET_PRECOMMIT ABORT → Tier-2 redirect** · today
  `src/sentinel/main.c:68-105` drops the offending packet.  Follow-up:
  convert ABORT into a phantom redirect.  Composes naturally because
  `lucas_set_tier(st, 2)` is idempotent.
- **TCP server-side (passive open) audit policy** · `tcp_audit_open` is
  also called from `src/sotnet/tcp_server.c:131`.  Today Unit A leaves
  `conn->origin_pid = 0` on passive opens (no originating sotbox for a
  `listen()` · the accepting sotbox is determined at `accept()` time);
  the sentinel filter `pid >= 1` makes this safe.  Future per-listener
  policy would attribute pid at `accept()` and add server-side rules
  (different threat model · intrusion vs. exfil).
- **Per-pid TCP_OPEN rate limiting** · Unit A uses single-shot promote
  (`!promoted[pid]`).  A future iteration could add a cumulative
  byte-out counter analogous to `pid_bytes_out[]` in
  `src/sentinel/main.c:72-75` and promote on a rate threshold.

---

## 6. Operator Runbook

End-to-end walkthrough of the TCP_OPEN auto-promote chain.  All log
lines below are verbatim formats from the relevant source sites.

```
# Step 1 · Spawn python at Tier-0 with a pledge that allows INET
#         (T_NET_CLIENT permits AF_INET socket() + connect())
sotos> python --pledge T_NET_CLIENT "import socket; s=socket.socket(); s.connect(('1.2.3.4', 8080))"
[lucas] pledge mask applied · 0x... (T_NET_CLIENT bits)

# Step 2 · socket() succeeds (pledge allows INET)
[lucas] dispatch · pid=N sysno=41 (socket) · cat=0x... in mask · ALLOW

# Step 3 · connect() to non-local IP
[connect] pid=N → 1.2.3.4:8080 ...
[tcp-client] active open → 1.2.3.4:8080 (lport=:49xxx) SYN sent

# Step 4 · TCP handshake completes; audit fires
[tcp-client] ESTABLISHED with 1.2.3.4:8080
[tcp-audit] open · remote=1.2.3.4:8080 local=:49xxx
[sentinel-ext] event pid=N kind=7 arg=0x04030201
[sentinel-ext] TCP open · remote=1.2.3.4:8080 local=:49xxx (audit-only)

# Step 5 · Sentinel rule fires (Unit A)
[tier2-auto] pid=N escalated via TCP_OPEN to non-local IP 1.2.3.4

# Step 6 · Orch executes sentinel-driven promotion
[orch] sentinel-driven promotion · pid=N → tier=2 (round-trip OK)
[functor] pid=N transition F_0 → F_2 (η^0→2)

# Step 7 · connect() returns to the sotbox (3-way ACK was the last step
#         BEFORE the audit fired in the same poll tick, so by the time
#         lucas_sys_connect returns, the functor swap is already live)
# python: s.connect() returns successfully

# Step 8 · Next sendto routes to phantom
sotos>     # (sotbox executes s.send(b"GET / HTTP/1.0\r\n\r\n"))
[gnet] pid=N tier=2 · sendto fd=4 len=20 routed to phantom (is_shadow)
[phantom-srv] persona=FAKE-C2 · pid=N dst=1.2.3.4:8080 len=20
[phantom-srv]   → banner: HTTP/1.1 200 OK\r\nServer: nginx/1.18\r\n\r\n...

# Step 9 · sotbox recvfrom sees phantom payload
[sotnet-δ] PARK recvfrom pid=N fd=4 buf_size=4096 cslot=...
[recvfrom] pid=N delivered 88 bytes from 1.2.3.4:8080

# Step 10 · Per-pid visibility
sotos> sotinfo
# pid=N · tier=2 · pledge_violations=0 · phantom_redirects=1
sotos> sentinel-log
# ... OPERATOR_PROMOTE (sentinel-driven · kind=2) + TCP_OPEN (kind=7) events
```

Key contrast vs. `docs/star-tier2-auto-promote.md` runbook:

- The pledge-violations path promotes after **three** mask failures.
- The TCP_OPEN path promotes after **one** non-local connect.
- Both paths converge on the same `lucas_set_tier(st, 2)` call and the
  same phantom data path · the only difference is the trigger surface.

### 6.1 Negative-path runbook (audit-only stays audit-only)

```
# Connect to phantom subnet · audit fires but no promotion
sotos> python --pledge T_NET_CLIENT "import socket; s=socket.socket(); s.connect(('10.0.2.15', 80))"
[tcp-client] active open → 10.0.2.15:80 (lport=:49xxx) SYN sent
[tcp-client] ESTABLISHED with 10.0.2.15:80
[sentinel-ext] event pid=N kind=7 arg=0x0F02000A
[sentinel-ext] TCP open · remote=10.0.2.15:80 local=:49xxx (audit-only)
# NO [tier2-auto] line · first_octet == 10 · filter blocks promotion
sotos> sotinfo
# pid=N · tier=0  (unchanged)

# Operator DNS lookup · audit fires but no promotion (pid==0)
sotos> dns lookup malicious-c2.example.
[dns] phantom A record · malicious-c2.example. → 10.0.2.15
[sentinel-ext] event pid=0 kind=6 arg=...
[sentinel-ext] DNS HIT · operator-lookup honey-domain=malicious-c2.example. ip=10.0.2.15 (auditing only)
# NO [tier2-auto] line · pid==0 · Unit B rule is dormant for operator path
```

Both negative paths exercise the same code as the positive paths · they
prove the filters are tight.

---

## 7. Counter Semantics Summary (cumulative through v0.16.0)

Each counter below lives on `lucas_state_t` unless noted otherwise.  The
two rows added in this batch are marked `[v0.16.0 · this batch]`; all
others are from prior STAR memos.

| Counter                | Scope        | Bumped at                                      | Bumped on                                              |
|------------------------|--------------|------------------------------------------------|--------------------------------------------------------|
| `pledge_violations`    | per-sotbox   | `src/lucas/dispatch.c:180`                     | each pledge mask check failure                         |
| `cap_revoke_count`     | per-sotbox   | `src/lucas/handlers_net.c:320` (and others)    | Tier-1 deny gate fires (open / socket / connect / sendto) |
| `phantom_redirects`    | per-sotbox   | `src/sotnet/phantom.c` · per-pid side table    | each `phantom_record_redirect()` call (v0.15.0)        |
| `ghost_rollback_count` | per-sotbox   | `src/lucas/state.h` field · silenced-write sites | Tier-1 silent-success writes                          |
| `ghost_drops` (total)  | **global**   | `src/sotnet/sotnet.c`                          | Tier-1 sendto silent drops                             |

Promotion triggers (cumulative across all STAR batches):

| From → To         | Trigger                                                    | First landed |
|-------------------|------------------------------------------------------------|--------------|
| Tier-0 → Tier-1   | Sentinel write_count > 5 (audit-driven)                    | v0.13.0      |
| Tier-0 → Tier-1   | Single pledge violation                                    | v0.13.0      |
| Tier-1 → Tier-2   | `pledge_violations >= 3`                                   | v0.15.0      |
| Tier-0/1 → Tier-2 | TCP_OPEN to non-local IP (`first_octet != 10`)             | **v0.16.0 · Unit A** |
| Tier-0/1 → Tier-2 | DNS_HIT honey domain with `pid >= 1` (dormant · interceptor pending) | **v0.16.0 · Unit B** |

Notes:

- All Tier-2 transitions go through the same `lucas_set_tier(st, 2)` →
  `is_shadow = true` → next-sendto-routes-to-phantom chain.  The five
  promotion triggers differ only in which sentinel rule fires the
  `ORCH_OP_PROMOTE_TIER` call.
- `lucas_set_tier` is idempotent · a sotbox already at Tier-2 that
  hits a second trigger gets the log-line suppression in
  `src/lucas/functor.c:40` and no functor reassignment.
- The single-shot guard (`!promoted[pid]`) in sentinel-ext is per-pid
  in the sentinel address space, not on `lucas_state_t`.  A `clear N`
  followed by a re-spawn into the same pid slot does NOT re-arm the
  rule until the sentinel process is restarted.  This is a deliberate
  belt-and-suspenders against feedback loops · documented here for
  operator awareness.

---

## 8. References

PR numbers for this batch (to be backfilled at merge time):

- **Unit A · TCP-OPEN-AUTOPROMOTE** · plumbs pid through
  `tcp_active_open` / `tcp_audit_open`; adds sentinel rule promoting
  to Tier-2 on connect to non-local IP · PR #TBD
- **Unit B · DNS-PID-PREWORK** · plumbs pid through `dns_lookup` /
  `sotnet_dns_sentinel_notify`; adds dormant sentinel rule (waits for
  future sotbox-side DNS interceptor) · PR #TBD
- **Unit C · TIER2-NET-AUTOPROMOTE-MEMO** · this document · PR #TBD

Related code (citations used above):

- `src/lucas/handlers_net.c:228-302` · `lucas_sys_connect` · Tier-1
  deny gate, sockaddr parsing, `tcp_active_open` call, 100-tick spin.
- `src/lucas/handlers_net.c:307-347` · `lucas_sys_sendto` · ghost-drop
  + `is_shadow` phantom-redirect branches.
- `src/sotnet/tcp_client.c:38-134` · `tcp_active_open` +
  `tcp_client_on_synack` · 3-way handshake, `tcp_audit_open` call site.
- `src/sotnet/tcp_server.c:120-138` · passive-open audit call site
  (origin_pid stays 0).
- `src/sotnet/tcp_audit.c:37-74` · TCP_OPEN sentinel notify · MR
  layout, `seL4_Call` to sentinel EP.
- `src/sotnet/dns.c:56-72` · `dns_lookup` · honey table +
  `sotnet_dns_sentinel_notify` call.
- `src/orch/backends_sotnet.c:35-55` · DNS_HIT strong override.
- `src/sotshell/main.c:686` · operator `dns lookup` command.
- `src/sentinel/main.c:46-189` · sentinel-ext main loop.
- `src/sentinel/main.c:171-186` · TCP_OPEN handler · Unit A promote rule.
- `src/sentinel/main.c:126-142` · DNS_HIT handler · Unit B dormant rule.
- `src/orch/main.c:347-389` · `ORCH_OP_PROMOTE_TIER` handler.
- `src/lucas/functor.c:5-48` · `LUCAS_F_0/1/2` + `lucas_set_tier`.
- `src/lucas/dispatch.c:176-220` · pledge check + Tier-1→Tier-2.
- `include/orch/proto.h:42-55` · `SENTINEL_EV_*` constants (DNS_HIT=6,
  TCP_OPEN=7).
- `include/sotnet/tcp_conn.h:108-138` · weak per-state handler decls.

Related docs:

- `docs/star-tier1-demo.md` (v0.13.0) · companion walkthrough for
  Tier-1 hardening (write-count → Tier-1 plus pledge → Tier-1).
- `docs/star-tier2-hardening.md` (v0.14.0) · cap-revoke audit ·
  explains the Tier-1 deny gates that this memo's TCP_OPEN path
  intentionally side-steps (TCP_OPEN promotion targets Tier-0 sotboxes
  that have NOT yet been Tier-1-hardened, as well as Tier-1 sotboxes
  that found a way to keep opening sockets).
- `docs/star-tier2-auto-promote.md` (v0.15.0) · the parent memo whose
  "What's NOT auto-promoting yet" section is what this batch closes
  (TCP_OPEN and DNS_HIT bullets, lines 199-216 of that document).
- `docs/lucas-stub-audit.md` (PR #77) · original inventory of
  "auto-promote on repeated violation" open questions.

---

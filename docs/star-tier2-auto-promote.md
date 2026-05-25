# STAR Tier-2 Auto-Promote · Pledge-Violation Trigger and Phantom-Redirect Runbook

**Status:** memo · pure docs · companion to the STAR Tier-2 hot-swap batch
(Unit A · TIER2-AUTO-ESCALATE; Unit B · PER-PID-PHANTOM-COUNTER; Unit C ·
this memo).

**Date:** 2026-05-25

---

## 1. TL;DR

STAR Tier-2 auto-escalation now fires **automatically** when a sotbox at
Tier-1 violates its pledge mask three or more times.  Until this batch,
Tier-2 was reachable only via `xtighten`/operator-explicit promotion ·
the phantom data path (Phase 3-A/B/C/D) had been verified end-to-end since
v0.14.0 but lacked an automatic trigger.  Unit A wires
`pledge_violations >= 3` → `lucas_set_tier(st, 2)`, Unit B adds a per-pid
`phantom_redirects` counter visible in `sotinfo`, and this memo (Unit C)
documents the full auto-promote chain plus a verbatim operator runbook.
No new data-path code lands · only the trigger and the diagnostics.

---

## 2. The Full Auto-Promote Chain

Every arrow below is a real call site · the `file:line` tag points at the
exact code that takes the step.

```
sotbox syscall ──► dispatch.c pledge check
  │                         │
  │ violation               │ (src/lucas/dispatch.c:176-199)
  ▼                         ▼
SENTINEL_EV_PLEDGE_VIOLATION  lucas_set_tier(st, 1)   // Tier-1
(emitted via seL4_Call         (src/lucas/functor.c:35-48)
 to sentinel EP)                │
                                ▼
                              sotbox resumes; may violate again
                                │
                                ▼ (pledge_violations >= 3)
                              [tier2-auto] · lucas_set_tier(st, 2)
                                │
                                ▼
                              is_shadow = true   (src/lucas/functor.c:23)
                                │
                                ▼  next sendto
                              handlers_net.c:327-336 → phantom_record_redirect()
                                │
                                ▼ (NBSend ORCH_OP_PHANTOM_REDIRECT)
                              net-phantom persona_dispatch()
                                │   (src/net-phantom/personae.c:75)
                                ▼ (seL4_Call ORCH_OP_PHANTOM_RESPONSE)
                              orch sotnet_recv_enqueue()
                                │   (src/sotnet/sotnet.c:455-484)
                                ▼  (sotbox next recvfrom)
                              handlers_net.c:471-529 dequeues + delivers
                                │
                                ▼
                              sotbox sees phantom HTTP/TLS response
```

The path is "best-effort write, blocking read" by design:

- The `sendto` half is an `NBSend` over the orch→phantom EP (the sotbox
  caller is not blocked on the persona resolving · `phantom_record_redirect`
  bumps the counter and returns the original `len` so the caller sees a
  successful write · src/sotnet/phantom.c:72-95).
- The `recvfrom` half parks the sotbox in `SOTBOX_STATE_WAITING_FOR_RECV`
  via `seL4_CNode_SaveCaller` (handlers_net.c:499-528).  Once
  `sotnet_recv_enqueue` (sotnet.c:455-484) lands a phantom payload,
  `lucas_recv_wake_waiter` (sotnet.c:476-479) sends a reply on the saved
  cap and the sotbox unblocks with the synthetic bytes copied into its
  buffer.

Net effect: from the sotbox's point of view, the target endpoint
(`10.0.2.15:80` by default) answered the connect+send+recv triplet just
as a real C2 server would have.

---

## 3. Why `pledge_violations` as the Trigger

The batch evaluated four candidate signals.  `pledge_violations` won on
attribution simplicity:

| Signal           | Per-pid attribution     | Threshold model | Composes with v0.14.0 ?     |
|------------------|-------------------------|-----------------|-----------------------------|
| `pledge_violations` | **free** · per-`lucas_state_t` counter at `state.h:159` | count (>= 3) | yes · Tier-1 already promotes on first violation |
| `DNS_HIT`        | needs plumbing in `src/sotnet/dns.c:67` (currently `pid=0` from orch bootstrap) | rate-of-domain | partial |
| `TCP_OPEN`       | needs plumbing in `src/sotnet/tcp_audit.c:37` (also `pid=0`) | rate-of-flow | partial |
| `CURVATURE`      | global Ollivier-Ricci density · audit-only today | structural | not yet integrated |

The relevant property of `pledge_violations` is that it is **already
per-sotbox**.  `lucas_state_t.pledge_violations` is bumped exactly once
per failed pledge check at `src/lucas/dispatch.c:180`, after which Tier-1
is engaged via `lucas_set_tier(st, 1)`.  The counter therefore measures
"how many times has this specific sotbox been caught reaching outside its
declared promise set."  Three strikes is a deliberate, conservative
default · the threshold is a single `if` in dispatch and is trivial to
tune (or to expose as a sotinfo-visible knob in a future batch).

DNS_HIT and TCP_OPEN remain valuable but **deferred** to a later iteration
that gives them real per-pid attribution.  Today they fire with `pid=0`
from the orch bootstrap path, so they cannot drive a per-sotbox decision
without misattributing the promotion.

---

## 4. Personas Reference Table

Persona registry lives in `src/net-phantom/personae.c:27-39`.

| Persona               | Match (dst_ip · dst_port_be) | Banner                                          | Body sample                                                          |
|-----------------------|------------------------------|-------------------------------------------------|----------------------------------------------------------------------|
| `FAKE_C2`             | 10.0.2.15:80                 | `HTTP/1.1 200 OK\r\nServer: nginx/1.18\r\n\r\n` | `ACK 7d9a · NEXT-STAGE-PAYLOAD-URL: hxxp://shell.example/x.bin`      |
| `FAKE_C2` (TLS stub)  | 10.0.2.15:443                | `TLS handshake (Phase 3-C)`                     | `encrypted payload (Phase 3-C)`                                       |
| `FAKE_UPDATER`        | 10.0.2.15:* (catch-all)      | `HTTP/1.1 200 OK\r\nServer: update-server/2.0\r\n\r\n` | `{"version":"1.0","url":"trap://update.example/v1"}`           |

The 10.0.2.15 RHS is the QEMU subnet address that
`malicious-c2.example.` resolves to via DNS deception
(`src/sotnet/dns.c` · honey-domain table seeded at boot · sotNet-ε ·
commit 35d3036).  Any Tier-2 sotbox that connects to it will hit the
phantom service, see one of the personas above, and proceed as if the
real endpoint had answered.

Reserved persona slots for future iterations (not yet in the table):

- `FAKE_DNS` · for sotbox-side DNS resolvers reaching outside the honey set
- `FAKE_BANK_LOGIN` · credentials-style HTTPS landing pages
- `FAKE_SUPPLY_CHAIN` · package-manager-style update servers (npm, PyPI)

Each new persona is a one-line addition to `g_persona_table[]` plus a
new `PERSONA_*` enum tag in `persona_kind_t` (personae.c:12-19).

---

## 5. Operator Runbook

End-to-end walkthrough · what an operator sees from `sotos>` prompt
through Tier-0 → Tier-1 → Tier-2 → phantom round-trip.  All log lines
below are verbatim formats from the relevant source sites.

```
# Step 1 · Spawn python with strict pledge
sotos> python --pledge T_PYTHON_SANDBOX "exfil(badcode)"
[lucas] pledge mask applied · 0x107 (STDIO|RPATH|VMINFO)

# Step 2 · First violation → Tier-1
[pledge] pid=N violated · sysno=41 cat=0x80 not in 0x107 · promoting Tier 0->1 (rollback #1)
[functor] pid=N transition F_0 → F_1 (η^0→1)
[sentinel-ext] event pid=N kind=3 arg=41
sotos> sotinfo
# pid=N · tier=1 · pledge_violations=1 · cap_revoke_count=0 · phantom_redirects=0

# Step 3 · Second violation (no escalation yet)
[pledge] pid=N violated · sysno=42 cat=0x80 not in 0x107 · promoting Tier 0->1 (rollback #2)
sotos> sotinfo
# pid=N · tier=1 · pledge_violations=2

# Step 4 · Third violation → Tier-2 auto-escalation
[pledge] pid=N violated · sysno=41 cat=0x80 not in 0x107 · promoting Tier 0->1 (rollback #3)
[tier2-auto] pid=N · escalated to Tier-2 after 3 pledge violations
[functor] pid=N transition F_1 → F_2 (η^1→2)
sotos> sotinfo
# pid=N · tier=2 · pledge_violations=3 · phantom_redirects=0  (yet)

# Step 5 · sotbox sendto routes to phantom transparently
[gnet] pid=N tier=2 · sendto fd=4 len=64 routed to phantom (is_shadow)
[phantom-srv] persona=FAKE-C2 · pid=N dst=10.0.2.15:80 len=64
[phantom-srv]   → banner: HTTP/1.1 200 OK\r\nServer: nginx/1.18\r\n\r\n...
[phantom-srv]   → body: ACK 7d9a · NEXT-STAGE-PAYLOAD-URL: hxxp://shell.example/x.bin...
[orch] phantom response · pid=N body_len=88 queued
[sotnet-γ] queued recv · pid=N src=10.0.2.15:80 body_len=88

# Step 6 · sotbox recvfrom sees phantom payload
[sotnet-δ] PARK recvfrom pid=N fd=4 buf_size=4096 cslot=...
[recvfrom] pid=N delivered 88 bytes from 10.0.2.15:80
# python script believes it received from real C2

# Step 7 · Per-pid visibility
sotos> sotinfo
# pid=N · tier=2 · phantom_redirects=1
sotos> sentinel-log
# ... OPERATOR_PROMOTE + PLEDGE_VIOLATION events listed in the dashboard ring

# Step 8 · Operator dampens (optional reset)
sotos> clear N           # back to Tier-0
[functor] pid=N transition F_2 → F_0 (η^2→0)
```

The "I observed N times" thread that connects steps 2/3/4 is the only
counter the user has to watch: `pledge_violations` in `sotinfo`.  Once it
hits 3 the auto-promote line lands in the kernel log on the very next
dispatch tick.

---

## 6. What's NOT Auto-Promoting Yet

The trigger surface is intentionally narrow.  These are the candidates
that did not make this batch and the gap each one carries:

- **DNS_HIT** · honey-domain hits in `sotnet_dns_sentinel_notify`
  (`src/sotnet/dns.c:67`) fire with `pid=0` because the orch bootstrap
  thread is the one resolving names.  Auto-promotion needs per-pid
  attribution that traces back to the caller-sotbox; that requires
  threading a pid through `dns_resolve()` and is a multi-file change.

- **TCP_OPEN** · `tcp_audit_open` (`src/sotnet/tcp_audit.c:37`) has the
  same per-pid attribution gap · the connection-tracking struct knows
  remote/local addresses but not the originating sotbox.  Until that
  field exists, a TCP-OPEN-driven Tier-2 promotion would either misfire
  (promote pid=0) or have to fall back to a global rate-limit (which
  defeats per-sotbox deception).

- **CURVATURE** · the Ollivier-Ricci density rule in `src/sotfs/ricci.c`
  is audit-only today.  `SENTINEL_EV_CURVATURE` (sentinel/main.c:108-113)
  fires `RANSOMWARE` / `LATERAL` rule names but does not yet feed a
  trust-decay process at the LUCAS layer.  Until the metric stabilises
  on real workloads it would be premature to promote on it.

- **NET_PRECOMMIT ABORT** · `src/sentinel/main.c:68-105` currently
  enforces rate-limits by **dropping** the offending packet (decision=1
  = ABORT).  A clean follow-up is to convert ABORT into a redirect:
  same Tier-2 phantom path, but driven by the byte-rate threshold rather
  than by `pledge_violations`.  This composes naturally because Tier-2
  promotion is idempotent · `lucas_set_tier(st, 2)` on an already-Tier-2
  sotbox is a no-op apart from the log line suppression in functor.c:40.

The above list is the natural inbox for the next batch.

---

## 7. Counter Semantics Reference

Each counter below lives on `lucas_state_t` unless noted otherwise.  They
are the diagnostic vocabulary surfaced by `sotinfo`, `sentinel-log`, and
the kernel-log breadcrumbs above.

| Counter                | Scope        | Bumped at                                                                 | Bumped on                                          |
|------------------------|--------------|---------------------------------------------------------------------------|----------------------------------------------------|
| `pledge_violations`    | per-sotbox   | `src/lucas/dispatch.c:180`                                                | each pledge mask check failure                     |
| `cap_revoke_count`     | per-sotbox   | `src/lucas/handlers_net.c:320`                                            | Tier-1 deny gate fires (open/socket/connect/sendto)|
| `phantom_redirects`    | per-sotbox   | `src/sotnet/phantom.c:33` (Unit B from this batch)                        | each `phantom_record_redirect()` call              |
| `ghost_rollback_count` | per-sotbox   | `src/lucas/state.h:143` field · bumped at silenced-write sites            | Tier-1 silent-success writes                       |
| `ghost_drops` (total)  | **global**   | `src/sotnet/sotnet.c:420-429`                                             | Tier-1 sendto silent drops                         |

- `pledge_violations` is the trigger counter for this batch.  It is the
  only counter that drives an automatic functor transition today.
- `cap_revoke_count` is the v0.14.0 Tier-1 hardening counter from
  `docs/star-tier2-hardening.md` · it tracks deny-gate firings, not
  cap-revocations (no `seL4_CNode_Revoke` is involved · the name is
  legacy).
- `phantom_redirects` is the new Unit B counter visible in `sotinfo`.
- `ghost_rollback_count` and global `ghost_drops` predate the STAR work
  and represent the original deception path · they are listed here so
  the operator can distinguish "silenced write" from "redirected write"
  in post-incident review.

---

## 8. References

PR numbers for this batch (to be backfilled at merge time):

- **Unit A · TIER2-AUTO-ESCALATE** · `pledge_violations >= 3` → Tier-2 ·
  PR #TBD
- **Unit B · PER-PID-PHANTOM-COUNTER** · `phantom_redirects` per sotbox ·
  PR #TBD
- **Unit C · TIER2-AUTO-MEMO** · this document · PR #TBD

Related code:

- `src/lucas/dispatch.c:176-199` · pledge check + Tier-0→Tier-1 promotion
  + sentinel event
- `src/lucas/functor.c:19-48` · `F_2`/`is_shadow=true` + transition log
- `src/lucas/handlers_net.c:327-336` · `is_shadow` branch in `sendto`
  calling `phantom_record_redirect`
- `src/sotnet/phantom.c:72-95` · `phantom_record_redirect` body · bumps
  per-pid counter, sends `ORCH_OP_PHANTOM_REDIRECT`
- `src/net-phantom/personae.c:21-113` · persona table + `persona_dispatch`
- `src/orch/main.c:654-794` · orch handlers for `ORCH_OP_PHANTOM_RESPONSE`
- `src/sotnet/sotnet.c:455-524` · `sotnet_recv_enqueue` + pending-recv
  queue + wake hook
- `src/sentinel/main.c:60-105, 147-150` · sentinel event dispatch +
  `SENTINEL_EV_PLEDGE_VIOLATION` + `OPERATOR_PROMOTE`
- `include/orch/proto.h:43-44` · `SENTINEL_EV_*` constants

Related docs:

- `docs/star-tier1-demo.md` (v0.13.0) · companion walkthrough for Tier-1
  hardening (the layer just below this one)
- `docs/star-tier2-hardening.md` (v0.14.0) · cap-revoke audit · explains
  why "cap revoke" is behavioral rather than `seL4_CNode_Revoke`
- `docs/lucas-stub-audit.md` (PR #77) · original "auto-promote on
  repeated violation" open question that this batch closes

---

*End of memo.*

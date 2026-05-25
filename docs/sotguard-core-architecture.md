# sotGuard · Core Architecture ADR

> Status: ADR landing in v0.22.0 alongside sibling units **G1 (event bus)**
> and **G2 (policy engine)**. This document is the design record only ·
> no triggers are migrated in this batch (see §7 Migration path).

## 1. TL;DR

sotGuard centralizes the 7 currently-scattered STAR triggers into a single
normalized **event bus** plus a declarative **policy engine**. Today every
new trigger forces edits across 3-4 files in different subsystems (lucas,
sotnet, orch, sentinel-ext) and the rule body lives inline at the emit
site in `src/sentinel/main.c`. sotGuard collapses that fan-out into one
emit call (`sotguard_emit(ev)`) and one rule table (`policy_engine.c`).

The real unlock is **temporal correlation**: rules like _"recon followed
by exfil = Tier-2"_ are impossible to express against today's inline
counter-bump pattern because each handler only sees its own event.
sotGuard's per-pid context keeps the recon score, the burst-write
window, and the honey-read counter in one place, so a rule body can ask
_"did this pid read /etc/passwd in the last 100 ms?"_ before deciding
the response tier.

sotGuard is the foundation for v0.22+ scaling: composite rules,
live-dump on promotion (sibling F1/F2 work), and an operator-supplied
DSL all sit on top of the bus + engine pair this ADR specifies.

## 2. Today's pain

The current STAR pipeline has 7 trigger handlers, each living in its
own subsystem, each emitting a different `SENTINEL_EV_*` message-register
code, each with its rule body inline in `src/sentinel/main.c`. The
patterns are not consistent: some bump a per-pid counter, some carry a
severity field, some require a reply (NET_PRECOMMIT), some are fire-and-
forget. The result is a 3-4 file change per new trigger.

| # | Trigger              | Emit site                                                | Rule site (in `src/sentinel/main.c`) |
|---|----------------------|----------------------------------------------------------|--------------------------------------|
| 1 | `SENTINEL_EV_WRITE`  | `src/lucas/sentinel.c:44` (`sentinel_on_write`)          | `src/sentinel/main.c:250`            |
| 2 | pledge violation     | `src/lucas/dispatch.c:180` (`lucas_dispatch_call`, inline auto-promote to Tier-1, escalate to Tier-2 at `dispatch.c:197` when violations ≥ 3) | inline at emit site + ext sentinel   |
| 3 | `SENTINEL_EV_TCP_OPEN`     | `src/sotnet/tcp_audit.c:67`                        | `src/sentinel/main.c:268,292`        |
| 4 | `SENTINEL_EV_DNS_HIT`      | `src/orch/backends_sotnet.c:48`                    | `src/sentinel/main.c:176,211`        |
| 5 | `SENTINEL_EV_NET_PRECOMMIT`| `src/sotnet/sotnet.c:318`                          | `src/sentinel/main.c:68,119`         |
| 6 | `SENTINEL_EV_CURVATURE`    | `src/lucas/backends_sotfs.c:737`                   | `src/sentinel/main.c:140,164`        |
| 7 | `SENTINEL_EV_MSYSCALL`     | `src/lucas/fault_loop.c:199`                       | `src/sentinel/main.c:223,234`        |

### 2.1 Why this scales badly

Adding trigger #8 ("repeated mprotect-to-WX") today means:

1. Allocate a new `SENTINEL_EV_*` constant in the orch protocol header.
2. Add the emit site in whichever subsystem owns the event (e.g. a new
   helper in `src/lucas/handlers_mem.c`).
3. Add a new `else if (kind == SENTINEL_EV_MPROTECT_WX)` arm to the
   ~200-line `if`/`else if` cascade in `src/sentinel/main.c`.
4. Add per-pid state to the sentinel-ext tracker (separate struct), and
   in some cases mirror state inside `lucas_state_t`.

Two of those four touchpoints are inevitable (the emit site and the
rule body). The other two are accidental complexity that sotGuard
removes. The 200-line cascade in `src/sentinel/main.c` is the clearest
smoking gun: every new event spawns another arm in the same file, and
none of them can see each other's per-pid state without explicit cross
references.

### 2.2 What inline rule bodies cannot express

Each handler today only sees its own event. A handler in
`src/sentinel/main.c` for `SENTINEL_EV_TCP_OPEN` knows the connection
was non-local; it does NOT know whether the same pid read
`/etc/passwd` 50 ms ago. The natural rule _"reconnaissance followed
by exfiltration"_ is the textbook STAR Tier-2 signal, and today it is
inexpressible because there is no shared per-pid timeline.

The pledge-violation handler in `src/lucas/dispatch.c:197` already
shows the workaround: it stores `pledge_violations` directly in
`lucas_state_t` and checks `>= 3` inline. That works for one counter
in one subsystem. It does not generalize to "any 2 events of class A
followed by any event of class B within window W".

## 3. sotGuard architecture

The bus + engine pair sits between every emit site and the existing
STAR state machine (`ORCH_OP_PROMOTE_TIER` in `src/orch/main.c:375`).
Emit sites do **not** know which rules will read their events; rule
bodies do **not** know which subsystem produced an event. Both sides
see only the normalized `sg_event_t` struct.

```
   ┌────────────────────────────────────────┐
   │  LUCAS / orch / sotfs / sotnet hooks   │
   │  (handlers_*.c · dispatch.c · ricci.c) │
   └───────────────────┬────────────────────┘
                       │ sotguard_emit(ev)
                       ▼
   ┌────────────────────────────────────────┐
   │       sotGuard Event Bus               │
   │  (src/sotguard/event_bus.c · 256-slot  │
   │   ring buffer · single-producer)       │
   └───────────────────┬────────────────────┘
                       │ sotguard_engine_dispatch(ev)
                       ▼
   ┌────────────────────────────────────────┐
   │      sotGuard Policy Engine            │
   │  (src/sotguard/policy_engine.c · per-  │
   │   pid context + correlation rules)     │
   └───────────────────┬────────────────────┘
                       │ rule_result (tier, reason)
                       ▼
   ┌────────────────────────────────────────┐
   │  STAR State Machine                    │
   │  (orch ORCH_OP_PROMOTE_TIER · existing) │
   └────────────────────────────────────────┘
```

### 3.1 Data flow

1. **Emit.** A subsystem hook calls `sotguard_emit(&ev)` with a stack-
   allocated `sg_event_t`. The bus copies it into the ring's next slot.
2. **Drain.** The engine drains the ring in the orch fault loop's tail
   (between `seL4_Recv` returns). Drain is synchronous and bounded · it
   is NOT a separate thread.
3. **Dispatch.** For each drained event, `sotguard_engine_dispatch(ev)`
   updates the per-pid context, then walks each rule's match predicate
   against the updated context.
4. **Act.** On a rule fire, the engine returns `{tier, reason}` and
   orch issues the existing `ORCH_OP_PROMOTE_TIER` IPC. No new IPC
   contract; sotGuard is invisible to the rest of the system.

### 3.2 Where it physically lives

- `include/sotguard/event.h` · public event taxonomy (see §4).
- `include/sotguard/engine.h` · public per-pid context + rule API (see §5).
- `src/sotguard/event_bus.c` · ring buffer + emit/drain.
- `src/sotguard/policy_engine.c` · rule table + per-pid context table.

These four files are created in this batch (v0.22.0) as **empty
infrastructure**. No emit site is wired up yet · that begins in v0.22.1
(see §7).

## 4. Event type taxonomy

Defined in `include/sotguard/event.h`. The taxonomy is intentionally
narrower than the existing `SENTINEL_EV_*` codes · we collapse subsystem-
specific events ("CURVATURE", "TCP_OPEN") into category-level events
("FS read graph anomaly", "Net connect") so rule bodies aren't coupled
to which detector noticed the event.

| Symbol                  | Carries                            | Maps from today's event(s)            |
|-------------------------|------------------------------------|---------------------------------------|
| `SG_EV_FS_READ`         | pid, path-hash, byte-count         | (new · drives recon scoring)          |
| `SG_EV_FS_WRITE`        | pid, path-hash, byte-count, ts     | `SENTINEL_EV_WRITE`                   |
| `SG_EV_FS_OPEN`         | pid, path-hash, flags              | (new · drives recon scoring)          |
| `SG_EV_NET_CONNECT`     | pid, dst-ip, dst-port, family      | `SENTINEL_EV_TCP_OPEN`                |
| `SG_EV_NET_SEND`        | pid, cumulative-bytes, dst-ip      | `SENTINEL_EV_NET_PRECOMMIT`           |
| `SG_EV_NET_RECV`        | pid, byte-count, src-ip            | (new · feeds composite exfil rules)   |
| `SG_EV_DNS_LOOKUP`      | pid, qname-hash, honey-flag        | `SENTINEL_EV_DNS_HIT`                 |
| `SG_EV_PLEDGE_VIOL`     | pid, sysno, requested-cat          | `SENTINEL_EV_PLEDGE_VIOLATION`        |
| `SG_EV_FAULT_SYSCALL`   | pid, rip, sysno                    | `SENTINEL_EV_MSYSCALL`                |
| `SG_EV_RICCI_RANSOM`    | pid, rule-id, severity             | `SENTINEL_EV_CURVATURE` (ransom rule) |
| `SG_EV_RICCI_LATERAL`   | pid, rule-id, severity             | `SENTINEL_EV_CURVATURE` (lateral)     |
| `SG_EV_HONEY_READ`      | pid, honey-path-id                 | (new · operator-planted bait)         |

### 4.1 Why split CURVATURE into RANSOM / LATERAL

Today `SENTINEL_EV_CURVATURE` carries a `rule-name` string that the
sentinel rule body string-compares to decide what to do. That works
but bakes the detector's vocabulary into the response logic. sotGuard
splits curvature into two semantic categories so rules can match on
intent (ransom vs lateral) without knowing the ricci.c rule names.

### 4.2 Why HONEY_READ is its own event

A read of `/etc/passwd` is not necessarily a honey hit · in Tier-0 the
file is served verbatim. The HONEY_READ event fires only when LUCAS's
Tier-2 mirror-phantom path served diverted honey content (see
`src/lucas/handlers_fs.c:54,250` for the existing honey-tracking
hook). Distinguishing the bait-eaten case from the plain read case is
a precondition for the "bait worked" rule in §6.3.

## 5. Per-pid context

Defined in `include/sotguard/engine.h`. The context is a small struct
keyed by `fake_pid`, allocated lazily on first event for that pid.
Mirrors the per-`lucas_state_t` counters that today live scattered
across `pledge_violations`, `write_count`, `msyscall_violations`,
`curvature_alerts` etc., but with a single owner.

```c
typedef struct sg_ctx {
    uint32_t fake_pid;

    /* §6.1 RECON_EXFIL */
    uint32_t recon_score;       /* accumulates from FS_READ on sensitive paths */
    uint64_t last_recon_ts;     /* timestamp of last recon-classified read */

    /* §6.2 BURST_WRITES */
    uint32_t burst_writes;      /* count of writes within current 1-ms window */
    uint64_t last_write_ts;     /* timestamp of last FS_WRITE (resets burst) */

    /* §6.3 HONEY_BAITED */
    uint32_t honey_reads;       /* increments on every HONEY_READ */

    /* Catch-all rolling counters (mirror today's lucas_state fields) */
    uint32_t pledge_viols;
    uint32_t msyscall_viols;
    uint32_t curvature_alerts;
    uint32_t dns_honey_hits;

    /* Promotion record (for idempotency of rule fires) */
    uint8_t  promoted_tier;     /* highest tier promoted so far */
    uint64_t promoted_ts;
} sg_ctx_t;
```

### 5.1 recon_score

Accumulates from reads of paths that an attacker probes during
reconnaissance: `/etc/passwd`, `/etc/shadow`, `/proc/self/maps`,
`/proc/net/tcp`, `~/.ssh/`. The path-hash carried on `SG_EV_FS_READ`
is checked against a static recon-path table; on hit, `recon_score`
gets a weighted bump (passwd = 3, shadow = 5, maps = 2, etc.).

The score decays on a wall-clock basis · entries older than 5 seconds
do not count. This makes the recon→exfil rule fire only on tight
sequences, not on programs that genuinely read `/etc/passwd` once at
startup and then minutes later open a network connection for unrelated
reasons.

### 5.2 burst_writes

The classic ransomware fingerprint: thousands of small file writes in
milliseconds as the attacker walks the filesystem encrypting everything.
On every `SG_EV_FS_WRITE`, the engine checks `(ev.ts - ctx->last_write_ts)
< 1_000_000` (1 ms in ns). If so, `burst_writes++`; else,
`burst_writes = 1`. The 1-ms window is empirically chosen · slower than
a real ransomware burst, faster than a normal write-heavy workload
(e.g. log rotation).

### 5.3 last_write_ts

The timestamp anchor for §5.2's burst detection. Stored separately
from the in-flight event so a rule body can read it without re-deriving
from the event stream.

### 5.4 honey_reads

Increments on every `SG_EV_HONEY_READ`. The bait-eaten threshold (≥2)
is intentionally low because the legitimate sotBox **never** reads a
honey path · honey paths are operator-planted and shadow only Tier-2
sotBoxes (see `docs/star-net-deception-complete.md` for the planting
mechanism). Two reads is statistically conclusive that the operator's
deception worked.

## 6. Sample correlation rules

The initial rule table in `src/sotguard/policy_engine.c` ships with
three correlation rules. None of these can be expressed under today's
inline architecture · they exist specifically to demonstrate the
sotGuard unlock.

### 6.1 `SG_RULE_RECON_EXFIL`

> _Read `/etc/passwd` (or other sensitive path) AND THEN connect to a
> non-local IP within the recon-decay window → promote to Tier-2 instantly._

```
match: ev.kind == SG_EV_NET_CONNECT
       && ev.dst_ip is non-local
       && ctx.recon_score >= 3
       && (ev.ts - ctx.last_recon_ts) < 5_000_000_000   /* 5 s */
result: promote to Tier-2; reason = "recon-exfil"
```

Composite by construction: needs BOTH the FS_READ event (already
processed, leaving its mark in `recon_score`) AND a fresh
NET_CONNECT. Inline architecture today cannot express this because
the TCP_OPEN handler in `src/sentinel/main.c:268` has no way to ask
"did this pid read /etc/passwd recently?".

### 6.2 `SG_RULE_BURST_WRITES`

> _More than 10 writes in less than 1 ms → promote to Tier-1
> (ransomware burst signature)._

```
match: ev.kind == SG_EV_FS_WRITE && ctx.burst_writes > 10
result: promote to Tier-1; reason = "ransomware-burst"
```

Today's `SENTINEL_EV_WRITE` handler in `src/sentinel/main.c:250`
counts cumulative writes only and uses a threshold of 5 over the
sotbox's lifetime. A long-running well-behaved sotBox accumulates
5 writes in seconds, not microseconds, but trips the same threshold.
The temporal burst dimension is what distinguishes "log rotation" from
"encrypting files" and is what the inline path cannot see.

### 6.3 `SG_RULE_HONEY_BAITED`

> _Two or more honey-file reads → promote to Tier-2 (operator's bait
> worked)._

```
match: ev.kind == SG_EV_HONEY_READ && ctx.honey_reads >= 2
result: promote to Tier-2; reason = "honey-baited"
```

Honey reads are already tracked at the LUCAS layer
(`src/lucas/handlers_fs.c:54,250`) but the count is not propagated
to the rule layer. Today the only way to react to a honey read is
inline at the divert site, and the divert site doesn't have any
notion of "second hit" without explicit per-pid state.

## 7. Migration path for existing triggers

sotGuard ships in phases. v0.22.0 lands the infrastructure ONLY ·
no behavior change. Existing triggers continue to fire through their
existing paths. The migration is intentionally incremental so we can
A/B compare each step.

### Phase 1 · v0.22.0 (this batch)

- Land `src/sotguard/event_bus.c` and `src/sotguard/policy_engine.c`.
- Land `include/sotguard/event.h` and `include/sotguard/engine.h`.
- Land this ADR.
- **Zero triggers migrated.** Existing 7 triggers continue to use
  their existing paths unchanged.

### Phase 2 · v0.22.1

- Migrate `SENTINEL_EV_WRITE`:
  - `sentinel_on_write` in `src/lucas/sentinel.c:24` emits
    `SG_EV_FS_WRITE` instead of (or alongside) the existing
    `ORCH_OP_SENTINEL_EVENT` IPC.
  - Burst-write rule (§6.2) fires from the new path.
  - Inline cumulative-write check in `src/sentinel/main.c:250` is
    left as a fallback for one release, then removed in Phase 4.

### Phase 3 · v0.22.2

Migrate the remaining 6 triggers in order of complexity:

| Order | Event                       | Notes                                              |
|-------|-----------------------------|----------------------------------------------------|
| 1     | `SENTINEL_EV_PLEDGE_VIOLATION` | Simple counter; mirrors `pledge_viols` in ctx.  |
| 2     | `SENTINEL_EV_MSYSCALL`         | Simple counter; mirrors `msyscall_viols`.       |
| 3     | `SENTINEL_EV_TCP_OPEN`         | Becomes `SG_EV_NET_CONNECT` · also feeds §6.1.  |
| 4     | `SENTINEL_EV_DNS_HIT`          | Becomes `SG_EV_DNS_LOOKUP`.                     |
| 5     | `SENTINEL_EV_NET_PRECOMMIT`    | Reply-required; needs special-case in engine.   |
| 6     | `SENTINEL_EV_CURVATURE`        | Split into RICCI_RANSOM / RICCI_LATERAL.        |

### Phase 4 · v0.22.3

- Delete the inline-trigger arms from `src/sentinel/main.c` (the
  ~200-line `if`/`else if` cascade).
- Delete the inline auto-promote at `src/lucas/dispatch.c:197`.
- `src/sentinel/main.c` becomes a thin wrapper that forwards every
  inbound IPC into `sotguard_emit()`.

## 8. Forward look · what sotGuard unlocks

### 8.1 Composite rules

Today's inline triggers cannot express _"A followed by B"_ because the
B-handler does not see A's per-pid state. sotGuard's per-pid context
plus event timestamps make this trivial · §6.1 is the worked example.
Other rules that become easy:

- **Lateral movement.** SSH/RDP-style connect AFTER reading
  `~/.ssh/known_hosts`.
- **Privilege-escalation probe.** Repeated `setuid` syscall faults
  AFTER a curvature alert from `ricci.c`.
- **Stealth exfil.** Many small NET_SENDs each below the precommit
  threshold but cumulating past it.

### 8.2 Live-dump on promotion (sibling F1 / F2 work)

When a rule fires, the policy engine returns `{tier, reason}` to orch.
Sibling units F1 and F2 (heap snapshotter, live-dump pipeline) need a
single trigger point to subscribe to · the engine's promotion
callback is that point. The engine fires "dump heap NOW" on
promotion as a side-effect alongside `ORCH_OP_PROMOTE_TIER`.

### 8.3 Operator-supplied DSL

The rule table in `src/sotguard/policy_engine.c` is C today. A future
ADR could expose a tiny declarative DSL · YAML or s-expressions · so
operators can add rules without recompiling. Because every rule
already reduces to "match predicate against `sg_event_t` and `sg_ctx_t`,
emit result", the C-to-DSL translation is mechanical. This ADR
deliberately does NOT define the DSL · we want one release of
production data on the C table before locking the DSL surface.

### 8.4 Audit-trail unification

Every rule fire writes a normalized `{ts, pid, rule-id, reason}` log
line through one path. Today the audit logs are scattered across
`[sentinel]`, `[tier2-auto]`, `[pledge]`, `[msyscall]`,
`[ricci-autopromote]` prefixes from 5 different subsystems. The forensic
timeline reconstruction work in `docs/star-tier2-hardening.md` becomes
substantially easier when the timeline is single-stream.

## 9. Lock-free / single-producer rationale

orch is a single-threaded fault loop (`src/orch/fault_loop.c:27`:
`while (sotbox_alive_count() > 0) { ... seL4_Recv(...) ... }`). There
is no thread-level contention on the bus: every emit happens on the
same kernel thread that drains the ring. This admits the simplest
possible bus design:

- **Single-producer / single-consumer ring**, 256 slots, cache-line-
  aligned. No CAS, no mutex, no memory barrier · just `head` and
  `tail` indices owned by the same thread.
- **O(1) per emit** · stamp the slot, bump `head`.
- **O(rules) per drain** · the rule table is short (3-12 entries
  expected over the v0.22 series); linear scan is fastest.
- **O(1) per ctx lookup** · `fake_pid` is a small dense integer; the
  ctx table is a direct-indexed array sized by `MAX_SOTBOXES`.

If orch ever becomes multi-threaded (no plan to · sotOs's whole
correctness story rests on single-threaded fault arbitration), the
ring's producer side would need atomic head bumps. The consumer side
remains single-threaded by definition (only the engine drains).

### 9.1 Backpressure

The ring is 256 slots. At a sustained emit rate of 1 event per syscall
fault, and a fault-loop drain rate that matches (one drain per
`seL4_Recv` return), the ring stays well under 10 slots in normal
operation. Overflow is treated as a fatal bug · we will log and
abort. Sustained >256-event backlog implies orch is stuck somewhere
upstream, which is itself a P0 to investigate.

### 9.2 Why not a queue per pid

A per-pid queue would let one runaway sotBox drown out events from
others. The single ring with FIFO drain gives every sotBox fair
visibility, and the per-pid context (which IS per-pid) carries all
the temporal state that matters. The bus is just a transport.

## 10. References

### Sibling units (this release wave)

- **G1** · event bus implementation (`src/sotguard/event_bus.c`).
- **G2** · policy engine implementation (`src/sotguard/policy_engine.c`).
- **F1 / F2** · live-dump pipeline · the engine's promotion callback
  becomes the F1 hook.

### Existing trigger code paths

- `src/lucas/sentinel.c:24-58` · `sentinel_on_write` ·
  `SENTINEL_EV_WRITE` emit.
- `src/lucas/dispatch.c:167-209` · `lucas_dispatch_call` · pledge
  violation counter + inline Tier-1/Tier-2 auto-promote.
- `src/sotnet/tcp_audit.c:67` · `SENTINEL_EV_TCP_OPEN` emit.
- `src/orch/backends_sotnet.c:48` · `SENTINEL_EV_DNS_HIT` emit.
- `src/sotnet/sotnet.c:318` · `SENTINEL_EV_NET_PRECOMMIT` emit.
- `src/lucas/backends_sotfs.c:713-737` · `SENTINEL_EV_CURVATURE` emit.
- `src/lucas/fault_loop.c:172-199` · `SENTINEL_EV_MSYSCALL` emit.
- `src/sentinel/main.c:42-297` · the 200-line `if`/`else if` cascade
  this ADR is designed to retire.
- `src/orch/main.c:375` · `ORCH_OP_PROMOTE_TIER` · the STAR state
  machine entry point sotGuard hands off to.
- `src/orch/fault_loop.c:27` · the single-threaded fault loop the
  bus design relies on.

### Related documents

- `docs/star-tier1-demo.md` · operator walkthrough of Tier-0/1/2
  semantics. sotGuard does not change the tier model · it changes
  who decides the promotion.
- `docs/star-tier2-auto-promote.md` · the existing auto-promote
  policy. Phase 4 of §7 retires this path.
- `docs/star-net-deception-complete.md` · honey-domain and
  phantom-server wiring. `SG_EV_HONEY_READ` and the DNS_LOOKUP
  honey-flag both originate here.
- `docs/star-curvature-autopromote.md` · the curvature → tier
  promotion rule that sotGuard absorbs and splits (§4.1).
- `docs/star-tier2-hardening.md` · forensic-timeline work that
  benefits from sotGuard's unified audit stream (§8.4).

# sotGuard · Migration Plan Phase 2-4 ADR

> Status: ADR · pure docs · companion to the v0.23.0 sotGuard wiring batch.
> Sibling units **SG-FS / SG-NET / SG-FAULT** (Phase 2 emit instrumentation)
> and **SG-POLICY** (Phase 3 pump tick) land beside this memo. Phase 4 is
> aspirational · this ADR scopes the contract that future per-trigger
> migrations must satisfy.

**Date:** 2026-05-25
**Companion documents:** `docs/sotguard-core-architecture.md`,
`docs/sotguard-forensic-capability.md`.

---

## 1. Background & motivation

### 1.1 What v0.22.0 shipped

v0.22.0 landed the sotGuard library as **infrastructure only**:

- `include/sotguard/event.h` · 13-variant event taxonomy + 256-slot
  single-producer lossy ring (`sotguard_emit`, `sotguard_recent`).
- `include/sotguard/engine.h` · per-pid context table + 3-rule policy
  engine (`SG_RULE_RECON_EXFIL`, `SG_RULE_BURST_WRITES`,
  `SG_RULE_HONEY_BAITED`).
- `src/sotguard/event_bus.c` · ring buffer implementation.
- `src/sotguard/policy_engine.c` · rule table + per-pid context.

The library compiles, links, and unit-tests cleanly. It is **not wired
to any binary** · no emit site, no consumer. `nm libsotos-sotguard.a`
shows all symbols defined; `nm orch.elf` shows none of them referenced.

The core architecture ADR (`docs/sotguard-core-architecture.md`) names
this gap explicitly · §7 _Migration path_ commits to Phases 2-4 in
follow-up releases. This memo is the concrete plan for Phases 2-4.

### 1.2 The fragmentation problem

There are 7 inline trigger sites in the LUCAS / orch / sotNet / sotFS
subsystems that today make Tier-promotion decisions directly. Each
site:

1. Increments a per-sotbox counter stored in `lucas_state_t`
   (`write_count`, `pledge_violations`, `msyscall_violations`,
   `curvature_alerts`).
2. Compares against an inline threshold (`> 100`, `>= 3`, `prev == 0`).
3. Either calls `lucas_set_tier(st, N)` directly OR sends a
   `SENTINEL_EV_*` IPC to the external sentinel process, which runs
   its own rule body and replies with a tier verdict.

Adding a new rule means touching every file that produces an event of
that class · the protocol header, the producer site, the sentinel-ext
arm, and the per-sotbox state struct.  The 200-line `if`/`else if`
cascade in `src/sentinel/main.c` is the visible artefact, but the
deeper issue is that **no rule body sees more than one event class**.
Composite rules ("recon then exfil", "honey-DNS then connect", "small
NET_SENDs cumulating") are inexpressible against this architecture.

### 1.3 Goal

Centralize promotion decisions in the policy engine **without
breaking the existing demo trail**. v0.22.0 deliberately did not link
the library; v0.23.0 wires it as an _observer_ alongside the existing
sentinel-ext IPC. Phase 4 retires the inline decisions one at a time,
each guarded by a smoke-suite pass.

The migration is incremental on purpose: every trigger keeps its
inline behaviour until the equivalent rule has been demonstrated to
fire on the same demo input. The `scripts/demo/agent_deception.py`
runbook is the regression harness (see §4.4).

---

## 2. Phase definitions

### Phase 1 · v0.22.0 (DONE)

- Land the bus + engine + 3 sample rules.
- Land the core architecture ADR + forensic capability ADR.
- Zero emit sites wired.  Zero behaviour change.

### Phase 2 · v0.23.0 (this batch)

**Goal: observability.** Every existing inline trigger emits a
`sotguard_event_t` record into the bus _alongside_ its existing
sentinel-ext IPC call. The inline promotion decision stays as-is ·
the bus is a parallel observer, not yet a decider.

Sibling units in this batch:

- **SG-FS** · wires `SG_EV_FS_WRITE` (sentinel.c), `SG_EV_PLEDGE_VIOL`
  (dispatch.c), `SG_EV_RICCI_RANSOM` / `SG_EV_RICCI_LATERAL`
  (backends_sotfs.c), and `SG_EV_FAULT_SYSCALL` (fault_loop.c).
- **SG-NET** · wires `SG_EV_NET_CONNECT` (tcp_audit.c),
  `SG_EV_DNS_LOOKUP` (dns.c), and `SG_EV_NET_SEND` (sotnet.c).
- **SG-FAULT** · sits in the LUCAS fault-loop tail; ensures
  `sotguard_event_init()` is called at orch startup and that emits
  are safe to call from the syscall handler path.

**Acceptance:** `nm orch.elf | grep sotguard_emit` shows non-zero
references; smoke 46/46 still passes; `sotguard_total_emitted()`
reports a non-zero count after a single `agent_deception.py` demo
run.

### Phase 3 · v0.23.0 (this batch)

**Goal: policy engine running, verdicts logged.** A new orch-side
pump (`sotguard_pump_tick`) drains the ring on a periodic cadence,
feeds each event into `sotguard_engine_eval`, and **logs** verdicts.
No promotion side-effect.

Sibling unit:

- **SG-POLICY** · adds `sotguard_pump_tick(void)` to the orch fault
  loop. Cadence: once per 100 fault-loop iterations (see §4.1 for
  the rate-vs-window math).  Verdicts go to the `[sotguard]` audit
  prefix only.

**Acceptance:** `nm orch.elf | grep sotguard_pump_tick` shows a
reference; default boot prints `[sotguard] init · ring=256 rules=3`;
no `[sotguard] PROMOTE` lines fire during the smoke suite (the
sample rules require composite predicates that the existing demos
do not yet trigger).

### Phase 4 · future · documented here, not implemented in this batch

**Goal: retire inline promotions in favour of policy-engine
verdicts.** Per-trigger migration · §3 below is the per-row plan.

The migration unit-of-work is one inline decision at a time. Each
migration goes through the 5 steps in §3.1; smoke must pass after
each.  Phase 4 is **not** a single batch · it is a release-by-
release retirement schedule that spans v0.24 → v0.27 (rough · the
schedule is not committed to here, only the per-trigger contract).

---

## 3. Per-trigger migration table (Phase 4)

The 7 inline trigger sites and their target sotGuard rules.  "NEW
rule" entries are aspirational · these rule names do not yet exist
in `include/sotguard/engine.h` and would land in their own follow-up
batches alongside the per-trigger Phase 4 work.

| Trigger             | File:line                              | Event in Phase 2          | Current logic                                                       | Target rule (Phase 4)              |
|---------------------|----------------------------------------|---------------------------|----------------------------------------------------------------------|------------------------------------|
| `write_count`       | `src/lucas/sentinel.c:24-58`           | `SG_EV_FS_WRITE`          | in-orch fallback `>100 → Tier-1`; external sentinel threshold=5      | `SG_RULE_BURST_WRITES` (existing)  |
| `pledge_violations` | `src/lucas/dispatch.c:167-220`         | `SG_EV_PLEDGE_VIOL`       | `1-2 → Tier-1`, `>=3 → Tier-2`                                       | NEW · `SG_RULE_PLEDGE_ESCALATE`    |
| `TCP_OPEN`          | `src/sotnet/tcp_audit.c:38-75`         | `SG_EV_NET_CONNECT`       | audit-only (no inline promote); sentinel-ext decides                 | participates in `SG_RULE_RECON_EXFIL` |
| `DNS_HIT`           | `src/sotnet/dns.c:58-77`               | `SG_EV_DNS_LOOKUP`        | audit-only (honey domain → notify; sentinel-ext promotes)            | NEW · `SG_RULE_HONEY_DNS`          |
| `NET_PRECOMMIT`     | `src/sotnet/sotnet.c:310-330`          | `SG_EV_NET_SEND`          | sync gate (COMMIT/ABORT/PHANTOM from sentinel-ext)                   | external gate stays for now        |
| `CURVATURE`         | `src/lucas/backends_sotfs.c:710-745`   | `SG_EV_RICCI_RANSOM` / `SG_EV_RICCI_LATERAL` | inline counter-increment + sentinel-ext decision  | NEW · `SG_RULE_RICCI_PROMOTE`      |
| `MSYSCALL`          | `src/lucas/fault_loop.c:189-205`       | `SG_EV_FAULT_SYSCALL`     | single-fire `prev == 0` gate; counter-only beyond                    | NEW · `SG_RULE_SHELLCODE`          |

### 3.1 Per-trigger migration steps (apply to each row)

For each trigger, Phase 4 follows the same 5 steps in order:

1. **Land the rule.** Add the target rule to `policy_engine.c` (and
   its enum tag to `engine.h` for any NEW rule). Unit-test the rule
   in isolation by feeding a synthetic event sequence through
   `sotguard_engine_eval`.
2. **Decouple emit from promote.** The producer site keeps emitting
   the event into the bus (already done in Phase 2). The inline
   promotion call (`lucas_set_tier`) stays for now.
3. **Move the promote into the pump.** When `sotguard_pump_tick`
   sees the new rule fire, it acts on the verdict by promoting the
   targeted sotbox · concretely, the pump (which lives in orch) calls
   into liblucas's `lucas_set_tier` for the pid carried in
   `sg_rule_result_t.pid`.  The inline call is now duplicated; both
   paths converge on the same `lucas_set_tier` and the second call
   is a no-op when the sotbox is already at the target tier.
4. **Run the smoke suite.** `just smoke` must report 46/46. If the
   pump-driven promotion fires _before_ the inline call on the
   target demo, the inline call becomes a no-op (sotbox is already
   at the target tier) · this is the success case. If the pump
   misses, regress and re-tune.
5. **Delete the inline counter and check.** Remove the trigger-
   specific field from `lucas_state_t` (e.g. `write_count`,
   `pledge_violations`). Re-run smoke. If green, the migration is
   complete for that row.

### 3.2 A note on per-pid context field names

The v0.22.0 `sotguard_pid_ctx_t` in `include/sotguard/engine.h` ships
with only five rule-supporting fields (`recon_score`, `burst_writes`,
`last_write_ts`, `honey_reads`, plus `pid` / `in_use`).  The
aspirational struct in the core ADR (`docs/sotguard-core-architecture.md`
§5) names that struct `sg_ctx_t` and lists additional fields ·
`pledge_viols`, `msyscall_viols`, `curvature_alerts`,
`dns_honey_hits`, `promoted_tier`.  Those fields do **not** exist
today.

The migration steps below reference the aspirational names for
clarity.  Adding a NEW rule from §3 implies adding the matching
field to `sotguard_pid_ctx_t` first, in the same batch as the rule.
The struct is exposed in a public header but the table is internal,
so the field add is non-breaking.

### 3.3 Row-specific notes

#### `write_count` → `SG_RULE_BURST_WRITES`

The existing rule already exists in v0.22.0 · `policy_engine.c` ships
with the burst-window predicate (`>10 writes in <1ms`).  The migration
is the simplest of the seven because the rule body is already written.
The main work is re-tuning the threshold: today's in-orch fallback
fires at `write_count > 100` cumulative, the external sentinel-ext at
`> 5` cumulative, and the new rule at `>10 in <1ms` burst.  Phase 4
must confirm the burst threshold catches `agent_deception.py` Stage 3
(the synthetic ransomware loop) before deleting the cumulative path.

#### `pledge_violations` → NEW `SG_RULE_PLEDGE_ESCALATE`

The two-step ladder (`1-2 → Tier-1`, `>=3 → Tier-2`) cannot be
expressed as a single threshold.  The new rule needs to inspect
`ctx->pledge_viols` and return one of two `target_tier` values
(1 or 2) depending on the count.  Today's pledge handler already
mirrors the counter into `lucas_state_t.pledge_violations`; Phase 4
moves the mirror into `sg_ctx_t.pledge_viols`.

The `reason` string for the Tier-1 fire should match today's
`[pledge] pid=N violated · ...` line for log-format compatibility ·
operators have demo scripts that grep on this prefix.

#### `TCP_OPEN` → `SG_RULE_RECON_EXFIL`

`TCP_OPEN` is audit-only at the inline site (no promote).  The
promotion today comes from sentinel-ext correlating the open with
prior `SENTINEL_EV_TCP_OPEN_RECON` reads.  Phase 4 routes the same
correlation through `SG_RULE_RECON_EXFIL` (which already exists in
v0.22.0) and lets `SG_EV_FS_READ` events from the reconnaissance
side feed `ctx->recon_score`.

Caveat: today's recon detection is in sentinel-ext, not in LUCAS.
Phase 4 must add `SG_EV_FS_READ` emit at the LUCAS read handler
(file: `src/lucas/handlers_fs.c`, function `lucas_sys_read`).
Without that emit, the rule has no recon side to fire on.

#### `DNS_HIT` → NEW `SG_RULE_HONEY_DNS`

The DNS path is honey-domain-specific.  Every successful
`dns_lookup` for a seeded honey domain calls
`sotnet_dns_sentinel_notify`, which sends `SENTINEL_EV_DNS_HIT`
to sentinel-ext, which promotes the calling pid (when attributable)
to Tier-2.  The migration moves the "any honey-DNS hit promotes
Tier-2 for attributable pids" rule into `SG_RULE_HONEY_DNS`.

Caveat: pid attribution is incomplete in v0.22 · DNS hits without
an attributable caller pid (boot-time DNS, asynchronous resolver
threads) must be ignored by the rule, not promoted to pid 0.  The
rule body should early-return when `ev->pid == 0`.

#### `NET_PRECOMMIT` → external gate stays

`NET_PRECOMMIT` is synchronous: `sotnet_send` blocks waiting for
the sentinel-ext decision (`COMMIT` / `ABORT` / `PHANTOM`).  Moving
that decision into the policy engine would require either:

1. Making `sotguard_engine_eval` capable of returning a synchronous
   "redirect" verdict (changes the API from observe-only to
   sometimes-sync), or
2. Running the engine in a separate thread (defeats the
   single-producer ring design).

Neither is justified yet.  The phantom-redirect path through
sentinel-ext works · the migration plan explicitly **keeps the
external gate** and lets the bus emit `SG_EV_NET_SEND` for audit /
correlation only.

If a future composite rule needs to react to NET_SEND patterns,
the rule fires asynchronously (next pump tick) and promotes the
sotbox for the _next_ send, not the current one.

#### `CURVATURE` → NEW `SG_RULE_RICCI_PROMOTE`

The curvature events are already split (`RANSOM` / `LATERAL`) in
the v0.22.0 event taxonomy.  Today both feed into a single
sentinel-ext arm at `src/sentinel/main.c:140` that promotes to
Tier-2 when severity exceeds an inline constant.

The new rule reads `ev->detail.ricci.severity` and the rule_kind
discrimination is implicit in the event type.  Tier mapping:
ransomware → Tier-2; lateral → Tier-1 (lateral is suspicious but
not yet exfil-conclusive).  The inline counter
`lucas_state_t.curvature_alerts` becomes `sg_ctx_t.curvature_alerts`.

#### `MSYSCALL` → NEW `SG_RULE_SHELLCODE`

The single-fire `prev == 0` gate is the cleanest of the seven · it
already separates the first-hit alert from subsequent counter-only
updates.  The first-hit semantic carries cleanly into a rule: fire
the verdict the first time `ctx->msyscall_viols` transitions from
0 to 1, ignore subsequent events.

Caveat: `prev == 0` is per-sotbox; the policy engine's context table
keys on pid, so the semantics map 1:1.  No threshold tuning needed.

---

## 4. Risks

### 4.1 The lossy ring · rate-vs-window arithmetic

The bus is 256 slots and the pump cadence is "every 100 fault-loop
iterations".  At sustained 1 event per fault, between pump ticks
the ring accumulates ~100 events · well under the 256 capacity.

Worst-case bursts:

- `agent_deception.py` Stage 3 (synthetic ransomware) emits ~50 writes
  in a tight loop.  Even concurrent with stage-1 recon reads, total
  is <150 events in the gap between two pump ticks.  Safe.
- The `BURST_WRITES` rule itself fires on >10 writes in <1ms.  If
  the producer rate sustained that, 256 slots covers 25ms of history,
  which is the right window for the rule (the rule's predicate is
  the burst _itself_, not historical context).
- Path-traversal attacks emitting `FS_OPEN` per inode could exceed
  100 events between ticks.  Mitigation: tighten the pump cadence
  (every 20 iterations) once the rule body fires on this pattern.
  Not a v0.23.0 concern.

Rules MUST be tolerant of dropped tail entries.  The 3 existing
sample rules all operate on per-pid context counters, not on a
full event history scan, so they are inherently tolerant.  Future
rules that DO scan history must call `sotguard_recent(out, N)`
and check the returned count against `want` to detect drops ·
the bus does not signal overflow on read.

### 4.2 Out-of-order observation

The bus is single-producer (the orch fault loop is single-threaded ·
see core ADR §9). Events are inserted in producer order.  The
consumer (pump tick) reads in ring order (newest-first via
`sotguard_recent`), which is producer-order-reversed.  No reordering
between producer insertion and consumer read.

Caveat: `timestamp` is per-emit monotonic, NOT wall-clock.  Rules
that compare timestamps across events get a correct relative
ordering but cannot reason about absolute time.  Decay rules like
"recon_score expires after 5 seconds" need a real clock · either
mix in `sel4_get_time_ms()` at emit or rely on event-count decay
("entries older than 1000 events").  The forensic-capability ADR
defers this to a future batch.

### 4.3 Synchronous gates · NET_PRECOMMIT

Today `src/sotnet/sotnet.c:314-326` does:

```
seL4_CPtr sentinel_ep = orch_get_sentinel_ep();
int decision = 0;
if (sentinel_ep != 0) {
    /* ... set MRs ... */
    seL4_MessageInfo_t reply_info =
        seL4_Call(sentinel_ep, ...);   /* blocks until sentinel replies */
    if (seL4_MessageInfo_get_length(reply_info) > 0) {
        decision = (int)seL4_GetMR(0);
    }
}
if (decision == 2) phantom_record_redirect(...);
```

The network thread (well · network code path in the single orch
thread) blocks on the sentinel-ext reply.  Moving this gate into
the policy engine would change the latency profile and the failure
mode (engine crash → packet stuck).  This ADR commits to **keeping
the external gate** for the synchronous path.  The bus emit is
audit-only.

Rationale: the sentinel-ext IPC is the existing source of truth and
has been demo-verified end-to-end (Phase 3-D · `docs/star-net-deception-complete.md`).
Risking that path for a refactor in the same batch is not justified.
If the gate _is_ moved later, the migration follows a separate ADR
that addresses the timeout / engine-down semantics explicitly.

### 4.4 Test debt · demo-tuned thresholds

The inline thresholds today (`write_count > 100` in-orch, `> 5`
sentinel-ext, `pledge_violations >= 3`, etc.) are tuned against the
`scripts/demo/agent_deception.py` end-to-end demo (5 stages, 7
triggers).  See `docs/demo-agent-deception-runbook.md` for the
stage-by-stage walk-through.

Phase 4 retunes:

- `SG_RULE_BURST_WRITES` must fire on Stage 3 (ransomware loop)
  before the in-orch fallback at `write_count > 100` would.
- `SG_RULE_PLEDGE_ESCALATE` must fire on Stage 2 (pledge probe)
  with the same 1-2-then-3 ladder.
- `SG_RULE_RECON_EXFIL` must fire on Stage 4 (recon + exfil) at
  least as fast as the existing TCP_OPEN sentinel arm.
- `SG_RULE_HONEY_DNS` must fire on Stage 5 (DNS honey) on the
  first honey-domain lookup.

A green smoke run alone is not sufficient · the demo runbook
must replay with the new rules and produce the same `[tier2-auto]`
or `[recon-exfil]` log line at the same stage boundary.  The Phase
4 migration is **not complete** for a row until that replay is
demonstrated.

### 4.5 sg_ctx_t table size

`SOTGUARD_MAX_TRACKED_PIDS = 16` (see `engine.h:34`).  The current
sotOs uses up to 4 concurrent sotboxes, so 16 is a 4× safety
margin.  Phase 4 migrations preserve this · if the table fills,
new events are silently ignored (see `engine.h:77-78`).  Not a
concern at current scale but worth a tracking comment for any
release that grows the sotbox count beyond ~12.

---

## 5. Out of scope for this batch

This ADR documents the plan.  The v0.23.0 release does NOT include:

- **Phase 4 implementation.**  No inline promotion is retired in
  v0.23.0.  All 7 trigger sites continue to drive the sentinel-ext
  IPC and the inline `lucas_set_tier` calls.
- **NEW sotGuard rules.**  The 3 existing rules (`RECON_EXFIL`,
  `BURST_WRITES`, `HONEY_BAITED`) ship as-is.  The "NEW rule"
  entries in §3 are aspirational placeholders for the per-trigger
  Phase 4 batches.
- **sentinel-ext IPC retirement.**  Phases 2 and 3 keep the
  existing IPC alongside the bus emit; sentinel-ext stays the
  source of truth for now.  Retirement of the IPC is itself a
  Phase 4 step per-trigger (see §3.1 step 5).
- **Wall-clock timestamps in events.**  `timestamp` remains the
  monotonic counter from v0.22.0.  Decay rules that need real
  time are deferred to a future ADR.
- **DSL / config-driven rules.**  The rule table is still hard-
  coded C.  See core ADR §8.3 for the future DSL direction.
- **Multi-threaded ring.**  orch stays single-threaded; the ring
  stays single-producer.  No locking, no atomics.

---

## 6. Verification

### 6.1 Phase 2 (this batch · SG-FS / SG-NET / SG-FAULT)

- `just build` succeeds with `-Werror` on the sotguard call sites.
- `just smoke` still reports 46/46 (no behavioural regression from
  the parallel emit).
- `nm orch.elf | grep sotguard_emit` shows ≥ 7 references (one per
  trigger site, though some emit from multiple call sites).
- `nm liblucas.a | grep sotguard_emit` shows ≥ 4 references
  (sentinel.c, dispatch.c, backends_sotfs.c, fault_loop.c).
- A single `agent_deception.py` demo run leaves
  `sotguard_total_emitted() > 0` after stage 1.
- `sotShell> sotguard-stats` (if added) reports per-event-type
  counts that line up with the demo stages.

### 6.2 Phase 3 (this batch · SG-POLICY)

- `nm orch.elf | grep sotguard_pump_tick` shows a non-zero count.
- Default boot prints `[sotguard] init · ring=256 rules=3` exactly
  once.
- The smoke suite does NOT emit any `[sotguard] PROMOTE` lines ·
  the 3 sample rules require composite predicates (recon-then-
  connect, burst within 1ms, ≥2 honey reads) that the existing
  L1-L11 smoke binaries do not trigger.  A `PROMOTE` line during
  smoke is a false-positive bug to investigate.
- A full `agent_deception.py` run produces at least one
  `[sotguard] PROMOTE rule=X pid=Y reason="..."` line in the orch
  log.  Which rule fires depends on Phase-2-2 / Phase-2-3 emit
  coverage.

### 6.3 Phase 4 (future · per-trigger)

TBD per-trigger.  Each row in §3 gets its own per-trigger
verification step before the inline path is deleted:

1. The new rule fires on the target demo stage before the inline
   path would.
2. Smoke 46/46 still green.
3. The audit log for the rule fire matches the existing log format
   (or migrates demo scripts to the new format).
4. `nm orch.elf` no longer shows the deleted inline counter or
   state field.

---

## 7. References

### sotGuard documents

- `docs/sotguard-core-architecture.md` · the v0.22.0 ADR that
  motivated the bus + engine pair.
- `docs/sotguard-forensic-capability.md` · the live-dump + composite
  recon-exfil narrative; Phase 4 of the recon-exfil row depends on
  the hooks documented there.

### Trigger source files (Phase 2 emit targets)

- `src/lucas/sentinel.c:24-58` · `sentinel_on_write` ·
  `SG_EV_FS_WRITE` emit site.
- `src/lucas/dispatch.c:167-220` · `lucas_dispatch_call` ·
  `SG_EV_PLEDGE_VIOL` emit site, inline two-step Tier ladder.
- `src/sotnet/tcp_audit.c:38-75` · `tcp_audit_open` ·
  `SG_EV_NET_CONNECT` emit site.
- `src/sotnet/dns.c:58-77` · `dns_lookup` · `SG_EV_DNS_LOOKUP`
  emit site for honey-domain hits.
- `src/sotnet/sotnet.c:310-330` · pre-commit gate · `SG_EV_NET_SEND`
  emit site, sync sentinel-ext reply.
- `src/lucas/backends_sotfs.c:710-745` · `sotfs_ricci_sentinel_notify`
  · `SG_EV_RICCI_RANSOM` / `SG_EV_RICCI_LATERAL` emit site.
- `src/lucas/fault_loop.c:189-205` · syscall-RIP origin check ·
  `SG_EV_FAULT_SYSCALL` emit site.

### Library headers

- `include/sotguard/event.h` · event taxonomy, ring API.
- `include/sotguard/engine.h` · per-pid context, rule API.

### Demo + runbook

- `scripts/demo/agent_deception.py` · 5-stage end-to-end demo
  exercising all 7 triggers.
- `docs/demo-agent-deception-runbook.md` · stage-by-stage operator
  walk-through; Phase 4 regression harness.

### Related ADRs

- `docs/star-tier1-demo.md` · Tier-0/1/2 promotion semantics
  (sotGuard does not change the tier model; it changes who decides
  the promotion).
- `docs/star-tier2-auto-promote.md` · existing inline auto-promote
  policy · the path Phase 4 retires.
- `docs/star-net-deception-complete.md` · the synchronous
  NET_PRECOMMIT path that §4.3 commits to keeping external.
- `docs/star-curvature-autopromote.md` · the curvature →
  Tier-2 path that the `SG_RULE_RICCI_PROMOTE` row in §3
  replaces.

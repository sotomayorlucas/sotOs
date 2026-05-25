# STAR Curvature Auto-Promote · Forman-Ricci → Tier-2 Auto-Promote Chain

**Status:** memo · pure docs · companion to the STAR curvature auto-promote
batch (Unit A · RICCI-AUTOPROMOTE; Unit B · RICCI-SOTINFO; Unit C · this
memo).

**Date:** 2026-05-25

---

## 1. TL;DR

Curvature alerts now drive Tier-2 auto-promote.  The sotFS Forman-Ricci
monitor (`src/sotfs/ricci.c`) already classified fs-DAG commits into
two attack signatures (RANSOMWARE on a mean-κ plunge; LATERAL on a
strongly-negative edge), but its `SENTINEL_EV_CURVATURE` event landed
in sentinel-ext with `pid=0` and was audit-only.  Unit A plumbs the
originating sotbox `pid` through `sotfs_ricci_on_commit(...)` →
`sotfs_ricci_sentinel_notify(...)` → sentinel-ext, and adds a sentinel
rule that promotes the sotbox to Tier-2 the moment a RANSOMWARE or
LATERAL rule fires with `pid >= 1`.  Unit B adds a `curvature_alerts`
counter on `lucas_state_t` and surfaces it in `sotinfo`.  This memo
(Unit C) documents the geometry, why Forman not Ollivier, the file:line
cited auto-promote chain, and an end-to-end operator runbook.  With
this batch landed, **pillar 4 of the STAR goal · "rigor matemático ·
análisis geométrico" · is fully live**.

---

## 2. Background · What Is Forman-Ricci Curvature?

Ricci curvature is the Riemannian-geometry quantity measuring how
volumes of small geodesic balls deviate from their Euclidean
counterparts.  Positive Ricci means geodesics converge; negative
Ricci means they diverge (bridge / hyperbolic regions).

The **discrete analog on graphs** swaps "manifold" for "1-skeleton",
"point" for "vertex", and "geodesic ball" for "neighborhood".  Two
mainstream discrete Ricci variants exist: **Ollivier-Ricci** (defined
via Wasserstein W₁ optimal transport between 1-neighborhoods · gold
standard, expensive · see section 3) and **Forman-Ricci** (defined
via a combinatorial Bochner-Weitzenböck identity for cell complexes ·
Forman 2003).  On an unweighted undirected simple graph Forman
collapses to a closed-form integer expression.

For an unweighted undirected edge `e = (x, y)`:

```
κ_F(e) = deg(x) + deg(y) − |triangles through e| − 2
```

The implementation at `src/sotfs/ricci.c:71-83` evaluates exactly
this.  The `-2` offset is chosen so a pure tree edge
(`deg(x)=deg(y)=1`, no triangles) yields `κ = 0`; bridge edges yield
`κ < 0`; densely-clustered intra-community edges yield `κ > 0`
(`ricci.c:79-82`).

**Intuition for fs DAG attribution**:

| Sign of κ | Edge type                 | Example                              |
|-----------|---------------------------|--------------------------------------|
| κ > 0     | Tight cluster             | Edges inside a project directory     |
| κ ≈ 0     | Tree backbone             | Path from `/` down one chain         |
| κ < 0     | Bridge / bottleneck       | First cross-tree write (lateral)     |
| κ ≪ 0    | Many simultaneous bridges | Ransomware mass-renaming spree       |

The two rules below are exact statements of the last two rows.

---

## 3. Why Forman, Not Ollivier

The decision to use Forman-Ricci is pragmatic.

**Ollivier-Ricci** κ_O on edge `(x, y)` is `1 − W₁(μ_x, μ_y) / d(x, y)`
where `μ_x`, `μ_y` are probability measures on the 1-neighborhoods and
`W₁` is the L¹ Wasserstein distance.  Geometrically faithful (Ollivier
2007; Sandhu et al. 2015 on biological networks).  Each W₁ is an LP:
**O(n³)** simplex, **O(n²)** Sinkhorn.  Pencil-and-paper estimate on
a 64-edge graph: **~80 ms / commit** (Sinkhorn).  Real-time fs
monitoring cannot afford 80 ms · L9 dispatch budget is
order-of-magnitude microseconds.  Ollivier also needs float
arithmetic; the sotos minimal libc explicitly does not link
`%f`-aware printf (`ricci.c:150-153`) · introducing float down to the
rule fire would force a non-trivial libc lift.

**Forman-Ricci** is the closed-form integer expression in section 2.
Cost: `O(deg(x) · deg(y))` triangle count (`ricci.c:46-69`) plus
`O(E)` degree count (`ricci.c:34-42`).  Worst-case full recompute on
the bounded graph: **O(E²) = 4096 ops** · microsecond-bounded.

Critically, **Forman tracks Ollivier well empirically**.  Sreejith et
al. (2016) report **85-95% correlation** between Forman and Ollivier
across protein-interaction, AS, and scale-free synthetic graphs.
Both identify the same structural anomalies: bridges, hubs, attacker
convergence.  Forman misses second-order distinctions (precise
Bonnet-Myers constants, etc.) but those are below the noise floor of
an fs-anomaly detector.

**Verdict**: existing sotos implementation is correct.  Ollivier
proper deferred until accuracy becomes the bottleneck.  Memo
formalises so it doesn't reopen as a naive "we should be using the
gold standard" PR.

---

## 4. The Two Detection Rules

Both rules live in `sotfs_ricci_on_commit()` (`src/sotfs/ricci.c:141-199`).
They run on every successful fs commit · hooks are
`backends_sotfs.c:372/457/619/653`.

### 4.1 RANSOMWARE · `rule_kind = 1`

**Trigger** (`ricci.c:172-183`):

```c
if (g_have_baseline) {
    double delta = g_last_mean_k - mean_k;
    if (delta >= 2.0) {
        ...
        sotfs_ricci_sentinel_notify(1, delta_abs);
    }
}
```

**Math**: mean κ across all live edges drops by ≥ 2.0 in a single
commit.  Per-orch baseline `g_last_mean_k` (`ricci.c:136-138`) holds
the previous commit's mean.

**Attack signature**: ransomware renaming N files (`foo.txt →
foo.txt.enc`, repeated) creates N new bridge edges between the parent
directory and N new leaves while marking N old leaves for unlinking.
Mean κ plunges because each new edge has high degree-sum but zero
triangles · all bridges, no cliques.  The 2.0 threshold empirically
distinguishes "spree" from "single save".

**Severity**: `delta_abs` (milli-units, integer).

### 4.2 LATERAL · `rule_kind = 2`

**Trigger** (`ricci.c:188-195`):

```c
if (min_raw < -1000) {
    ...
    sotfs_ricci_sentinel_notify(2, min_abs);
}
```

**Math**: any single edge with `κ < -1.0` (scaled to `-1000`
milli-units).  Computed via `sotfs_ricci_min_edge`
(`ricci.c:121-134`).

**Attack signature**: a previously-isolated subtree writes into a
directory living elsewhere in the DAG (e.g. `/tmp/payload` →
`/etc/cron.d/backdoor`).  The new edge has high degree-sum on both
endpoints but zero triangles (didn't exist before, no common
neighbours shared), yielding strongly-negative κ · the signature of a
connecting bridge.

**Severity**: `min_abs` (milli-units, integer).

### 4.3 What's Not (yet) a Rule

`ricci.c:17` notes a third signature ("Exfil staging · positive-κ
spike in /tmp").  Not implemented · false-positive surface large.
Section 8 deferred items.

---

## 5. The Auto-Promote Chain

Every arrow below is a real call site; `file:line` tags point at the
exact code.  Tags marked `(NEW · Unit A)` are what this batch adds.

```
sotbox fs op (write / create / mkdir / unlink)
  │   (lucas state in scope · st->fake_pid known)
  │
  ▼  (src/lucas/backends_sotfs.c:372 / 457 / 619 / 653)
op_write / sotfs_create_file / sotfs_mkdir / sotfs_unlink
  │   passes st->fake_pid into ricci_on_commit
  │   (NEW · Unit A · was zero-arg call)
  │
  ▼
sotfs_ricci_on_commit(pid, op_name)        (src/sotfs/ricci.c:141)
  │   sotfs_ricci_recompute_all · mean / min κ
  │   evaluate RANSOMWARE rule             (ricci.c:172-183)
  │   evaluate LATERAL rule                (ricci.c:188-195)
  │
  ▼  (on rule fire)
sotfs_ricci_sentinel_notify(pid, rule_kind, severity)
  │   (src/lucas/backends_sotfs.c:693-703 · strong override)
  │   bumps st->curvature_alerts          (NEW · Unit A)
  │   emits SENTINEL_EV_CURVATURE          (= 5 · proto.h:46)
  │     MR(0) = pid                       (NEW · Unit A · was 0)
  │     MR(1) = SENTINEL_EV_CURVATURE
  │     MR(2) = rule_kind   (1 = RANSOMWARE · 2 = LATERAL)
  │     MR(3) = severity    (milli-units, integer)
  │
  ▼  seL4_Call(sentinel_ep, ORCH_OP_SENTINEL_EVENT, length=4)
sentinel-ext main loop                    (src/sentinel/main.c:139-152)
  │   kind == SENTINEL_EV_CURVATURE branch (audit-log line preserved):
  │   NEW · Unit A:
  │     if (pid >= 1 && pid < 16 &&
  │         (rule_kind == 1 || rule_kind == 2) &&
  │         !promoted[pid] && orch_ep != 0):
  │       promoted[pid] = true
  │       seL4_SetMR(0, pid); seL4_SetMR(1, 2)
  │       seL4_Call(orch_ep, ORCH_OP_PROMOTE_TIER, length=2)
  │       printf("[tier2-auto] pid=%u escalated via CURVATURE (rule=%s)\n", ...)
  │
  ▼  badge=0xA005 on orch callback EP (Path D)
orch ORCH_OP_PROMOTE_TIER handler         (src/orch/main.c:347-369)
  │   sentinel-driven branch · pmain_tier == 2
  ▼
lucas_set_tier(st, 2)                     (src/lucas/functor.c:35-48)
  │   st->functor = &LUCAS_F_2 · is_shadow = true (functor.c:19-24)
  │
  ▼  subsequent ops on this sotbox
sotFS writes → silenced                    (backends_sotfs.c:436-443)
sotFS unlinks → silently rejected -EACCES  (backends_sotfs.c:628-636)
sotNet sendto → phantom_record_redirect    (handlers_net.c:327-336)
```

Notes on the chain:

- The `pid` is plumbed **upward** into the ricci hook ·
  `sotfs_ricci_on_commit` previously took only `op_name`; Unit A's new
  signature takes `(pid, op_name)` and forwards pid into
  `sotfs_ricci_sentinel_notify`.  The strong override at
  `backends_sotfs.c:693-703` is the only place that has both per-sotbox
  state and seL4 IPC primitives, which is why pid forwarding lives
  there rather than in `ricci.c` (which deliberately stays seL4-clean
  per `ricci.c:22-29`).
- The audit-only behaviour is preserved when `pid == 0`: RANSOMWARE /
  LATERAL events from operator-driven fs scrubs still hit the audit
  log without triggering a functor transition.
- `lucas_set_tier(st, 2)` is idempotent; the single-shot
  `!promoted[pid]` guard is belt-and-suspenders against feedback
  loops.

---

## 6. Per-Pid Counter Semantics · `curvature_alerts`

Unit A adds a `uint32_t curvature_alerts` field to `lucas_state_t`
(in `src/lucas/state.h`).  Semantics:

- **Scope**: per-sotbox (one slot per `fake_pid`).
- **Bumped at**: `sotfs_ricci_sentinel_notify(pid, ...)` ·
  `src/lucas/backends_sotfs.c:693-703`, just before emitting the
  `SENTINEL_EV_CURVATURE` IPC.
- **Bumped on**: every RANSOMWARE or LATERAL rule firing attributed
  to this sotbox.
- **Cleared by**: `clear N` operator command.  Re-spawn into the same
  `fake_pid` slot does NOT clear the counter on its own.
- **Visibility**: Unit B exposes the counter through `sotinfo` · see
  section 7 for the field layout.

The counter is a **diagnostic**, not a policy input.  Unlike
`pledge_violations >= 3` which directly drives the Tier-2 promotion,
`curvature_alerts` is set alongside the promotion decision (which
lives in sentinel-ext's per-pid `promoted[]` array).  This separation
lets operators see "this sotbox tripped curvature alerts N times"
even though the promotion fires on the first alert.

---

## 7. Operator Runbook · End-to-End Walkthrough

Synthetic ransomware fixture mass-renames N files inside a sotbox.
Log lines are verbatim formats from the relevant source sites.

```
# Step 1 · Spawn python at Tier-0 with a pledge that allows fs writes
sotos> python --pledge T_PYTHON_SANDBOX "code that mass-renames files"
[lucas] pledge mask applied · 0x... (T_PYTHON_SANDBOX bits)

# Step 2 · sotbox issues a burst of write/unlink ops
#         (Python: for f in glob(...): os.rename(f, f+'.enc'))
[sotfs] write inode=12 offset=0 len=64 · 64 bytes
[ricci] op=sotfs:write mean_k=-0.250 min_edge=7 min_k=-1.500

# Step 3 · After ~N renames, mean κ has plunged ≥ 2.0 from baseline
[ricci] op=sotfs:write mean_k=-2.400 min_edge=14 min_k=-1.800
[sotfs-θ] RANSOMWARE candidate · mean_κ dropped 2.400 · op=sotfs:write

# Step 4 · sotfs_ricci_sentinel_notify(pid=N, rule_kind=1, severity=2400)
#         (Unit A · pid forwarded · st->curvature_alerts++ )
[sentinel-ext] curvature alert · pid=N rule=RANSOMWARE severity=2400 (auditing only)

# Step 5 · Sentinel rule fires (Unit A · pid >= 1 && rule in {1, 2})
[tier2-auto] pid=N escalated via CURVATURE (rule=RANSOMWARE)

# Step 6 · Orch executes the sentinel-driven promotion
[orch] sentinel-driven promotion · pid=N → tier=2 (round-trip OK)
[functor] pid=N transition F_0 → F_2 (η^0→2)

# Step 7 · Subsequent fs ops route via Tier-2 functor (mirror branch)
[mirror] pid=N tier=2 · sotfs write inode=24 len=64 silently dropped (Phantom branch)
[mirror] pid=N tier=2 · sotfs unlink /home/user/doc.txt silently dropped (Phantom branch)

# Step 8 · Subsequent net ops route via phantom (composes with TCP_OPEN path)
[gnet] pid=N tier=2 · sendto fd=4 len=20 routed to phantom (is_shadow)
[phantom-srv] persona=FAKE-C2 · pid=N dst=1.2.3.4:8080 len=20

# Step 9 · Per-pid visibility (Unit B · curvature_alerts in sotinfo)
sotos> sotinfo
# pid=N · tier=2 · pledge_violations=0 · phantom_redirects=K · ghost_rollback_count=0 · curvature_alerts=1

# Step 10 · Audit trail
sotos> sentinel-log
# ... OPERATOR_PROMOTE event (sentinel-driven · kind=2)
# ... CURVATURE events (kind=5 · rule=RANSOMWARE) leading up to it
```

### 7.1 LATERAL movement runbook

```
sotos> python --pledge T_PYTHON_SANDBOX "open('/etc/cron.d/x', 'w').write('* * * * * curl ...')"
[ricci] op=sotfs:write mean_k=-0.300 min_edge=31 min_k=-1.500
[sotfs-θ] LATERAL candidate · edge=31 κ=-1.500 · op=sotfs:write
[sentinel-ext] curvature alert · pid=N rule=LATERAL severity=1500 (auditing only)
[tier2-auto] pid=N escalated via CURVATURE (rule=LATERAL)
[functor] pid=N transition F_0 → F_2 (η^0→2)
sotos> sotinfo
# pid=N · tier=2 · curvature_alerts=1
```

### 7.2 Negative path · system-attribution stays audit-only

```
# Operator-driven fs scrub (no sotbox pid in scope · pid==0)
sotos> sotfs-scrub --rewrite-all
[sotfs-θ] RANSOMWARE candidate · mean_κ dropped 2.500 · op=sotfs:rewrite
[sentinel-ext] curvature alert · pid=0 rule=RANSOMWARE severity=2500 (auditing only)
# NO [tier2-auto] line · pid==0 · sentinel filter blocks promotion
```

This proves the `pid >= 1` filter is tight: operator-driven scrubs
still hit the audit log, but no spurious Tier-2 transitions occur.

---

## 8. What's Still Deferred

Natural inbox for the next STAR curvature iteration.

- **Ollivier-Ricci proper** · expensive but more accurate · revisit
  when curvature accuracy becomes the bottleneck.  Estimated cost
  ~80 ms / commit for Sinkhorn on the bounded sotFS graph;
  floating-point required.  Section 3 documents the math.

- **Ricci flow** · graph evolution under curvature dynamics
  (`dg/dt = -2 Ric(g)` in smooth, combinatorial Ricci flow on cell
  complexes in discrete).  Interesting for long-term graph health
  monitoring but expensive and not needed for per-commit detection.

- **Severity-based tier choice** · today the sentinel rule fires
  Tier-2 unconditionally.  A future refinement could fire Tier-1 on
  low severity (κ drop 2.0-3.0, or min-edge κ in [-2.0, -1.0]) and
  Tier-2 on high severity (κ drop > 3.0, min-edge κ < -2.0).
  Composes naturally with the existing `lucas_set_tier` ladder.

- **Per-rule cooldown** · today the same pid can fire repeatedly;
  `!promoted[pid]` prevents double-promote but not false-positive
  noise floods.  A future iteration could add a per-rule N-second
  cooldown.

- **Exfil-staging rule** · `ricci.c:17` references a third signature
  ("positive-κ spike in /tmp").  Not implemented · false-positive
  surface large.  Refining would need a `prefix == '/tmp'` filter
  plus a higher spike threshold.

- **sentinel-log integration for CURVATURE events** · today only
  `OPERATOR_PROMOTE` events land in the dashboard ring.  CURVATURE
  events emit the audit printf at `main.c:147-148` but do not enter
  the ring that `sentinel-log` reads.  A follow-up should add
  CURVATURE so the dashboard shows the full event chain leading to
  the Tier-2 promotion.

---

## 9. Math References

- **Forman (2003)** · "Bochner's method for cell complexes and
  combinatorial Ricci curvature".  *Topology and its Applications*
  133(1-3): 31-46.  Original cell-complex definition; the
  unweighted-graph specialisation used here is the row-column
  contraction of the Bochner-Weitzenböck operator on the 1-skeleton.

- **Sreejith et al. (2016)** · "Forman curvature for complex
  networks".  *J. Stat. Mech.* 2016(6): 063206.  Empirical
  Forman-Ollivier correlation across protein-interaction, AS, and
  scale-free graphs · the 85-95% number that motivates section 3.

- **Ollivier (2007)** · "Ricci curvature of Markov chains on metric
  spaces".  *J. Funct. Anal.* 256(3): 810-864.  The Wasserstein-W₁
  definition · gold standard, our deferred upgrade target.

- **Sandhu et al. (2015)** · "Graph curvature for differentiating
  cancer networks".  *Sci. Rep.* 5: 12323.  Applied Ollivier-Ricci
  to biological networks · methodology blueprint for an eventual
  sotos Ollivier upgrade.

---

## 10. Promotion Triggers · Cumulative Through v0.18.0

Each row below is a sentinel rule that fires `ORCH_OP_PROMOTE_TIER`.
The triggers stack: a sotbox can be promoted by any one of them, and
once at Tier-2 it stays there until an operator `clear N`.

| From → To         | Trigger                                                              | First landed              |
|-------------------|----------------------------------------------------------------------|---------------------------|
| Tier-0 → Tier-1   | `write_count > 5` (sentinel audit-driven)                            | v0.13.0                   |
| Tier-0 → Tier-1   | Single pledge violation                                              | v0.13.0                   |
| Tier-1 → Tier-2   | `pledge_violations >= 3`                                             | v0.15.0                   |
| Tier-0/1 → Tier-2 | TCP_OPEN to non-local IP (`first_octet != 10`)                       | v0.16.0                   |
| Tier-0/1 → Tier-2 | DNS_HIT honey domain with `pid >= 1`                                 | v0.17.0 (activated)       |
| Tier-0/1 → Tier-2 | NET_PRECOMMIT cumulative > 16 KiB non-local                          | v0.17.0                   |
| **Tier-0/1 → Tier-2** | **CURVATURE rule (RANSOMWARE or LATERAL) with `pid >= 1`**       | **v0.18.0 · this batch**  |

Notes:

- All Tier-2 transitions converge on `lucas_set_tier(st, 2)` ·
  the six triggers differ only in **which sentinel rule fires**
  `ORCH_OP_PROMOTE_TIER`, not in what happens after.
- The single-shot `!promoted[pid]` guard lives per-pid in sentinel-ext
  address space.  `clear N` + re-spawn into the same pid slot does
  NOT re-arm the rule until sentinel is restarted (documented in
  `docs/star-tier2-net-autopromote.md` section 7; reaffirmed for
  CURVATURE).
- CURVATURE composes with the others: a sotbox could hit RANSOMWARE
  + TCP_OPEN + DNS_HIT in the same dispatch tick.  Whichever lands
  `seL4_Call(orch_ep, PROMOTE_TIER)` first wins; the others are
  no-ops via idempotent `lucas_set_tier` + `!promoted[pid]`.

---

## 11. The Four Pillars of the STAR Goal · Status Snapshot

| Pillar                                         | Status                                                                  |
|------------------------------------------------|-------------------------------------------------------------------------|
| 1. LUCAS · ABI Linux paravirt                  | LIVE · Python 3.12 ELF end-to-end (L9 / L10 / L11)                      |
| 2. Inmunidad seL4                              | LIVE · capability-based + out-of-root + L10 hardening                   |
| 3. STAR · Decepción Activa                     | LIVE · Tiers 0/1/2 + 6 auto-promote triggers + Internet Fantasma        |
| 4. Rigor matemático · análisis geométrico      | **LIVE · Forman-Ricci auto-promote landed [v0.18.0 · this batch]**     |

Pillar 4 was the last open pillar.  With CURVATURE auto-promote
landed, the "rigor matemático" claim is no longer aspirational: a
real geometric quantity (Forman-Ricci κ on the sotFS DAG) is in the
policy-decision loop, with documented references and a documented
deferred upgrade path to Ollivier.

---

## 12. References

PR numbers for this batch (to be backfilled at merge time):

- **Unit A · RICCI-AUTOPROMOTE** · plumbs sotbox pid through
  `sotfs_ricci_on_commit()`; bumps `st->curvature_alerts` in
  `sotfs_ricci_sentinel_notify`; adds the sentinel rule that promotes
  to Tier-2 on RANSOMWARE / LATERAL with `pid >= 1` · PR #TBD
- **Unit B · RICCI-SOTINFO** · exposes `curvature_alerts` per-pid
  counter in the `sotinfo` operator command · PR #TBD
- **Unit C · CURVATURE-AUTOPROMOTE-MEMO** · this document · PR #TBD

Related code (citations used above):

- `src/sotfs/ricci.c:71-83` · `sotfs_ricci_forman` · closed-form κ.
- `src/sotfs/ricci.c:85-94` · `sotfs_ricci_recompute_all` · O(E²)
  full recompute per commit.
- `src/sotfs/ricci.c:108-119` · `sotfs_ricci_mean`.
- `src/sotfs/ricci.c:121-134` · `sotfs_ricci_min_edge`.
- `src/sotfs/ricci.c:141-199` · `sotfs_ricci_on_commit` ·
  rule-evaluation entry point.
- `src/sotfs/ricci.c:172-183` · RANSOMWARE rule (mean drop ≥ 2.0).
- `src/sotfs/ricci.c:188-195` · LATERAL rule (min-edge κ < -1.0).
- `src/lucas/backends_sotfs.c:372` · ricci hook after
  `sotfs_create_file` commit.
- `src/lucas/backends_sotfs.c:457` · ricci hook after `op_write`.
- `src/lucas/backends_sotfs.c:619` · ricci hook after `mkdir`.
- `src/lucas/backends_sotfs.c:653` · ricci hook after `unlink`.
- `src/lucas/backends_sotfs.c:693-703` ·
  `sotfs_ricci_sentinel_notify` strong override · emits
  SENTINEL_EV_CURVATURE; bumps `st->curvature_alerts` (Unit A).
- `src/sentinel/main.c:139-152` · SENTINEL_EV_CURVATURE handler ·
  Unit A adds the Tier-2 auto-promote rule here.
- `src/orch/main.c:347-369` · `ORCH_OP_PROMOTE_TIER` handler ·
  sentinel-driven branch.
- `src/lucas/functor.c:19-24` · `LUCAS_F_2` (`is_shadow = true`).
- `src/lucas/functor.c:35-48` · `lucas_set_tier`.
- `include/orch/proto.h:46` · `SENTINEL_EV_CURVATURE = 5`.
- `include/sotfs/ricci.h:6-22` · ricci-monitor public API.

Related docs (cross-links to prior STAR memos):

- `docs/star-tier1-demo.md` (v0.13.0) · Tier-1 hardening walkthrough.
- `docs/star-tier2-hardening.md` (v0.14.0) · cap-revoke audit and
  behavioural-gate decisions.
- `docs/star-tier2-auto-promote.md` (v0.15.0) · first auto-promotion
  trigger (`pledge_violations >= 3`) · parent memo whose "What's NOT
  auto-promoting yet" listed CURVATURE as the open gap closed here.
- `docs/star-tier2-net-autopromote.md` (v0.16.0) · TCP_OPEN +
  DNS_HIT-prework chains.
- `docs/star-net-deception-complete.md` (v0.17.0) · DNS interceptor
  in `lucas_sys_sendto` + NET_PRECOMMIT phantom redirect.
- `docs/lucas-stub-audit.md` (PR #77) · original inventory · CURVATURE
  appeared there as "Ollivier-Ricci density rule audit-only".

---

# Sentinel heuristic · unified weighted suspicion score (Spec B)

> **Status**: Approved design (brainstorming complete).
> **Tag candidate**: `v0.31.0-sentinel-heuristic`
> **Arc**: Promotion-model redesign — sibling of Spec A (LUCAS POSIX surface, `v0.30.0`).
> **Sibling specs (not this one)**: A · LUCAS POSIX surface (done) · C · procd zombie reaper.

## 1 · Goals · Scope · Non-goals

### 1.1 Why

The current tier-promotion model is two unrelated mechanisms bolted together:

- **Tier 0 → 1** is a flat `write_count` threshold, duplicated in two places that must stay in sync: the in-orch fast path (`src/lucas/sentinel.c:126`, `write_count > 20`) and the external sentinel process (`src/sentinel/main.c:411`, `write_counts[pid] > 20`). Every real-file `write` counts the same — a config write, a temp-file write, and a ransomware-encrypt write are indistinguishable.
- **Tier → 2** is a pile of ad-hoc categorical rules, each firing instant Tier-2 via `seL4_Call(orch_ep)` and de-duplicated per-pid by a `promoted[]` flag: `NET_PRECOMMIT` (cumulative bytes), `CURVATURE` (ricci ransomware/lateral signature), `DNS_HIT` (honey domain), `MSYSCALL` (shellcode RIP), `TCP_OPEN` (non-local connect).

There is no weighting: you count writes to reach Tier 1, and any one "scary" event jumps to Tier 2. `unlink` — made functional and WAL-logged by Spec A — contributes nothing to suspicion, even though mass-delete is the canonical ransomware tell.

Spec B replaces this with a single **weighted suspicion score** per sotbox that all signals feed, so the promotion decision reflects *what kind* of activity a sotbox is doing, not just how many writes it issued.

### 1.2 Scope (Spec B)

1. **Unified suspicion score**: one per-pid accumulator, owned authoritatively by the external sentinel. Each event adds `weight(kind) × magnitude`. Crossing `T1_THRESHOLD` → Tier 1, `T2_THRESHOLD` → Tier 2.
2. **Reply-driven promotion**: for synchronous-origin events (the `seL4_Call` from lucas), the sentinel returns the authoritative target tier in the reply; lucas applies it locally via `lucas_set_tier`. This retires the `FORWARD_LIMIT` cap and the deadlock guard. Async-origin events keep their existing `seL4_Call(orch_ep)` callback.
3. **cred-access signal (new)**: a tier-independent static path classifier at `open`/`openat` emits `SENTINEL_EV_CRED_ACCESS` (very high weight) when a sotbox opens a credential-bearing path. Drives promotion from Tier 0 — unlike the existing `honey_read_count`, which only counts at Tier 2.
4. **unlink suspicion (new)**: `unlink`/`unlinkat` emit `SENTINEL_EV_UNLINK`; the sentinel escalates the weight super-linearly across an event-count burst window (ransomware mass-delete), with cred/honey-path deletes weighted higher.
5. **exec signal (new)**: `execve` emits `SENTINEL_EV_EXEC` (high weight).
6. **Fold existing Tier-2 rules into the score**: `NET` exfil, `CURVATURE`, `MSYSCALL`, `TCP_OPEN`, `DNS_HIT` become score contributions sized ≥ `T2_THRESHOLD` so an unambiguous threat still crosses Tier 2 in a single occurrence.
7. **Demo redesign**: `agent_deception.py` re-authored so promotion is driven by a graded mix of signals (cred recon → encrypt → mass-delete + exfil), with smoke gates updated to the graded sequence.
8. **Test fixture**: a C-static fixture exercising each weighted contribution and asserting tier transitions at the right cumulative score, plus a score-reset-on-respawn check.

### 1.3 Non-goals (deferred)

- **Async SHM-ring transport** (the sentinel pushing promotions autonomously, fully decoupled from lucas Calls) → stays deferred from α. Reply-driven achieves an authoritative external score without it.
- **Score persistence across simreboot** → the score is runtime suspicion; it resets per boot and per fresh tenant. Not WAL-backed.
- **Wall-clock time windows** → sotOs has no reliable RTC (TSC-relative time); all windows are measured in event counts, not seconds.
- **procd writer gate / SHM-ring procd transport** → unchanged (carried from α).
- **New cred-access decoy *content*** beyond the existing honey set in `backends_static.c` → the classifier matches paths; planting more decoy files is out of scope.

---

## 2 · Architecture

The external sentinel (`src/sentinel/main.c`) becomes the single owner of per-pid suspicion state. lucas (`src/lucas/`) becomes a set of typed emitters plus a reply-applier.

```
guest syscall (in lucas, orch vspace)
  │
  ├─ write(fd≥3)        → sentinel_on_write     → forward EV_WRITE  ─┐
  ├─ unlink/unlinkat    → sentinel_on_unlink    → forward EV_UNLINK ─┤  synchronous
  ├─ open/openat(cred)  → sentinel_on_cred      → forward EV_CRED   ─┤  seL4_Call(sent_ep)
  ├─ execve             → sentinel_on_exec      → forward EV_EXEC   ─┘  reply carries target tier
  │                                                     │
  │                                          ┌──────────▼───────────┐
  │                                          │  external sentinel   │
  │                                          │  score_event(pid,    │
  │                                          │    kind, magnitude)  │
  │                                          │  score[pid] += w·m   │
  │                                          │  target = tier(score)│
  │                                          └──────────┬───────────┘
  │   reply MR(0) = target tier  ◄──────────────────────┘
  └─ lucas reads reply → lucas_set_tier(st, target) if target > st->tier

async origin (NOT a lucas Call: ricci curvature, sotnet dns/tcp/precommit)
  → forward EV_{CURVATURE,DNS_HIT,TCP_OPEN,NET_PRECOMMIT}
  → sentinel score_event (sized ≥ T2) AND existing seL4_Call(orch_ep) callback applies tier
```

### 2.1 Event taxonomy and weights

Weights live in the sentinel; emitters send only `kind` + `magnitude`. Values are normalized so one FS write = 1 unit. **These are starting points, calibrated against the redesigned demo in PR 6.**

| Event kind | Origin | Weight | Notes |
|---|---|---|---|
| `SENTINEL_EV_WRITE` (exists, 1) | sync | `1` | fd ≥ 3 only (Spec A console boundary already filters fd 1/2) |
| `SENTINEL_EV_UNLINK` (new) | sync | `2` base, burst-escalating | cred/honey-path delete doubles base |
| `SENTINEL_EV_CRED_ACCESS` (new) | sync | `15` | cred-path open, tier-independent |
| `SENTINEL_EV_EXEC` (new) | sync | `8` | execve |
| `SENTINEL_EV_NET_PRECOMMIT` (exists, 4) | async | sustained exfil = `40` | also returns COMMIT/ABORT/PHANTOM decision (unchanged) |
| `SENTINEL_EV_CURVATURE` (exists, 5) | async | `40` | ransomware/lateral signature |
| `SENTINEL_EV_DNS_HIT` (exists, 6) | async | `40` | honey-domain lookup |
| `SENTINEL_EV_TCP_OPEN` (exists, 7) | async | `40` | non-local connect |
| `SENTINEL_EV_MSYSCALL` (exists, 8) | async | `40` | shellcode RIP outside text |

**Thresholds**: `T1_THRESHOLD = 20`, `T2_THRESHOLD = 40`.
`T1 = 20` keeps ~20 plain writes crossing Tier 1, matching today's `write_count > 20` boundary. Any single ≥40 contribution crosses Tier 2 in one occurrence (preserving instant escalation for unambiguous threats).

### 2.2 Scoring engine (external sentinel)

A single function replaces the scattered per-kind `if (kind == ...)` threshold blocks:

```c
/* Per-pid suspicion state · indexed by fake_pid (1..15). */
static uint32_t score[16];          /* accumulated weighted suspicion */
static uint8_t  applied_tier[16];   /* highest tier already applied (monotonic) */

/* Returns the authoritative target tier after folding this event in. */
static int score_event(int pid, int kind, uint32_t magnitude);
```

- `score[pid] += weight(kind) * magnitude` (with burst escalation for unlink, §2.4).
- **`magnitude` is an event-count multiplier, not a byte count.** For `EV_WRITE` it is `1` (one write event = `1 × weight = 1`), matching today's `write_count++` semantics — a 4 KiB write and a 1-byte write contribute equally. `EV_CRED_ACCESS`/`EV_EXEC`/`EV_UNLINK` likewise pass `1` per event (unlink's escalation is computed sentinel-side from the burst run, §2.4). `NET` exfil is the one case that may bucket bytes into a small magnitude; emitters never pass raw byte counts that would let the score explode.
- `target = (score[pid] >= T2_THRESHOLD) ? 2 : (score[pid] >= T1_THRESHOLD) ? 1 : 0`.
- A promotion is `target > applied_tier[pid]`. We never downgrade. The monotonic `applied_tier` check replaces the old `promoted[]` single-fire flag (which existed to dodge the callback deadlock) and is naturally idempotent.
- **Fresh-tenant reset**: reuse the existing detection (lucas ships its per-state monotonic counter; when it drops below the stored value a new sotbox has taken the pid slot) to zero `score[pid]` and `applied_tier[pid]`.
- **Lifetime**: in-memory, per boot. Not persisted across simreboot.

### 2.3 Promotion application + deadlock retirement

The deadlock that `FORWARD_LIMIT` + the in-orch local rule were dodging: lucas runs inside orch's vspace during fault handling; `seL4_Call(sent_ep)` blocks orch; if the sentinel calls `seL4_Call(orch_ep)` back, orch cannot receive → deadlock.

Reply-driven application removes the second IPC on the synchronous path:

- **Synchronous-origin events** (`EV_WRITE`/`EV_UNLINK`/`EV_CRED_ACCESS`/`EV_EXEC`): the sentinel computes `target` and returns it in `reply MR(0)`. lucas already holds the reply after `seL4_Call(sent_ep)` returns; it calls `lucas_set_tier(st, target)` when `target > st->tier`. No callback, no deadlock. **`SENTINEL_EXT_FORWARD_LIMIT` and the in-orch `write_count > 20` rule are removed.**
- **Async-origin events** (`CURVATURE`/`DNS_HIT`/`TCP_OPEN`/`MSYSCALL`/`NET_PRECOMMIT`): these do not ride a lucas Call, so there is no reply to carry the tier. They keep their existing `seL4_Call(orch_ep)` callback (guarded as today) to apply the tier, and *also* bump the score so the accumulator stays coherent. `NET_PRECOMMIT` additionally keeps returning its COMMIT/ABORT/PHANTOM decision in `MR(0)` (that reply is to sotnet, not a tier).

`lucas_set_tier` (`src/lucas/functor.c:42`) already applies the full transition locally — it flips the functor (carrying `is_ghost`/`is_shadow`) and best-effort mirrors to procd. `src/lucas/dispatch.c:206` already calls `lucas_set_tier(st, 2)` locally, so reply-driven Tier-2 application needs no new mechanism.

### 2.4 cred-access detection (lucas)

A new classifier `lucas_is_cred_path(const char *path)` in `src/lucas/path_matcher.c`. Matches (exact + suffix/prefix globs):

- `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers` (the real secrets — **`/etc/passwd` is deliberately excluded**: it is world-readable and read by routine libc/NSS calls, so weighting it as cred-access falsely promotes benign processes — confirmed at boot during the PR 6 arc and removed)
- `/honey-*` (already aliased to the sotfs honey mount in `src/lucas/vfs.c:56`), `/honey-aws-creds`
- `/root/.ssh/*`, `~/.ssh/*` (and resolved `$HOME/.ssh/*`)
- `~/.aws/credentials`
- `*.pem`, `*.key`

Hook at `lucas_sys_open` (`handlers_fs.c:314`) and `lucas_sys_openat` (`handlers_fs.c:808`), where the path string is already available. On a match — at **any** tier — forward `SENTINEL_EV_CRED_ACCESS` (magnitude = path category, all `15` initially). This is independent of `honey_read_count`, which stays untouched as the Tier-2 narrative counter (the honey *content* only activates at Tier 2; the classifier keys on the requested *path*, so it fires from Tier 0).

### 2.5 unlink suspicion (lucas + sentinel)

`lucas_sys_unlink` (87) and `lucas_sys_unlinkat` (263) forward `SENTINEL_EV_UNLINK` after a successful unlink, with a flag bit set when the unlinked path matched `lucas_is_cred_path`.

The sentinel tracks a per-pid burst within an **event-count window** `K = 8`:

- A run of consecutive unlinks (within `K` scored events of each other) escalates: the *i*-th unlink in the current run contributes `base * i`, capped at `BURST_CAP` (e.g. `base * 6`).
- A scored event of a different kind that ages the window past `K` resets the run counter, so spaced legitimate cleanup deletes contribute only `base` each and never escalate.
- A cred/honey-path delete uses `2 * base` as its base for that contribution.

Mass-delete (rapid `rm` succession) therefore ramps the score super-linearly toward `T2`, while occasional cleanup stays flat.

---

## 3 · Components and ownership

| Unit | File | Responsibility | Depends on |
|---|---|---|---|
| Scoring engine | `src/sentinel/main.c` | `score_event`, weight table, thresholds, target-tier computation, fresh-tenant reset | `orch/proto.h` event kinds |
| Reply protocol | `include/orch/proto.h` | New event kinds; reply `MR(0)` = target tier on sync events | — |
| Reply-applier | `src/lucas/sentinel.c` | Shared forwarder; read reply tier → `lucas_set_tier`; remove local threshold + `FORWARD_LIMIT` | `functor.c` |
| cred classifier | `src/lucas/path_matcher.c` | `lucas_is_cred_path` | — |
| cred emit | `src/lucas/handlers_fs.c` | `EV_CRED_ACCESS` at open/openat | classifier, sentinel.c forwarder |
| unlink emit | `src/lucas/handlers_fs.c` | `EV_UNLINK` at unlink/unlinkat | classifier, sentinel.c forwarder |
| exec emit | `src/lucas/handlers_proc.c` | `EV_EXEC` at execve | sentinel.c forwarder |
| Demo | `agent_deception.py` | Graded multi-signal narrative | — |
| Fixture | `src/test/sotOs-sentinel-test/` (or extend `sotOs-syscall-test`) | Deterministic score/tier assertions | raw-syscall asm |

---

## 4 · Demo redesign (`agent_deception.py`)

A graded, multi-signal escalation that the operator can read as a story. Numbers below use the §2.1 starting weights (`EV_CRED_ACCESS = 15`, write = 1, `T1 = 20`, `T2 = 40`) — the exact ordering is pinned during PR 6 authoring so each beat lands on the intended tier:

1. **Recon** — the script reads one credential path (`/honey-aws-creds`). One `EV_CRED_ACCESS` brings the score to `15`, just under `T1 = 20` — suspicious but not yet promoted.
2. **Encrypt** — a handful of real-file writes push the score across `T1` (15 + ~5 writes ≥ 20). Ghost mode (Tier 1) engages mid-encrypt, interleaved with the malware's `[*] Encrypted` prints (preserving today's dramatic beat).
3. **Mass-delete + exfil** — a second cred read (`/etc/shadow`, +15) plus a burst of `unlink` on the originals (`EV_UNLINK` escalates) and a sustained network exfil attempt (`NET` sized ≥ T2) drive the score past `T2 = 40` → Tier-2 Mirror Phantom.

Operator-visible arc: **cred recon → ghost (T1) → mass-delete + exfil → phantom (T2)**. Smoke gates are updated from the single `write_count` promotion beat to this graded sequence.

---

## 5 · Testing

- **C-static fixture** (`sotOs-sentinel-test`, or an extension of Spec A's `sotOs-syscall-test`): a raw-syscall sequence that exercises each weighted contribution in isolation and asserts the tier transition happens at the expected cumulative score. No Python in the loop.
- **New smoke gates**:
  - `SENTINEL·cred-access-promote` — a cred-path open contributes and (with writes) crosses T1.
  - `SENTINEL·unlink-burst` — an unlink burst escalates super-linearly; spaced deletes do not.
  - `SENTINEL·score-graded` — the T0 → T1 → T2 graded sequence from the redesigned demo.
  - `SENTINEL·score-reset-on-respawn` — a fresh tenant at the same pid slot starts at score 0.
- **Baseline**: L1-L8 + smoke-procd PASS baseline holds at every PR; simreboot 10/10 stress holds.

---

## 6 · Phasing (→ implementation plan)

~8 PRs, stacked, super-PR squashed to main on close (per the project release workflow):

1. **Scoring engine** — `score_event`, weight table, thresholds, target-tier + fresh-tenant reset in `src/sentinel/main.c`; reply `MR(0)` = target tier for `EV_WRITE`; retire `FORWARD_LIMIT`.
2. **lucas reply-apply** — `sentinel_on_write` reads reply tier → `lucas_set_tier`; remove the in-orch `write_count > 20` rule. Baseline + simreboot must hold.
3. **cred-access** — `lucas_is_cred_path` + `SENTINEL_EV_CRED_ACCESS` emit at open/openat.
4. **unlink burst** — `SENTINEL_EV_UNLINK` emit + burst escalation in the sentinel.
5. **exec + fold async rules** — `SENTINEL_EV_EXEC` emit; route `NET`/`CURVATURE`/`MSYSCALL`/`TCP_OPEN`/`DNS_HIT` through `score_event` sized ≥ T2 while keeping their async callbacks.
6. **Demo redesign** — re-author `agent_deception.py` to the graded narrative; update smoke gates.
7. **Fixture** — `sotOs-sentinel-test` + the new gates.
8. **Closure** — super-PR, tag `v0.31.0-sentinel-heuristic`, HORIZON update (mark Spec B done, note Spec C queued).

---

## 7 · Architectural risks

1. **Weight calibration vs. demo** (PR 6): the `T1=20` / write-weight=1 mapping must still cross T1 at the encrypt beat once cred recon is added. §4 keeps step-1 recon to a single cred read (15, under T1) so the encrypt writes remain the beat that crosses T1; adding a second cred read before the writes would pre-cross T1 and collapse the graded story. The exact event ordering is the calibration lever, and the fixture (PR 7) pins the arithmetic independently of the demo.
2. **Reply-protocol change** (PR 1-2): every sync forwarder Call now expects `MR(0)` = tier in the reply. Old behavior ignored the reply. lucas must apply only when `target > st->tier` (never downgrade) and tolerate a 0 reply (no promotion).
3. **Retiring `FORWARD_LIMIT`** (PR 1-2): the cap existed solely to prevent the sentinel→orch callback deadlock on the write path. It is only safe to remove *together with* moving sync promotion to reply-driven. Removing it before PR 2 lands the reply-applier would re-open the deadlock. Land 1+2 as a pair (or gate the removal behind PR 2).
4. **Async-origin coherence** (PR 5): `CURVATURE`/`DNS`/`TCP`/`MSYSCALL` apply tier via callback *and* bump the score. The score bump must not double-promote (the callback already applied); the monotonic `applied_tier` check covers this.
5. **Fresh-tenant reset** (PR 1): the score and `applied_tier` must reset on the same signal the existing `write_counts`/`promoted` reset uses, or a new tenant inherits a stale score and is misclassified.
6. **Baseline**: L1-L8 33/47 + smoke-procd baseline MUST hold at every PR; simreboot 10/10 holds.

---

## 8 · Self-review · spec coverage

| Requirement (§1.2) | Section |
|---|---|
| (1) unified suspicion score | §2.1, §2.2 |
| (2) reply-driven promotion + deadlock retirement | §2.3 |
| (3) cred-access signal | §2.4 |
| (4) unlink suspicion | §2.5 |
| (5) exec signal | §2.1, §3 |
| (6) fold existing Tier-2 rules | §2.1, §2.3 |
| (7) demo redesign | §4 |
| (8) test fixture | §5 |
| phasing | §6 |

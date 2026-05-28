# Sentinel heuristic Implementation Plan (Spec B)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the flat `write_count` tier-promotion threshold (duplicated in-orch + external) and the ad-hoc instant-Tier-2 rules with a single per-pid weighted suspicion score owned by the external sentinel, fed by new cred-access and unlink-burst signals, applied reply-driven so the deadlock guard can be retired.

**Architecture:** The external sentinel (`src/sentinel/main.c`) owns `score[16]` + `applied_tier[16]`. Every lucas emitter (`write`/`unlink`/`open`-cred/`execve`) forwards a typed event via `seL4_Call(sent_ep)`; the sentinel folds it into the score, computes the authoritative target tier, and returns it in `reply MR(0)`. lucas reads the reply and applies `lucas_set_tier(st, target)` locally — no sentinel→orch callback on the synchronous path, so `SENTINEL_EXT_FORWARD_LIMIT` and the in-orch `write_count>20` rule are removed. Async-origin signals (curvature/dns/tcp/msyscall) keep their existing `seL4_Call(orch_ep)` callback and also bump the score.

**Tech Stack:** C11, seL4 IPC (raw libsel4, no framework), no malloc, bounded fixed arrays. Build `just build`; runtime validation via QEMU smoke gates `bash scripts/smoke-procd.sh` and a raw-syscall C-static fixture (no unit-test harness exists — the gate IS the test).

---

## Architectural risks

1. **PR 1+2 are a pair · deadlock re-open.** `SENTINEL_EXT_FORWARD_LIMIT` exists ONLY to stop the sentinel→orch callback deadlock on the synchronous write path (orch is blocked in `seL4_Call(sent_ep)`; a `seL4_Call(orch_ep)` back cannot be received). It is safe to remove the cap ONLY once promotion moves to reply-driven (PR 2 reads the reply tier instead of the sentinel calling orch). **Land PR 1 + PR 2 together** (PR 2 stacks on PR 1; do not merge PR 1 to main alone). The sentinel must NOT `seL4_Call(orch_ep)` for the sync kinds (WRITE/UNLINK/CRED/EXEC) — it replies with the tier instead.
2. **Reply-protocol change.** Today the EV_WRITE branch replies `seL4_Reply(0,0,0,0)` (`src/sentinel/main.c:371`) and ignores promotion ordering. The new sync-kind path must compute the target tier and reply with it in `MR(0)` BEFORE looping. lucas must apply only when `target > st->tier` (never downgrade) and treat a `0` reply as "no change". `NET_PRECOMMIT` keeps replying its COMMIT/ABORT/PHANTOM decision in `MR(0)` (different meaning, different caller — sotnet, not the lucas write path); do not unify those two reply semantics.
3. **magnitude is event-count, not bytes.** `EV_WRITE` ships bytes in `MR(2)` today for logging; the scorer must score it as `weight × 1` (one write event), NOT `weight × bytes`, or a single large write explodes the score. Other kinds pass a per-kind magnitude/flag in `MR(2)`.
4. **Fresh-tenant reset.** `score[pid]` + `applied_tier[pid]` must reset on the same signal the existing `write_counts[pid]`/`promoted[pid]` reset uses (`src/sentinel/main.c:406-408`: lucas's per-state monotonic counter drops below the stored value ⇒ new tenant). Miss this and a respawned slot inherits a stale score.
5. **Async double-promote.** In PR 5 the async rules apply tier via callback AND bump the score. The monotonic `applied_tier` check makes the score-side promotion idempotent (callback already moved the tier), so it must not re-fire.
6. **New event-kind values.** `SENTINEL_EV_*` 1..8 are taken; 9..15 are `SENTINEL_EV_PROCD_*`. `sotguard/event.h` reserves `0x70+` and leaves `1..15` to sentinel kinds. New kinds take **16/17/18** (`CRED_ACCESS`/`UNLINK`/`EXEC`) — free, below 0x70.
7. **Baseline.** L1-L8 33/47 + smoke-procd PASS baseline MUST hold at every PR; `SYSCALL·all-pass` and `POSIX·unlink-replay-clean` (Spec A) stay green; simreboot 10/10 holds. The `agent_deception.py` demo gates change in PR 6 (intended), not before.

---

## Code anchors (verified · re-read before editing, line numbers drift)

- `src/sentinel/main.c:126-143` — per-pid arrays `write_counts[16]`, `procd_slots[16]`, `promoted[16]`. **Add `score[16]`, `applied_tier[16]`.**
- `src/sentinel/main.c:145-372` — dispatch loop. EV_WRITE branch `379-436`; immediate reply `371`; NET_PRECOMMIT `182-260` (replies decision); async Tier-2 callbacks `216-248/280-291/330-340/355-365/457-470`.
- `src/sentinel/main.c:54-61` — `SENTINEL_EXT_WRITE_THRESHOLD 20`. **Add `T1_THRESHOLD`/`T2_THRESHOLD`; retire the write-threshold-only rule.**
- `src/lucas/sentinel.c:56-132` — `sentinel_on_write`. Forward block `82-106` (capped by `SENTINEL_EXT_FORWARD_LIMIT`, `47`). Local rule `123-131` (`write_count>20 → lucas_set_tier`). **Becomes reply-driven; cap + local rule removed.**
- `src/lucas/handlers_fs.c:314` — `lucas_sys_open` (path copied at `319`; persistence-sensitive classification + audit emit at `365-378` is the template for cred-access). `808` — `lucas_sys_openat`. `852` — `lucas_sys_unlink`. `878` — `lucas_sys_unlinkat`.
- `src/orch/execve.c:413` — `lucas_sys_execve` (core impl `sotbox_execve` at `197`). **EXEC emit hook here.**
- `src/lucas/path_matcher.c` + `include/sotos/path_matcher.h` — `sotos_path_is_persistence_sensitive(path)` + helpers `sotos_path_has_suffix`, `sotos_path_starts_with`. **Mirror for `lucas_is_cred_path`.**
- `src/lucas/functor.c:42` — `lucas_set_tier(st, tier)` applies the full transition locally (functor flip + procd best-effort mirror). `src/lucas/dispatch.c:206` already calls it with tier 2 locally.
- `include/orch/proto.h:42-80` — `SENTINEL_EV_*` defines.
- `src/test/sotOs-syscall-test/` — Spec A fixture (`main.c`, `syscall_test.S`, `CMakeLists.txt`, `Makefile.fixture`). Pattern to mirror for the sentinel fixture.
- `scripts/smoke-procd.sh:32` — `declare -a CHECKS=(` … `:368` `)`. Gate format: `"NAME·label:egrep-regex"`. Spec A gates at `328`/`340`.

---

## Pre-flight
- [ ] **Step 0.1**
```bash
cd /home/lkz/sotOs && git checkout main && git pull origin main 2>&1 | tail -2
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-base.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-base.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-base.log)"
grep -E "SYSCALL·all-pass|POSIX·unlink-replay-clean|simreboot" /tmp/smoke-base.log | head
```
Expected: HEAD `be6e483` (Spec B doc) or later, build OK, PASS baseline (~66-68), Spec A gates green. (If QEMU write-lock error → operator QEMU running · report, don't pkill.)

---

## Task 1: Scoring engine + reply-tier for EV_WRITE + retire FORWARD_LIMIT (PR 1)

**Files:**
- Modify: `include/orch/proto.h` (new event kinds + reply doc)
- Modify: `src/sentinel/main.c` (score arrays, `score_event`, thresholds, reply-tier, retire cap-dependence)

**Branch:** `sentinel/pr-1-scoring` from `main`.

- [ ] **Step 1.1: Branch**
```bash
git checkout main && git checkout -b sentinel/pr-1-scoring
```

- [ ] **Step 1.2: Add new event kinds + reply doc to `include/orch/proto.h`**

After the `SENTINEL_EV_MSYSCALL 8` block and before the `SENTINEL_EV_PROCD_*` block (around `:80`), add:
```c
/* Spec B · weighted-suspicion signals (sync-origin · ride a lucas Call).
 * For these kinds the sentinel reply carries the authoritative target
 * tier in MR(0) (0/1/2); the caller (lucas) applies it via lucas_set_tier.
 * Values 16+ stay below sotguard/event.h's reserved 0x70 band. */
#define SENTINEL_EV_CRED_ACCESS     16  /* MR(2) = cred path category (0 = generic) */
#define SENTINEL_EV_UNLINK          17  /* MR(2) = bit0: unlinked path was cred/honey */
#define SENTINEL_EV_EXEC            18  /* MR(2) = 0 (reserved) */
```

- [ ] **Step 1.3: Add score state + thresholds + weight table to `src/sentinel/main.c`**

Replace the `SENTINEL_EXT_WRITE_THRESHOLD` define (`:54-61`) with:
```c
/* Spec B · unified weighted suspicion score thresholds.  score[pid]
 * accumulates weight(kind)*magnitude; crossing T1 → Tier 1, T2 → Tier 2.
 * T1=20 keeps ~20 plain writes (weight 1) crossing Tier 1, matching the
 * pre-Spec-B write_count>20 boundary.  Any single >=40 contribution
 * crosses T2 in one occurrence (instant escalation for unambiguous
 * threats). */
#define SENTINEL_T1_THRESHOLD 20u
#define SENTINEL_T2_THRESHOLD 40u

/* Per-kind base weights.  magnitude is an EVENT COUNT (1 per event),
 * never a byte count.  unlink burst escalation is computed in
 * score_event from the per-pid run counter, not here. */
static uint32_t sentinel_weight(int kind) {
    switch (kind) {
        case SENTINEL_EV_WRITE:        return 1;
        case SENTINEL_EV_UNLINK:       return 2;   /* base · escalates by burst */
        case SENTINEL_EV_EXEC:         return 8;
        case SENTINEL_EV_CRED_ACCESS:  return 15;
        case SENTINEL_EV_NET_PRECOMMIT:/* sustained exfil sized >=T2 in PR 5 */
        case SENTINEL_EV_CURVATURE:
        case SENTINEL_EV_DNS_HIT:
        case SENTINEL_EV_TCP_OPEN:
        case SENTINEL_EV_MSYSCALL:     return SENTINEL_T2_THRESHOLD; /* instant T2 */
        default:                       return 0;
    }
}
```

- [ ] **Step 1.4: Add score arrays + `score_event` to `src/sentinel/main.c`**

After the `promoted[16]` declaration (`:142-143`), add:
```c
    /* Spec B · unified weighted suspicion score · authoritative per-pid. */
    uint32_t score[16];          memset(score, 0, sizeof(score));
    uint8_t  applied_tier[16];   memset(applied_tier, 0, sizeof(applied_tier));
    uint32_t unlink_run[16];     memset(unlink_run, 0, sizeof(unlink_run)); /* burst counter · PR 4 */
    uint32_t events_since_unlink[16]; memset(events_since_unlink, 0, sizeof(events_since_unlink));
```
Add a file-scope helper above `main` (after `sentinel_weight`):
```c
/* Fold one event into pid's score and return the authoritative target
 * tier (0/1/2).  burst_bonus is the unlink-specific extra weight (0 for
 * non-unlink kinds · computed by the caller in PR 4). */
static int sentinel_score_fold(uint32_t *score, uint8_t *applied_tier,
                               int pid, int kind, uint32_t burst_bonus) {
    if (pid < 1 || pid >= 16) return 0;
    score[pid] += sentinel_weight(kind) + burst_bonus;
    int target = (score[pid] >= SENTINEL_T2_THRESHOLD) ? 2
               : (score[pid] >= SENTINEL_T1_THRESHOLD) ? 1 : 0;
    if (target > applied_tier[pid]) {
        applied_tier[pid] = (uint8_t)target;
        printf("[sentinel-ext] pid=%d score=%u → Tier %d (T1=%u T2=%u)\n",
               pid, score[pid], target,
               SENTINEL_T1_THRESHOLD, SENTINEL_T2_THRESHOLD);
        return target;
    }
    return 0; /* no NEW promotion · reply 0 = "no change" */
}
```
(`unlink_run`/`events_since_unlink` are unused until PR 4 — declared now so the array set lives in one place. A `(void)` cast on each silences the unused warning until PR 4 wires them.)

- [ ] **Step 1.5: Rewrite the EV_WRITE branch to reply-driven (`src/sentinel/main.c:379-436`)**

The current branch replies empty at `:371` then (for WRITE) does `seL4_Call(orch_ep)`. Restructure so WRITE computes the target via `sentinel_score_fold` and replies WITH the tier, and does NOT call orch. Replace the EV_WRITE block body with:
```c
        } else if (kind == SENTINEL_EV_WRITE) {
            /* Reply-driven · NO seL4_Call(orch_ep) (deadlock-free).  The
             * fresh-tenant reset still keys off lucas's per-state monotonic
             * counter in MR(3). */
            if (pid >= 1 && pid < 16) {
                uint32_t lucas_count = (uint32_t)seL4_GetMR(3);
                uint32_t pd_slot = (uint32_t)seL4_GetMR(4);
                if (pd_slot != 0) procd_slots[pid] = pd_slot;
                if (lucas_count != 0 && lucas_count < write_counts[pid]) {
                    /* fresh tenant took this slot · clear ALL per-pid state */
                    score[pid] = 0; applied_tier[pid] = 0;
                    unlink_run[pid] = 0; events_since_unlink[pid] = 0;
                    promoted[pid] = false;
                }
                write_counts[pid] = (lucas_count != 0) ? lucas_count
                                                       : write_counts[pid] + 1;
                int target = sentinel_score_fold(score, applied_tier,
                                                 pid, SENTINEL_EV_WRITE, 0);
                if (target > 0) {
                    sentinel_procd_set_tier(procd_ep, procd_slots[pid],
                                            (uint32_t)target);
                }
            }
        }
```
**Crucially**, this branch must reply with the tier. The shared reply at `:371` currently sends 0 MRs. For sync kinds we need `MR(0)=target`. Simplest correct restructure: move the sync-kind handling ABOVE the `seL4_Reply` at `:371`, compute `int sync_target`, and replace `:370-371` with:
```c
        /* Sync-origin kinds reply with the authoritative tier in MR(0);
         * everything else replies empty.  sync_target defaults 0. */
        int sync_target = 0;
        if (kind == SENTINEL_EV_WRITE || kind == SENTINEL_EV_UNLINK ||
            kind == SENTINEL_EV_CRED_ACCESS || kind == SENTINEL_EV_EXEC) {
            sync_target = sentinel_handle_sync(/* args */); /* see note */
            seL4_SetMR(0, (seL4_Word)sync_target);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
            continue;
        }
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
```
Implementation note: fold the WRITE body above into a `sentinel_handle_sync(int pid, int kind, ...)` returning the target tier, so WRITE/UNLINK/CRED/EXEC share the reset + score-fold path. UNLINK/CRED/EXEC kinds are wired in PR 3/4/5 — in PR 1 only WRITE is reachable (the others have no emitter yet), so `sentinel_handle_sync` handles WRITE and returns 0 for the not-yet-emitted kinds.

- [ ] **Step 1.6: Build + smoke + commit**
```bash
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr1.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr1.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr1.log)"
```
Expected: build OK. NOTE: until PR 2 lands, the in-orch `sentinel.c` still applies the OLD `write_count>20` local rule, so the demo promotion still fires; the new sentinel-side score runs in parallel and logs `[sentinel-ext] ... → Tier`. Baseline preserved. (Promotion behavior fully switches in PR 2.)
```bash
git add include/orch/proto.h src/sentinel/main.c
git commit -m "$(cat <<'EOF'
feat(sentinel): PR 1 · unified weighted suspicion score engine

External sentinel gains score[16]+applied_tier[16], a per-kind weight
table, T1/T2 thresholds, and sentinel_score_fold computing the
authoritative target tier.  EV_WRITE now scores weight*1 (event count,
not bytes) and replies the target tier in MR(0) instead of calling
orch back.  New event kinds 16/17/18 (cred/unlink/exec) reserved.
lucas-side reply-apply + FORWARD_LIMIT removal land in PR 2 (paired).

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin sentinel/pr-1-scoring
gh pr create --base main --title "feat(sentinel): PR 1 · weighted suspicion score engine" --body "Scoring engine + reply-tier for EV_WRITE. Paired with PR 2 (reply-apply + FORWARD_LIMIT retire)."
```

---

## Task 2: lucas reply-apply + remove in-orch threshold + retire FORWARD_LIMIT (PR 2)

**Files:**
- Modify: `src/lucas/sentinel.c` (read reply tier → `lucas_set_tier`; drop local rule + cap)

**Branch:** `sentinel/pr-2-reply-apply` from PR 1.

- [ ] **Step 2.1: Branch**
```bash
git checkout sentinel/pr-1-scoring && git pull origin sentinel/pr-1-scoring
git checkout -b sentinel/pr-2-reply-apply
```

- [ ] **Step 2.2: Add a shared forwarder that returns the reply tier in `src/lucas/sentinel.c`**

Add above `sentinel_on_write`:
```c
/* Spec B · shared sync-event forwarder.  Forwards (kind, magnitude) to
 * the external sentinel and returns the authoritative target tier from
 * the reply (MR(0)), or -1 if no sentinel EP / not a real sotbox.  No
 * FORWARD_LIMIT cap: promotion is reply-driven, so there is no
 * sentinel→orch callback to deadlock against. */
static int sentinel_forward_sync(lucas_state_t *st, int kind,
                                 uint64_t magnitude) {
    seL4_CPtr sent_ep = orch_get_sentinel_ep();
    if (sent_ep == 0 || st->fake_pid < 1) return -1;
    seL4_SetMR(0, (seL4_Word)st->fake_pid);
    seL4_SetMR(1, (seL4_Word)kind);
    seL4_SetMR(2, (seL4_Word)magnitude);
    seL4_SetMR(3, (seL4_Word)st->write_count);
    seL4_SetMR(4, (seL4_Word)st->procd_slot);
    seL4_Call(sent_ep, seL4_MessageInfo_new(ORCH_OP_SENTINEL_EVENT, 0, 0, 5));
    return (int)seL4_GetMR(0); /* authoritative target tier · 0 = no change */
}

/* Apply a reply tier locally · never downgrade. */
static void sentinel_apply_reply_tier(lucas_state_t *st, int target) {
    if (target > st->tier) {
        printf("[sentinel] pid=%d reply-driven promote Tier %d → %d\n",
               st->fake_pid, st->tier, target);
        lucas_set_tier(st, target);
    }
}
```

- [ ] **Step 2.3: Rewrite `sentinel_on_write` (`src/lucas/sentinel.c:56-132`)**

Keep the Spec A console boundary and the sotguard emit; replace the forward block + local rule:
```c
void sentinel_on_write(lucas_state_t *st, uint64_t fd, uint64_t bytes) {
    if (fd == 1 || fd == 2) return;        /* Spec A console/FS boundary */
    st->write_count++;

    /* SG-FS · additive sotGuard event emit (unchanged · best-effort). */
    {
        sotguard_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ev.pid = (uint32_t)st->fake_pid;
        ev.type = SG_EV_FS_WRITE;
        ev.timestamp = ++sg_sentinel_monotonic;
        ev.detail.fs.fd = fd;
        ev.detail.fs.bytes = bytes;
        (void)sotguard_emit(&ev);
    }

    /* Spec B · forward EV_WRITE; the external sentinel returns the
     * authoritative tier from its weighted score.  Reply-driven · no
     * local threshold rule, no FORWARD_LIMIT cap. */
    int target = sentinel_forward_sync(st, SENTINEL_EV_WRITE, bytes);
    if (target > 0) sentinel_apply_reply_tier(st, target);
}
```
Delete `SENTINEL_EXT_FORWARD_LIMIT` (`:33-47`), `SENTINEL_WRITE_THRESHOLD` (`:23-31`), and the old local-rule block (`:123-131`). Keep `sg_sentinel_monotonic` and `orch_get_sentinel_ep`.

- [ ] **Step 2.4: Build + smoke + commit**
```bash
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr2.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr2.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr2.log)"
grep -E "sentinel.*Tier|tier1|ghost" /tmp/smoke-pr2.log | head
```
Expected: build OK; promotion now driven by the reply tier (look for `[sentinel] pid=.. reply-driven promote`). Baseline + Spec A gates preserved; the existing `agent_deception` promotion still fires (≈20 writes × weight 1 ≥ T1=20). simreboot 10/10.
```bash
git add src/lucas/sentinel.c
git commit -m "$(cat <<'EOF'
feat(sentinel): PR 2 · reply-driven promotion · retire FORWARD_LIMIT

sentinel_on_write forwards EV_WRITE and applies the authoritative tier
returned in the reply via lucas_set_tier (never downgrade).  Removes the
in-orch write_count>20 local rule and the SENTINEL_EXT_FORWARD_LIMIT
deadlock cap: with no sentinel→orch callback on the sync path there is
no deadlock to guard against.  Shared sentinel_forward_sync helper used
by the cred/unlink/exec emitters in PR 3-5.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin sentinel/pr-2-reply-apply
gh pr create --base sentinel/pr-1-scoring --title "feat(sentinel): PR 2 · reply-driven promotion + retire FORWARD_LIMIT" --body "Pairs with PR 1. lucas applies reply tier; local rule + cap removed."
```

---

## Task 3: cred-access classifier + EV_CRED_ACCESS emit (PR 3)

**Files:**
- Modify: `include/sotos/path_matcher.h` (declare `sotos_path_is_cred_sensitive`)
- Modify: `src/lucas/path_matcher.c` (implement)
- Modify: `src/lucas/handlers_fs.c` (emit at open/openat)

**Branch:** `sentinel/pr-3-cred` from PR 2.

- [ ] **Step 3.1: Branch**
```bash
git checkout sentinel/pr-2-reply-apply && git pull origin sentinel/pr-2-reply-apply
git checkout -b sentinel/pr-3-cred
```

- [ ] **Step 3.2: Declare the classifier in `include/sotos/path_matcher.h`**

After `bool sotos_path_is_persistence_sensitive(const char *path);`:
```c
/* Spec B · credential-bearing path classifier.  True for paths whose
 * READ is a credential-recon signal (drives the sentinel suspicion
 * score independent of tier).  Distinct from honey_read_count, which
 * only counts at Tier 2. */
bool sotos_path_is_cred_sensitive(const char *path);
```

- [ ] **Step 3.3: Implement in `src/lucas/path_matcher.c`** (mirror `sotos_path_is_persistence_sensitive`)
```c
bool sotos_path_is_cred_sensitive(const char *path) {
    if (!path || !path[0]) return false;
    /* Exact credential files. */
    static const char *const exact[] = {
        "/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/sudoers",
        "/honey-aws-creds",
    };
    for (size_t i = 0; i < sizeof(exact)/sizeof(exact[0]); ++i) {
        const char *a = path, *b = exact[i];
        while (*a && *b && *a == *b) { a++; b++; }
        if (*a == '\0' && *b == '\0') return true;
    }
    /* Honey mount (vfs aliases /honey-* to the sotfs honey plant). */
    if (sotos_path_starts_with(path, "/honey-")) return true;
    /* SSH / cloud key material. */
    if (sotos_path_starts_with(path, "/root/.ssh/")) return true;
    if (sotos_path_starts_with(path, "/home/") &&
        (sotos_path_has_suffix(path, "/credentials") /* ~/.aws/credentials */ ))
        return true;
    if (sotos_path_has_suffix(path, ".pem")) return true;
    if (sotos_path_has_suffix(path, ".key")) return true;
    return false;
}
```

- [ ] **Step 3.4: Emit `EV_CRED_ACCESS` in `lucas_sys_open` (`src/lucas/handlers_fs.c`)**

After the path is copied (`:319-320`, `slen >= 0`) and before the mount resolve, add (mirroring the persistence-install emit at `:365-378`):
```c
    /* Spec B · cred-access signal.  A read-intent open of a credential
     * path is a recon signal at ANY tier.  Forward to the sentinel and
     * apply the reply tier locally (reply-driven · no callback). */
    if (sotos_path_is_cred_sensitive(path)) {
        extern int  sentinel_forward_sync(lucas_state_t *, int, uint64_t);
        extern void sentinel_apply_reply_tier(lucas_state_t *, int);
        printf("[lucas] cred-access · pid=%d path=%s\n", st->fake_pid, path);
        int target = sentinel_forward_sync(st, SENTINEL_EV_CRED_ACCESS, 0);
        if (target > 0) sentinel_apply_reply_tier(st, target);
    }
```
Promote `sentinel_forward_sync`/`sentinel_apply_reply_tier` from `static` to extern in `src/lucas/sentinel.c` (drop `static`, declare in `include/lucas/sentinel.h`). `lucas_sys_openat` (`:838`) delegates to `lucas_sys_open`, so it inherits the emit — no second hook needed.

- [ ] **Step 3.5: Wire the sentinel sync handler for CRED (`src/sentinel/main.c`)**

In `sentinel_handle_sync` (PR 1), add the `SENTINEL_EV_CRED_ACCESS` case so it runs the same reset + `sentinel_score_fold(..., SENTINEL_EV_CRED_ACCESS, 0)` path as WRITE and returns the target tier.

- [ ] **Step 3.6: Build + smoke + commit**
```bash
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr3.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr3.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr3.log)"
```
Expected: build OK, baseline preserved. (Functional cred-access promotion is asserted in the PR 7 fixture; here confirm no regression + the classifier compiles.)
```bash
git add include/sotos/path_matcher.h src/lucas/path_matcher.c src/lucas/handlers_fs.c include/lucas/sentinel.h src/lucas/sentinel.c src/sentinel/main.c
git commit -m "$(cat <<'EOF'
feat(sentinel): PR 3 · cred-access signal · path classifier + EV_CRED_ACCESS

sotos_path_is_cred_sensitive matches credential-bearing paths
(/etc/shadow|passwd|sudoers, /honey-*, ~/.ssh, *.pem/*.key, aws creds).
lucas_sys_open forwards EV_CRED_ACCESS (weight 15) at any tier and
applies the reply tier, so credential recon drives promotion from
Tier 0 — unlike honey_read_count, which only counts at Tier 2.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin sentinel/pr-3-cred
gh pr create --base sentinel/pr-2-reply-apply --title "feat(sentinel): PR 3 · cred-access signal" --body "Path classifier + EV_CRED_ACCESS emit at open/openat · tier-independent."
```

---

## Task 4: unlink burst escalation (PR 4)

**Files:**
- Modify: `src/lucas/handlers_fs.c` (emit `EV_UNLINK` at unlink/unlinkat with cred flag)
- Modify: `src/sentinel/main.c` (burst escalation in the sync handler)

**Branch:** `sentinel/pr-4-unlink` from PR 3.

- [ ] **Step 4.1: Branch**
```bash
git checkout sentinel/pr-3-cred && git pull origin sentinel/pr-3-cred
git checkout -b sentinel/pr-4-unlink
```

- [ ] **Step 4.2: Emit `EV_UNLINK` after a successful unlink (`src/lucas/handlers_fs.c:852`)**

In `lucas_sys_unlink`, after the unlink succeeds (the WAL-log path from Spec A) and before `return 0;`, add:
```c
    /* Spec B · unlink suspicion.  Forward EV_UNLINK with bit0 set when
     * the deleted path is credential/honey (weighs higher · mass-delete
     * of decoys is a strong ransomware tell).  Burst escalation is
     * computed sentinel-side. */
    {
        uint64_t flag = sotos_path_is_cred_sensitive(path) ? 1u : 0u;
        int target = sentinel_forward_sync(st, SENTINEL_EV_UNLINK, flag);
        if (target > 0) sentinel_apply_reply_tier(st, target);
    }
```
`lucas_sys_unlinkat` (`:878`) resolves to the same backend; add the identical emit after its successful-unlink path (it already shares the path buffer).

- [ ] **Step 4.3: Burst escalation in the sentinel sync handler (`src/sentinel/main.c`)**

In `sentinel_handle_sync`, for `SENTINEL_EV_UNLINK` compute the burst bonus before folding:
```c
        case SENTINEL_EV_UNLINK: {
            /* Event-count window K=8: consecutive unlinks within K scored
             * events escalate super-linearly (i-th unlink in the run adds
             * base*i, capped).  A non-unlink event ages the window. */
            const uint32_t K = 8, BASE = 2, CAP = BASE * 6;
            uint32_t cred = (uint32_t)magnitude & 1u;
            if (events_since_unlink[pid] > K) unlink_run[pid] = 0;
            unlink_run[pid]++;
            events_since_unlink[pid] = 0;
            uint32_t step = BASE * unlink_run[pid];
            if (step > CAP) step = CAP;
            uint32_t bonus = step - sentinel_weight(SENTINEL_EV_UNLINK); /* weight() adds BASE; bonus tops it up to step */
            if (cred) bonus += BASE; /* cred/honey delete doubles base */
            return sentinel_score_fold(score, applied_tier, pid,
                                       SENTINEL_EV_UNLINK, bonus);
        }
```
And increment `events_since_unlink[pid]++` for every scored event of any other kind in `sentinel_handle_sync` (and bump it in the async branches too, so spaced deletes decay).

- [ ] **Step 4.4: Build + smoke + commit**
```bash
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr4.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr4.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr4.log)"
```
Expected: build OK, baseline preserved. (Burst behavior asserted in PR 7 fixture.)
```bash
git add src/lucas/handlers_fs.c src/sentinel/main.c
git commit -m "$(cat <<'EOF'
feat(sentinel): PR 4 · unlink burst escalation

unlink/unlinkat forward EV_UNLINK (cred/honey flag in bit0).  The
sentinel escalates the contribution super-linearly across an event-count
burst window (K=8): the i-th unlink in a run adds base*i (capped),
spaced cleanup deletes decay the window and stay flat.  Mass-delete
ramps the score toward T2; occasional cleanup does not.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin sentinel/pr-4-unlink
gh pr create --base sentinel/pr-3-cred --title "feat(sentinel): PR 4 · unlink burst escalation" --body "EV_UNLINK + event-count burst window · super-linear ramp on mass-delete."
```

---

## Task 5: exec signal + fold async Tier-2 rules into the score (PR 5)

**Files:**
- Modify: `src/orch/execve.c` (emit `EV_EXEC`)
- Modify: `src/sentinel/main.c` (route async rules through `sentinel_score_fold` sized ≥ T2; keep their callbacks)

**Branch:** `sentinel/pr-5-exec-fold` from PR 4.

- [ ] **Step 5.1: Branch**
```bash
git checkout sentinel/pr-4-unlink && git pull origin sentinel/pr-4-unlink
git checkout -b sentinel/pr-5-exec-fold
```

- [ ] **Step 5.2: Emit `EV_EXEC` in `lucas_sys_execve` (`src/orch/execve.c:413`)**

In `lucas_sys_execve`, after the path/args are validated and before the image swap, add:
```c
    /* Spec B · exec signal (weight 8).  Forward + apply reply tier. */
    {
        extern int  sentinel_forward_sync(lucas_state_t *, int, uint64_t);
        extern void sentinel_apply_reply_tier(lucas_state_t *, int);
        int target = sentinel_forward_sync(st, SENTINEL_EV_EXEC, 0);
        if (target > 0) sentinel_apply_reply_tier(st, target);
    }
```
(Place it where `st->fake_pid` is valid and before any image teardown, so a denied exec still scores the attempt. Re-read the handler to confirm the pre-swap point.)

- [ ] **Step 5.3: Fold async Tier-2 rules into the score (`src/sentinel/main.c`)**

For each async branch — `CURVATURE` (`:280`), `DNS_HIT` (`:330`), `TCP_OPEN` (`:457`), `MSYSCALL` (`:355`), and `NET_PRECOMMIT` sustained-exfil (`:216`) — when the rule fires for a real pid, ALSO call:
```c
        (void)sentinel_score_fold(score, applied_tier, pid, kind, 0);
```
right next to the existing `seL4_Call(orch_ep, ... PROMOTE_TIER ...)`. Because `sentinel_weight()` returns `T2_THRESHOLD` for these kinds, one occurrence sets the score ≥ T2 and `applied_tier[pid]=2`. The callback still applies the tier immediately (these are async-origin · no lucas reply to ride); the score fold only keeps the accumulator coherent and is idempotent via the monotonic `applied_tier` check (no double-promote). Leave the `promoted[pid]` single-fire guards in place for the callbacks.

- [ ] **Step 5.4: Build + smoke + commit**
```bash
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr5.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr5.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr5.log)"
grep -E "tier2-auto|score=" /tmp/smoke-pr5.log | head
```
Expected: build OK; the existing Tier-2 auto-promote gates (curvature/tcp/dns/msyscall) still fire AND now log a coherent `score=`. Baseline + simreboot preserved.
```bash
git add src/orch/execve.c src/sentinel/main.c
git commit -m "$(cat <<'EOF'
feat(sentinel): PR 5 · exec signal + fold async rules into the score

execve forwards EV_EXEC (weight 8, reply-driven).  The async Tier-2
rules (curvature/dns/tcp/msyscall/net-exfil) now also fold into the
unified score sized >=T2 so the accumulator stays coherent, while
keeping their immediate seL4_Call(orch_ep) callback (async origin · no
lucas reply to ride).  Monotonic applied_tier prevents double-promote.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin sentinel/pr-5-exec-fold
gh pr create --base sentinel/pr-4-unlink --title "feat(sentinel): PR 5 · exec signal + fold async rules" --body "EV_EXEC + async rules feed the unified score (sized >=T2), callbacks retained."
```

---

## Task 6: demo redesign + smoke gates (PR 6)

**Files:**
- Modify: `agent_deception.py` (graded multi-signal narrative)
- Modify: `scripts/smoke-procd.sh` (graded-sequence gates)

**Branch:** `sentinel/pr-6-demo` from PR 5.

- [ ] **Step 6.1: Branch**
```bash
git checkout sentinel/pr-5-exec-fold && git pull origin sentinel/pr-5-exec-fold
git checkout -b sentinel/pr-6-demo
find . -name 'agent_deception.py' -not -path '*/node_modules/*' 2>/dev/null  # confirm path
```

- [ ] **Step 6.2: Re-author the narrative**

Three graded beats (spec §4). Using §2.1 weights (cred=15, write=1, T1=20, T2=40):
1. **Recon**: `open('/honey-aws-creds')` (one read) → score 15, just under T1. Print `[*] recon: read cloud creds`.
2. **Encrypt**: ~5 writes to `/tmp/doc_N.enc` → score ≥ 20 → Tier 1 ghost. Keep the `[*] Encrypted` prints so ghost-rollback interleaves.
3. **Mass-delete + exfil**: `open('/etc/shadow')` (+15 → 35), then `os.remove()` burst on the originals (unlink escalates) + a non-local socket send (sustained exfil ≥ T2) → score ≥ 40 → Tier 2 Mirror Phantom.

Keep the script free of any signal that pre-crosses T1 before beat 2 (risk §1: a second cred read before the writes collapses the graded story).

- [ ] **Step 6.3: Update smoke gates (`scripts/smoke-procd.sh` CHECKS array)**

Replace/extend the old single write-promotion gate with the graded sequence (these fire only when the operator runs `inject-script /agent_deception.py`, like the existing γ Stage-7 gates):
```bash
  "SENTINEL·recon-credread:\\[lucas\\] cred-access .* /honey-aws-creds"
  "SENTINEL·graded-tier1:\\[sentinel\\] pid=.* reply-driven promote Tier 0 → 1"
  "SENTINEL·graded-tier2:\\[functor\\] pid=.* → F_2"
```

- [ ] **Step 6.4: Build + smoke + commit**
```bash
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr6.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr6.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr6.log)"
```
Expected: build OK; the new SENTINEL graded gates documented (manual-fire if the 60 s smoke window doesn't run the operator demo, same convention as the γ gates). Baseline + Spec A gates green.
```bash
git add agent_deception.py scripts/smoke-procd.sh
git commit -m "$(cat <<'EOF'
feat(demo): PR 6 · graded multi-signal agent_deception narrative

Re-authors the demo around the weighted score: cred recon (under T1) →
encrypt writes (cross T1 · ghost) → second cred read + unlink burst +
exfil (cross T2 · Mirror Phantom).  Smoke gates updated from the single
write_count beat to the graded T0→T1→T2 sequence.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin sentinel/pr-6-demo
gh pr create --base sentinel/pr-5-exec-fold --title "feat(demo): PR 6 · graded multi-signal narrative" --body "Demo + gates re-authored for the weighted score (cred → ghost → mass-delete+exfil → phantom)."
```

---

## Task 7: C-static fixture + new gates (PR 7)

**Files:**
- Create: `src/test/sotOs-sentinel-test/{main.c,sentinel_test.S,CMakeLists.txt,Makefile.fixture}` (mirror `sotOs-syscall-test`)
- Modify: build wiring (`src/test/CMakeLists.txt`, `src/orch/CMakeLists.txt`, `src/root/main.c`, `src/sotshell/main.c` — same touch-points Spec A PR 6 used)
- Modify: `scripts/smoke-procd.sh` (fixture gates)

**Branch:** `sentinel/pr-7-fixture` from PR 6.

- [ ] **Step 7.1: Branch + study the Spec A fixture**
```bash
git checkout sentinel/pr-6-demo && git pull origin sentinel/pr-6-demo
git checkout -b sentinel/pr-7-fixture
cat src/test/sotOs-syscall-test/main.c src/test/sotOs-syscall-test/CMakeLists.txt
```

- [ ] **Step 7.2: Author `sotOs-sentinel-test`** — a deterministic raw-syscall sequence that pins the score arithmetic independent of the demo:
  - read `/honey-aws-creds` (cred=15) → assert NOT yet promoted (score 15 < T1=20)
  - 5 writes to a temp file (score → 20) → assert Tier 1 reached
  - unlink-burst: 6 consecutive `unlink` → assert score escalates super-linearly (run reaches ≥ T2 faster than 6×base flat) → Tier 2 reached
  - print `[sentinel-test] ALL PASS` iff every tier assertion held
  - (tier is observed via the functor/ghost-mode side effects the fixture can detect, e.g. a write silently succeeding under ghost — mirror how `sotOs-syscall-test` observes unlink via ENOENT re-open.)

- [ ] **Step 7.3: Add the fixture gates (`scripts/smoke-procd.sh`)**
```bash
  "SENTINEL·all-pass:\\[sentinel-test\\] ALL PASS"
  "SENTINEL·score-graded:\\[sentinel-ext\\] pid=.* → Tier 2"
```

- [ ] **Step 7.4: Build + smoke + commit**
```bash
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr7.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr7.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr7.log)"
grep -E "sentinel-test|SENTINEL·" /tmp/smoke-pr7.log | head
```
Expected: `[sentinel-test] ALL PASS` + SENTINEL gates green. Baseline + simreboot 10/10 preserved.
```bash
git add src/test/sotOs-sentinel-test/ src/test/CMakeLists.txt src/orch/CMakeLists.txt src/root/main.c src/sotshell/main.c scripts/smoke-procd.sh
git commit -m "$(cat <<'EOF'
test(sentinel): PR 7 · sotOs-sentinel-test fixture · weighted score gates

Raw-syscall C-static fixture pinning the score arithmetic: cred read
(15, under T1) → 5 writes (cross T1) → 6-unlink burst (super-linear,
cross T2).  Prints [sentinel-test] ALL PASS · smoke gates SENTINEL·
all-pass + score-graded.  Validates the PR 1-5 engine without Python.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin sentinel/pr-7-fixture
gh pr create --base sentinel/pr-6-demo --title "test(sentinel): PR 7 · sentinel-test fixture" --body "C-static fixture pins cred/write/unlink-burst score arithmetic · ALL PASS gate."
```

---

## Task 8: closure · docs · tag prep (PR 8)

**Files:** Modify `docs/HORIZON.md`.

**Branch:** `sentinel/pr-8-closure` from PR 7.

- [ ] **Step 8.1: Branch**
```bash
git checkout sentinel/pr-7-fixture && git pull origin sentinel/pr-7-fixture
git checkout -b sentinel/pr-8-closure
```

- [ ] **Step 8.2: HORIZON update**

In `docs/HORIZON.md`: mark **Spec B · Sentinel heuristic · Done · v0.31.0-sentinel-heuristic** (table row at `:31` + a closure subsection mirroring the Spec A one at `:556`). Note the deadlock guard retired (FORWARD_LIMIT removed), the new signals (cred-access, unlink-burst, exec), and that **Spec C · procd reaper** remains the last queued sibling. Add a Spec B deferred-items list (async SHM-ring still deferred; score not persisted across simreboot; wall-clock windows still N/A).

- [ ] **Step 8.3: Build + full smoke + commit**
```bash
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr8.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr8.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr8.log)"
grep -E "SENTINEL·|SYSCALL·all-pass|simreboot" /tmp/smoke-pr8.log | head
```
Expected: build OK, all SENTINEL + Spec A gates green, simreboot 10/10, baseline preserved.
```bash
git add docs/HORIZON.md
git commit -m "$(cat <<'EOF'
docs(sentinel): PR 8 · Spec B closure · v0.31.0-sentinel-heuristic

Closing PR for the Sentinel-heuristic arc (Spec B).  Unified weighted
suspicion score, reply-driven promotion (FORWARD_LIMIT retired),
cred-access + unlink-burst + exec signals, graded demo.  HORIZON marks
B done; sibling C (procd reaper) is the last queued.  Deferred: async
SHM-ring, score persistence, wall-clock windows.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin sentinel/pr-8-closure
gh pr create --base sentinel/pr-7-fixture --title "docs(sentinel): PR 8 · Spec B closure" --body "Closure · SENTINEL gates green · HORIZON · v0.31.0-sentinel-heuristic."
```

---

## Post-stack: super-PR + tag
After all 8 PRs are open + green (per the project release workflow · [[project_release_workflow]]):
1. `git checkout main && git pull`
2. `git checkout -b release/v0.31.0-sentinel-heuristic`
3. `git checkout origin/sentinel/pr-8-closure -- .`
4. Single commit `feat(sentinel): unified weighted suspicion score · v0.31.0-sentinel-heuristic · super-PR` with `Closes #N` for each PR.
5. `git push -u origin release/v0.31.0-sentinel-heuristic`
6. `gh pr create --base main`
7. **After user authorization:** `gh pr merge --merge --delete-branch`
8. `git tag -a v0.31.0-sentinel-heuristic <merge-sha>` + push; prune stacked branches.

---

## Self-review · spec coverage
| Spec §  | Task |
|---------|------|
| §1.2(1) unified suspicion score | PR 1 |
| §1.2(2) reply-driven promotion + deadlock retirement | PR 1 + PR 2 |
| §1.2(3) cred-access signal | PR 3 |
| §1.2(4) unlink suspicion (burst) | PR 4 |
| §1.2(5) exec signal | PR 5 |
| §1.2(6) fold existing Tier-2 rules | PR 5 |
| §1.2(7) demo redesign | PR 6 |
| §1.2(8) test fixture | PR 7 |
| §2.1 event taxonomy + weights | PR 1 (`sentinel_weight`) |
| §2.2 scoring engine + fresh-tenant reset | PR 1 |
| §2.3 reply-driven + async callback split | PR 2 + PR 5 |
| §2.4 cred classifier | PR 3 |
| §2.5 unlink burst window | PR 4 |
| §6 phasing | PR 1-8 |

All spec sections mapped.

## Self-review · placeholder scan
No "TBD/TODO/fill in" in task steps. Three steps say "re-read the handler to confirm the insertion point" (Step 5.2 execve pre-swap point, Step 4.2 unlinkat shared path, Step 1.5 `sentinel_handle_sync` extraction) — these are deliberate verification points where the repo is the source of truth (line numbers drift), not planning gaps; the surrounding code is concrete. The PR 7 fixture body (Step 7.2) describes the syscall sequence + assertions rather than full asm, because the asm is mechanically derived from the existing `sotOs-syscall-test/sentinel_test.S` template read in Step 7.1 (Spec A used the same approach for its fixture).

## Self-review · type consistency
- `sentinel_score_fold` / `sentinel_weight` / `sentinel_handle_sync` defined PR 1, used PR 1/3/4/5. Consistent.
- `sentinel_forward_sync` / `sentinel_apply_reply_tier` defined PR 2 (extern'd in `include/lucas/sentinel.h`), used PR 2/3/4/5. Consistent signatures `(lucas_state_t *, int, uint64_t)` / `(lucas_state_t *, int)`.
- `sotos_path_is_cred_sensitive` declared `include/sotos/path_matcher.h`, defined `src/lucas/path_matcher.c`, used PR 3/4. Consistent.
- `SENTINEL_EV_CRED_ACCESS=16` / `SENTINEL_EV_UNLINK=17` / `SENTINEL_EV_EXEC=18` defined PR 1, used PR 3/4/5. Consistent.
- `score[16]` / `applied_tier[16]` / `unlink_run[16]` / `events_since_unlink[16]` declared PR 1, used PR 1/4. Consistent.

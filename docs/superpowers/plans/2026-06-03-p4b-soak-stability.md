# Pillar-4 P4b · Soak + Stability-Over-Time — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove runtime stability over a sustained (scaled-proxy) spawn soak: orch emits periodic health stats with a root-vka leak watermark, an N×-scaled soak loop runs the workload, and a host gate quantifies the per-iteration leak drift + projects 24h headroom.

**Architecture:** A cumulative `g_root_pages_total` counter in `orch_parent_new_pages` (the orch ROOT-vka client-vspace bookkeeping allocator = the documented residual leak source) is the watermark. `orch_emit_stats()` prints `[stats] ...` from the shell-window SPAWN reap every `STATS_EVERY` spawns. `cmd_soak` (a longer churn) drives the proxy. `scripts/soak.sh` parses the stats, computes the `root_pages` slope (frames/iter), and reports survival + drift + projection.

**Tech Stack:** C (orch, seL4), the existing churn spawn path (`hello-linux.bin`), bash host gate, QEMU headless.

**Branch:** `p4b-soak-stability` (off `main` = v0.75.0). One super-PR `v0.76.0-p4b-soak`.

**Conventions:** `ps -C qemu-system-x86_64 --no-headers` — NEVER pkill operator QEMU. **`rm build/images/sotfs.img && just build` before any boot that depends on a sotshell change** (the P4a binstore-persist-coupling lesson — a stale rwbinstore shadows the fresh sotshell). Judge by regression-delta, not exit-0. `LC_ALL=C grep -a`. One boot/verify/commit at a time. printf is line-buffered — never mix with serial_putc on a line.

---

## File Structure

| File | Responsibility | Task |
|---|---|---|
| `src/orch/spawn.c` (modify) | `g_root_pages_total` counter in `orch_parent_new_pages` + `orch_root_pages_total()` accessor | A |
| `src/orch/main.c` (modify) | `orch_emit_stats()` + call it from the shell-window SPAWN reap every `STATS_EVERY` | A |
| `src/sotshell/main.c` (modify) | `cmd_soak` (SOAK_N spawn loop + `[soak]` markers) + dispatch + early `"soak"` demo entry | B |
| `scripts/soak.sh` (create) | host leak-drift gate: parse `[stats]` → slope + projection + survival + arena-no-leak | C |
| `justfile` (modify) | `run-soak` recipe (clone of `run-validate`) | C |

---

## Task A: The root-vka leak watermark + periodic `[stats]`

**Files:** Modify `src/orch/spawn.c`, `src/orch/main.c`.

- [ ] **Step 1: Add the cumulative counter + accessor in `src/orch/spawn.c`**

Near the other file-scope statics (e.g. by `g_parent_vspace_bump`), add:
```c
/* P4b · CUMULATIVE count of ROOT-vka DATA pages backed for PER-SPAWN client-vspace
 * bookkeeping (the residual that is NOT arena-revoked — arena.h:47; sotbox_destroy
 * only arena-revokes, orch_reclaim_client_vspace is never called, so these pages
 * genuinely accumulate). Its slope over a soak == the per-spawn leak rate. This is
 * a LOWER BOUND: it counts the data frame, not the sel4utils paging intermediates.
 * NOT an inflight gauge (no decrement — reap never reclaims these). */
static long g_root_pages_total = 0;
long orch_root_pages_total(void) { return g_root_pages_total; }
```
In `orch_parent_new_pages`, in the per-page loop, AFTER the `sel4utils_map_page` success check (after the `if (err) { ...; return NULL; }` at ≈spawn.c:204-208), increment — **GUARDED on `vs` to EXCLUDE the one-time staging path** (5-critic B1, make-or-break):
```c
        if (vs) ++g_root_pages_total;   /* P4b · per-spawn client-vspace bookkeeping only */
```
**WHY the `if (vs)`:** `orch_parent_new_pages` has exactly TWO callers — `orch_spawn_stage` (spawn.c:238) calls it `(NULL, ...)` for the ONE-TIME 28 MiB / 7168-page staging region; the PER-SPAWN client-vspace path (`create_client_vspace`→`sel4utils_get_vspace`→`g_parent_vspace.new_pages`, wired at spawn.c:405) is invoked by the vspace lib with the vspace pointer (non-NULL). Counting BOTH would dwarf the per-spawn residual (~a few frames) with the 7168-page staging bump and make the slope garbage. `if (vs)` counts only the per-spawn residual. (honey.c/shm_pool.c only *copy the idiom* — they do not call this function, so they do not pollute the counter.) The metric is cumulative (the per-spawn residual is never reclaimed at reap — confirmed sotbox_table.c:167 arena-revoke-only); no decrement.

- [ ] **Step 2: Declare the accessor for main.c**

Near the `extern int sotbox_spawn_into(...)` in `src/orch/main.c` (~line 63), add:
```c
extern long orch_root_pages_total(void);
```

- [ ] **Step 3: Add `orch_emit_stats` + the periodic hook in `src/orch/main.c`**

Above the dispatch loop (near `orch_handle_validate`), add:
```c
/* P4b · periodic stability heartbeat. free_arenas (wholesale-reclaim metric — must
 * return to MAX each reap → no arena leak); live_sotbox (must return to baseline);
 * root_pages (cumulative ROOT-vka bookkeeping pages — the leak slope). printf ALONE
 * on the line (serial_putc interleave gotcha). */
#define STATS_EVERY 25u
static uint32_t g_soak_spawn_count = 0;
static void orch_emit_stats(uint32_t iter)
{
    extern int sotbox_arena_pool_count_free(void);
    extern int sotbox_alive_count(void);
    printf("[stats] iter=%u free_arenas=%d/%d live_sotbox=%d root_pages=%ld tsc=%llu\n",
           iter, sotbox_arena_pool_count_free(), (int)SOTBOX_MAX_SLOTS,
           sotbox_alive_count(), orch_root_pages_total(),
           (unsigned long long)sottrace_rdtsc());
}
```
(**5-critic B4: use `SOTBOX_MAX_SLOTS`** — `SOTBOX_ARENA_MAX` is a PRIVATE `#define` in arena.c, NOT visible in main.c; `SOTBOX_MAX_SLOTS`=8 is in sotbox.h (already included). `sottrace_rdtsc()` is from P3 — confirm reachable in main.c (grep its decl), else drop the `tsc=` field. The `free_arenas` X/Y prints Y=SOTBOX_MAX_SLOTS=8 literally, but `sotbox_arena_pool_count_free()` counts free among the LAZILY-grown `g_arena_count` (arena.c:163) — so the gate anchors arena-no-leak to the FIRST sample's observed value, not the literal 8, see Task C.)

- [ ] **Step 4: Call it from the shell-window SPAWN reap (every `STATS_EVERY`)**

In `src/orch/main.c`, the shell-window SPAWN branch, AFTER `orch_fault_loop` returns + before/after `sotbox_reset_primary` (≈line 2161-2162):
```c
                                if (s_rc == 0) {
                                    printf("[orch] sotShell SPAWN entering fault loop\n");
                                    orch_fault_loop(orch_get_fault_ep());
                                    printf("[orch] sotShell SPAWN fault loop returned · resuming shell\n");
                                    sotbox_reset_primary();
                                    /* P4b · stats heartbeat: at the FIRST spawn (start
                                     * anchor, S4) + every STATS_EVERY after. Fires at the
                                     * post-reap point so free_arenas/live_sotbox are at
                                     * steady-state (no in-flight sibling). */
                                    ++g_soak_spawn_count;
                                    if (g_soak_spawn_count == 1 ||
                                        g_soak_spawn_count % STATS_EVERY == 0)
                                        orch_emit_stats(g_soak_spawn_count);
                                }
```

- [ ] **Step 5: Build**

Run: `just build`
Expected: exit 0, no warnings. (No boot — counters/stats are inert until a soak drives spawns.)

- [ ] **Step 6: Commit**

```bash
git add src/orch/spawn.c src/orch/main.c
git commit -m "feat(p4b): root-vka leak watermark (g_root_pages_total) + periodic [stats] heartbeat

g_root_pages_total counts ROOT-vka client-vspace bookkeeping pages (the documented
per-spawn residual); orch_emit_stats emits free_arenas/live_sotbox/root_pages every
STATS_EVERY spawns from the shell-window SPAWN reap.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task B: `cmd_soak` (the N×-scaled soak loop) + early demo wiring

**Files:** Modify `src/sotshell/main.c`.

- [ ] **Step 1: Read `cmd_churn` to clone its exact spawn idiom**

Read `src/sotshell/main.c` `cmd_churn` (1999-2028): the `orch_spawn_msg_t` build (binname `hello-linux.bin`, argc/argv), the `seL4_MessageInfo_new(ORCH_OP_SPAWN, 0, 0, nw)` + `seL4_Call(orch_ep, info)`, the per-iter `[churn] iter` print, the exhaustion `rc!=0` STOP, the survival print.

- [ ] **Step 2: Add `cmd_soak` (a longer churn = the 24h proxy)**

After `cmd_churn`, add (mirror its body exactly; SOAK_N is a boot-safe proxy, NOT 24h):
```c
/* P4b · soak = a longer churn (SCALED 24h PROXY, not literal 24h). Drives SOAK_N
 * sequential spawn+reap iters of hello-linux.bin; orch emits [stats] every
 * STATS_EVERY spawns (free_arenas/live_sotbox/root_pages). The host gate
 * scripts/soak.sh computes the root_pages slope (frames/iter) + projects 24h. */
#define SOAK_N 300   /* 5-critic B3 · scaled 24h PROXY; 500 times out (~0.88s/spawn · P4a evidence) */
static int cmd_soak(seL4_CPtr orch_ep)
{
    printf("[soak] start · %d iterations (SCALED PROXY · not literal 24h)\n", SOAK_N);
    for (int i = 1; i <= SOAK_N; i++) {
        static orch_spawn_msg_t s_msg;   /* static · 456B · keep off the stack */
        memset(&s_msg, 0, sizeof(s_msg));
        strlcpy(s_msg.binname, "hello-linux.bin", ORCH_SPAWN_BINNAME_BYTES);
        s_msg.argc = 1;
        memcpy(s_msg.argv_pool, "hello", sizeof("hello"));   /* argv[0]="hello" — MIRROR cmd_churn (S2) */
        /* MIRROR cmd_churn exactly (S1): trusted=1, pledge=PLEDGE_ALL — the soak is the
         * stability/immortality proof (a longer churn), NOT the fork-bomb/Tier-2 path;
         * trusted=0 would change promotion + break the churn->soak scaling. */
        s_msg.initial_tier = 0; s_msg.trusted = 1; s_msg.pledge = (uint64_t)-1; s_msg.profile = 0;
        size_t nw = sizeof(s_msg) / sizeof(seL4_Word);
        seL4_Word *src = (seL4_Word *)&s_msg;
        for (size_t w = 0; w < nw; ++w) seL4_SetMR(w, src[w]);
        seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_SPAWN, 0, 0, nw);
        seL4_MessageInfo_t r = seL4_Call(orch_ep, info);
        long rc = (long)seL4_MessageInfo_get_label(r);
        if ((i % 50) == 0) printf("[soak] iter %d/%d rc=%ld\n", i, SOAK_N, rc);
        if (rc != 0) { printf("[soak] STOP at iter %d · rc=%ld (exhaustion)\n", i, rc); return 0; }
    }
    printf("[soak] %d/%d survived\n", SOAK_N, SOAK_N);
    return 0;
}
```
**Match the REAL `cmd_churn` field names** (the `orch_spawn_msg_t` member names: `binname`/`argc`/`argv_pool`/`initial_tier`/`trusted`/`profile`/`pledge` per proto.h — grep the struct; if churn uses a helper to pack argv, use the same). Use the file's `strlcpy`/`ORCH_SPAWN_*` constants. `hello-linux.bin` is the churn fixture (confirm the exact name from cmd_churn).

- [ ] **Step 3: Dispatch `cmd_soak`**

In `run_command`, near the `if (strcmp(cmd, "churn") == 0) return cmd_churn(orch_ep);` (≈3450):
```c
    if (strcmp(cmd, "soak") == 0)     return cmd_soak(orch_ep);
```

- [ ] **Step 4: Add an EARLY `"soak"` demo entry**

In `demo_commands[]`, add `"soak",` right after the `"validate"` entry (the early position after `"wl-evil"` — so it runs within the boot window, before the live-drain/flood tail). (Keep `"churn"` at its existing spot as the fast 250 regression.)

- [ ] **Step 5: Build**

Run: `just build`
Expected: exit 0.

- [ ] **Step 6: Commit**

```bash
git add src/sotshell/main.c
git commit -m "feat(p4b): cmd_soak — N-scaled spawn soak (24h proxy) + early demo entry

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task C: Host leak-drift gate `scripts/soak.sh` + `run-soak`

**Files:** Create `scripts/soak.sh`; modify `justfile`.

- [ ] **Step 1: Add the `run-soak` recipe to `justfile`**

Clone `run-validate` (the P4a recipe — headless + filter-dump). Name it `run-soak timeout="240" log="/tmp/p4b.log"`, pcap `/tmp/soak.pcap`. (Match run-validate's exact QEMU args + NO pkill.)

- [ ] **Step 2: Create `scripts/soak.sh`**

```bash
#!/usr/bin/env bash
# Pillar-4 P4b · host leak-drift gate.
# *** SCALED 300-spawn PROXY MEASUREMENT — NOT a literal 24h validation. ***
# The slope enables extrapolation only. Parses [stats] (ANCHORED per-line so the
# fields stay paired even amid the flood): survival + arena-no-leak + the root_pages
# SLOPE (frames/iter) + a projection. Exit 0 = survived + drift quantified.
set -u
LOG="${1:-/tmp/p4b.log}"
REPORT="scripts/soak-report.txt"; : > "$REPORT"
say(){ echo "$*" | tee -a "$REPORT"; }
say "=== P4b soak report ($(wc -l < "$LOG") log lines) ==="
say "    *** SCALED 300-spawn PROXY · NOT a literal 24h validation (extrapolation only) ***"
fail=0

# survival
if LC_ALL=C grep -aqE '\[soak\] [0-9]+/[0-9]+ survived' "$LOG"; then
    say "PASS  soak survived ($(LC_ALL=C grep -aoE '\[soak\] [0-9]+/[0-9]+ survived' "$LOG" | head -1))"
else say "FAIL  soak did NOT survive (exhaustion or never ran)"; fail=1; fi

# ANCHORED parse (B2): pull each WHOLE [stats] line, extract the 3 fields per-line in
# lockstep into paired arrays (independent greps would desync on flood-spliced lines).
iters=(); arenas=(); arena_den=(); rootp=()
while IFS= read -r line; do
    it=$(printf '%s' "$line" | grep -oE 'iter=[0-9]+'        | grep -oE '[0-9]+')
    af=$(printf '%s' "$line" | grep -oE 'free_arenas=[0-9]+' | grep -oE '[0-9]+')
    ad=$(printf '%s' "$line" | grep -oE 'free_arenas=[0-9]+/[0-9]+' | grep -oE '/[0-9]+' | grep -oE '[0-9]+')
    rp=$(printf '%s' "$line" | grep -oE 'root_pages=[0-9]+'  | grep -oE '[0-9]+')
    [ -n "$it" ] && [ -n "$rp" ] || continue   # skip a serial-spliced/garbled [stats] line
    iters+=("$it"); arenas+=("$af"); arena_den+=("$ad"); rootp+=("$rp")
done < <(LC_ALL=C grep -aE '\[stats\] iter=[0-9]+ free_arenas=[0-9]+/[0-9]+ live_sotbox=[0-9]+ root_pages=[0-9]+' "$LOG")
nsamp=${#rootp[@]}
say "INFO  $nsamp clean [stats] samples"
if [ "$nsamp" -lt 2 ]; then say "FAIL  <2 stats samples — soak/stats not emitting (cannot compute slope)"; fail=1; fi

# print every sample (transparency) + check root_pages monotone non-decreasing
mono=1
for ((i=0;i<nsamp;i++)); do
    say "      sample: iter=${iters[i]} free_arenas=${arenas[i]}/${arena_den[i]} root_pages=${rootp[i]}"
    [ "$i" -gt 0 ] && [ "${rootp[i]}" -lt "${rootp[i-1]}" ] && mono=0
done
[ "$nsamp" -ge 2 ] && { [ "$mono" -eq 1 ] && say "PASS  root_pages monotone non-decreasing" || say "WARN  root_pages NON-monotone (suspect parse/measurement)"; }

# arena no-leak (S3): anchor to the FIRST sample's steady-state value (pool grows lazily;
# the printf denominator is the literal 8, not necessarily the steady free count).
if [ "$nsamp" -ge 1 ]; then
    base="${arenas[0]}"; arena_leak=0
    for a in "${arenas[@]}"; do [ "${a:-0}" -ne "${base:-0}" ] && arena_leak=1; done
    [ "$arena_leak" -eq 0 ] && say "PASS  arena no-leak (free_arenas==$base steady at every post-reap sample)" \
                            || say "WARN  free_arenas varied (a [stats] caught a sibling in-flight — inspect)"
fi

# leak SLOPE (B2/S8): first vs last; dr==0 with di>0 is SUSPECT (flag), not auto-PASS.
if [ "$nsamp" -ge 2 ]; then
    rp0=${rootp[0]}; rpN=${rootp[$((nsamp-1))]}; it0=${iters[0]}; itN=${iters[$((nsamp-1))]}
    di=$((itN - it0)); dr=$((rpN - rp0))
    if [ "$di" -gt 0 ]; then
        slope_milli=$(( dr * 1000 / di ))   # milli-frames/spawn
        say "INFO  root_pages $rp0 -> $rpN over $di spawns · DRIFT = $((slope_milli/1000)).$(printf '%03d' $((slope_milli%1000))) frames/spawn"
        if [ "$dr" -eq 0 ]; then
            say "WARN  zero drift over the window — SUSPECT (residual is ~few frames/spawn; verify the counter fired, not a parse miss)"
        else
            # projection: spawns-to-exhaustion is unknown without the root-vka capacity;
            # report the drift + that a real 24h is many millions of spawns (extrapolation).
            say "INFO  drift>0 = the documented client-vspace residual (P2a/P-future fix). At ~$((slope_milli/1000)) frames/spawn the cumulative root-vka bookkeeping grows linearly; a literal 24h (millions of spawns) is the EXTRAPOLATION, not run here."
        fi
    fi
fi

# regression + fault
LC_ALL=C grep -aqE 'suite=0xc02f' "$LOG" && say "PASS  regression 0xc02f" || { say "FAIL  regression 0xc02f missing"; fail=1; }
faults=$(LC_ALL=C grep -aiE 'rootserver.*fault|Unhandled .*[Ee]xception|kernel.*(panic|halt)|alloc_frame.*failed' "$LOG" | grep -aviE 'guest|VMFault|sotbox|untyped|delegat' | wc -l)
[ "$faults" -eq 0 ] && say "PASS  fault-scan 0" || say "WARN  fault-scan $faults (inspect)"

say "=== $( [ "$fail" -eq 0 ] && echo 'SOAK PASS (scaled proxy)' || echo 'SOAK FAIL' ) ==="
exit "$fail"
```
(`chmod +x scripts/soak.sh`. The DELIVERABLE is the REPORTED frames/spawn drift — the first continuous leak-rate beyond P2a's binary exhaustion-K. The gate PASSES on survival + a credibly-parsed, monotone, non-zero slope being *reported* (it is a reporter, not a hard threshold — the residual is documented). CALIBRATE the `[stats]`/`[soak]` regexes against the real serial on the first boot.)

- [ ] **Step 3: Commit**

```bash
git add scripts/soak.sh justfile
git commit -m "feat(p4b): scripts/soak.sh leak-drift gate + run-soak recipe

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task D: Controller boot gate + super-PR closure

- [ ] **Step 1 (CONTROLLER): clean-rebuild + the soak boot gate** (ONE call; `ps -C` first; rm sotfs.img per the binstore lesson)

```bash
cd /home/lkz/sotOs
ps -C qemu-system-x86_64 --no-headers && { echo "QEMU RUNNING — BLOCKED"; exit 1; } || true
rm -f build/images/sotfs.img && just build >/dev/null 2>&1
just run-soak 260 /tmp/p4b.log >/dev/null 2>&1 &
for i in $(seq 1 200); do LC_ALL=C grep -aqiE "\[soak\] [0-9]+/[0-9]+ survived|\[soak\] STOP|POWEROFF" /tmp/p4b.log 2>/dev/null && break; sleep 1; done
wait 2>/dev/null
echo "=== CALIBRATE: stats + soak markers ==="; LC_ALL=C grep -aE "\[stats\]|\[soak\]" /tmp/p4b.log | head -25
bash scripts/soak.sh /tmp/p4b.log; echo "soak.sh rc=$?"
```
Expected (HARD gate): `[soak] 500/500 survived` (no exhaustion); ≥2 `[stats]` samples; `free_arenas==MAX` at each sample (no arena leak); the **root_pages slope reported** (the leak-rate deliverable); regression 0xc02f; fault-scan 0. `soak.sh` exits 0. If the boot times out before `[soak] survived` (too many iters), lower `SOAK_N` (500→300) and re-run. (POWEROFF informational, as P4a.)

- [ ] **Step 2 (CONTROLLER): final whole-branch review** — dispatch `feature-dev:code-reviewer` over `git diff main...HEAD`: the counter placement (only the real bookkeeping pages, no double-count), the stats hook not perturbing the SPAWN reap / churn 250, `cmd_soak` field names match `orch_spawn_msg_t`, the gate math. Fix any blocker.

- [ ] **Step 3 (CONTROLLER): push + super-PR**

```bash
git push -u origin p4b-soak-stability
gh pr create --base main --head p4b-soak-stability \
  --title "feat(pillar-4): P4b soak + stability-over-time — leak-drift gate · v0.76.0-p4b-soak" \
  --body "<P4b summary: g_root_pages_total watermark + [stats] heartbeat + cmd_soak proxy + soak.sh drift gate; the measured frames/iter + survival; scaled proxy not literal-24h; P4c next; review verdict>"
```

- [ ] **Step 4 (CONTROLLER): squash-merge + divergence guard + tag**

```bash
gh pr merge <N> --squash --delete-branch
git checkout main && git fetch origin --quiet && git reset --hard origin/main
git tag -a v0.76.0-p4b-soak -m "<summary>" $(git rev-parse HEAD)
git push origin v0.76.0-p4b-soak
git rev-parse --short v0.76.0-p4b-soak^{commit}   # == merge commit
```

- [ ] **Step 5 (CONTROLLER): memory** — update `project_pillar4_validation` (P4b: the watermark + [stats] + cmd_soak + the gate + the MEASURED frames/iter drift number) + `project_pillar2_runtime` (the client-vspace residual now has a measured rate) + `project_v1_0_manifesto` (Pillar 4 ↑) + MEMORY.md.

---

## Self-Review

**1. Spec coverage:**
- Component 1 (periodic [stats] + root-vka watermark) → Task A. ✓
- Component 2 (N×-scaled soak proxy) → Task B (cmd_soak + early entry). ✓
- Component 3 (host leak-drift gate) → Task C (soak.sh slope/projection/survival) + Task D gate. ✓
- Closure → Task D. ✓
- Risks: watermark source = the counted-alloc wrapper at orch_parent_new_pages (the residual path, not arena) → Task A Step 1; scaled-proxy honesty → spec/script wording; boot/timeout → Task D SOAK_N fallback; binstore-persist → Task D rm sotfs.img; cmd_churn untouched → Task B keeps it. ✓

**2. Placeholder scan:** No TBD. The slope/projection are computed-at-runtime (the deliverable), not placeholders. The `<summary>` in Task D PR/tag are author-at-time controller text.

**3. Type consistency:** `g_root_pages_total`/`orch_root_pages_total()` consistent (spawn.c def, main.c extern, orch_emit_stats use). `STATS_EVERY`/`g_soak_spawn_count` consistent. `cmd_soak`/`SOAK_N`/`"soak"` consistent (def, dispatch, demo entry). `[stats]`/`[soak]` markers consistent between the C printf and soak.sh regexes.

**Caveat for the implementer:** Task A's counter increments ONLY when `vs` is non-NULL (the per-spawn client-vspace path) — `orch_spawn_stage` passes NULL for the one-time 28 MiB staging and MUST be excluded. Task B mirrors `cmd_churn` EXACTLY (argv `"hello"` via memcpy, `trusted=1`, `pledge=(uint64_t)-1`). The first boot CALIBRATES the `[stats]`/`[soak]` regexes against the real serial.

**4. Post-5-critic revision (FIX_THEN_SHIP — RETHINK downgraded; all blockers applied):**
- **B1 (make-or-break, source-confirmed):** `orch_parent_new_pages` has TWO callers — `orch_spawn_stage`(NULL, 7168 staging pages) + the per-spawn `g_parent_vspace.new_pages`(non-NULL). The planned cumulative counter conflated them → garbage slope. FIX: `if (vs) ++g_root_pages_total;` excludes staging (Task A Step 1). Cumulative is honest (reap never reclaims — sotbox_destroy arena-revoke-only, `orch_reclaim_client_vspace` never called); counts the data frame only (documented lower bound; paging intermediates excluded for a clean per-spawn-constant signal — counting them adds noise/risk).
- **B2 (gate parsing):** soak.sh now ANCHORS extraction to whole `[stats]` lines + parses the 3 fields per-line in lockstep (independent greps desync on flood-spliced lines), prints every sample, flags non-monotone `root_pages`, and treats `dr==0,di>0` as SUSPECT not auto-PASS.
- **B3 (boot):** `SOAK_N=500→300` (500 ≈ 440s orch work > the window; P4a churn-250 evidence).
- **B4:** `SOTBOX_ARENA_MAX` is private to arena.c → use `SOTBOX_MAX_SLOTS` (sotbox.h) in orch_emit_stats.
- **B5:** the `extern long orch_root_pages_total(void);` in main.c (Task A Step 2) is a do-not-skip checklist item (else link failure).
- **Should-fixes:** S1 soak mirrors churn `trusted=1`/`pledge=-1` (not the fork-bomb path); S2 argv `"hello"` via memcpy (not the binname); S3 arena-no-leak anchored to the first sample's steady value (pool grows lazily); S4 `[stats]` at the first spawn too (start anchor); S5 every output tagged "SCALED 300-spawn PROXY — NOT 24h validation"; S7 `"soak"` inserted once after `"validate"`, before `"fork-bomb"`, leaving the late `"churn"` (≈4187) untouched; S8 the projection line.
- **Adjudications:** keep `hello-linux` (clean monotone signal; a Tier-2/Wayland workload may leak 2-3× more — documented as future, not a blocker); the slope is a REPORTER not a hard threshold (the residual is documented); paging-intermediates counted-as-blocker REFUTED (data-frame-only is a valid per-spawn-constant slope + a stated lower bound).

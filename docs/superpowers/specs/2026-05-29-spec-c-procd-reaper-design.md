# Spec C · procd reaper · interim zombie-table hardening (Arc B)

> **Status**: Approved design (autonomous — design decisions documented here per the operator's standing authorization to run B/C1/C2 straight through after A2).
> **Tag candidate**: `v0.37.0-reaper` (confirm at closure).
> **Arc**: B of the post-loader demo-hardening set (A loader shipped as v0.35/v0.36; B here; C1 log hygiene + C2 demo mode follow). Addresses demo-feedback item **#1 — "fix zombie table full"**.

## 1 · Goals · Scope · Non-goals

### 1.1 Why

orch is the interim process reaper. When a sotbox exits, `sotbox_record_exit(pid, exit_code)` (`src/orch/sotbox_table.c`) parks a *zombie* in a fixed array `g_zombies[MAX_ZOMBIES]` (currently `MAX_ZOMBIES = 8`, a flat linear scan) until a parent `wait4`s it (`sotbox_reap`). The array is filled first-free; **on overflow the NEW exit is dropped** and the code logs:

```
[sotbox] record_exit: zombie table full, pid=X lost
```

Two problems, both surfaced by the demo:

1. **Correctness** — the dropped exit code is unrecoverable: a later `wait4(X)` can never reap it (it parks forever or returns the wrong answer). The *newest* exit (the one most likely to be waited on imminently) is exactly the one discarded.
2. **Honesty / observability** — "lost" reads as data corruption in a demo. Nothing counts or surfaces how often it happens, so a viewer can't tell whether the system is bounded-but-honest or silently losing state.

The eventual fix is a **procd-authoritative process reaper** (procd owns the process table and GCs exited children over a read-only SHM ring). That is **blocked** by the long-standing **procd writer-gate** (no async SHM-ring transport yet; documented as an α/β/γ deferral). Arc B is the **interim hardening of orch's reaper** so the demo never silently loses an exit, with honest bounded accounting — without waiting on the writer-gate.

### 1.2 Scope

1. **Ring semantics (evict-oldest, never-lose-newest)** — when the table is full, evict the **oldest** waiting zombie to make room for the new exit, so the most recent exit is always recordable + reapable. A per-entry monotonic insertion sequence (`seq`) identifies the oldest; reap/dump/has_children are order-independent and unchanged.
2. **Honest eviction accounting** — a monotonic `g_zombies_evicted` counter + an honest log line replacing "lost":
   `[sotbox] zombie table full · evicted oldest pid=Y (evicted N total) to record pid=X`.
   A `sotbox_zombies_evicted(void)` accessor surfaces the count.
3. **Larger headroom** — `MAX_ZOMBIES` 8 → 32 (trivial BSS; the single-parent model rarely needs >1, so 32 makes eviction a genuinely rare, honestly-logged event rather than a routine one).
4. **Deterministic boot self-test** — `sotbox_reaper_selftest()` (called at orch bootstrap, before any real sotbox exits) records `MAX_ZOMBIES + 2` synthetic exits in a reserved pid range, asserts the 2 oldest were evicted (counter delta == 2) and the newest pids are reapable, drains everything it inserted, and logs a deterministic PASS line. Mirrors the proven `binstore_selftest` / rwbinstore selftest pattern — a reliable, depth-independent gate.

### 1.3 Non-goals (→ procd reaper / later)

- **ppid-scoped reaping** — the data model has no parent id and the L3a-T9 single-parent assumption holds (`wait4(-1)` reaps any zombie). Adding `ppid` threads through both `record_exit` call sites and changes `reap`/`has_children` semantics; deferred to the procd-authoritative reaper where the process table owns parentage.
- **procd-authoritative GC** — procd owning the table + reaping over an SHM ring is **blocked by the procd writer-gate**; out of scope. Arc B explicitly hardens the *interim* orch reaper and says so in the closure docs.
- **No change to the wait4 / fault-loop wakeup path** — `sotbox_try_wakeup_waiter`, the SaveCaller reply-cap flow, and the `wait4` park/ECHILD logic are load-bearing and untouched; only `record_exit`'s full-handling + the table's backing representation change.

---

## 2 · Architecture

```
sotbox_record_exit(pid, code):
   find first free slot → fill (seq = ++g_seq); return
   table full → pick the waiting entry with the smallest seq (oldest)
                ++g_zombies_evicted
                log "zombie table full · evicted oldest pid=<old> (evicted N total) to record pid=<pid>"
                overwrite that slot with (pid, code, seq = ++g_seq)

sotbox_reap(pid_want, *out):    unchanged scan — clears .waiting on match (order-independent)
sotbox_dump_zombies(...):       unchanged scan
sotbox_has_children(...):       unchanged scan
```

The backing store stays a **flat array** of `{ int pid; int exit_code; bool waiting; uint64_t seq; }`. A flat array + per-entry `seq` is chosen over a head/tail ring because `reap` removes *arbitrary* entries by pid (a true ring's contiguity invariant would be broken by out-of-order reaps). "Oldest" = smallest `seq` among `waiting` entries; eviction is O(MAX_ZOMBIES), negligible at 32.

### 2.1 Self-test (deterministic gate)

`sotbox_reaper_selftest()` runs once at orch bootstrap (alongside `binstore_selftest`), **before** children spawn, so it operates on an empty table and fully drains itself:

```
base evicted = sotbox_zombies_evicted()
for k in 0..MAX_ZOMBIES+1:  record_exit(REAP_TEST_PID_BASE + k, 0x100 + k)   // 2 over capacity
assert sotbox_zombies_evicted() - base == 2                                  // 2 oldest evicted
assert reap(REAP_TEST_PID_BASE + MAX_ZOMBIES+1) succeeds                     // newest NOT lost
drain: reap(-1) until empty                                                  // leave the table pristine
log "[sotbox] reaper selftest OK · cap=32 · evicted 2 · newest reapable"  (or " FAILED")
```

`REAP_TEST_PID_BASE` is a high sentinel value (e.g. `0x7E5T...` → a constant well above any real fake_pid, which is `slot+1 ≤ SOTBOX_MAX_SLOTS`) so synthetic pids never collide with a live sotbox.

---

## 3 · Components and ownership

| Unit | File(s) | Responsibility |
|---|---|---|
| Ring + eviction + counter | `src/orch/sotbox_table.c` (`g_zombies`, `sotbox_record_exit`) | evict-oldest on full; `g_zombies_evicted`; honest log |
| Accessor + selftest decl | `include/orch/sotbox.h` | `sotbox_zombies_evicted(void)`, `sotbox_reaper_selftest(void)` |
| Self-test | `src/orch/sotbox_table.c` (`sotbox_reaper_selftest`) | deterministic over-capacity proof at boot |
| Boot hook | `src/orch/bootstrap.c` | call `sotbox_reaper_selftest()` near `binstore_selftest()` |
| Gate | `scripts/smoke-procd.sh` | `REAPER·selftest` line |

---

## 4 · Testing

- **`REAPER·selftest`** — `[sotbox] reaper selftest OK · cap=32 · evicted 2 · newest reapable`. Deterministic, fires at bootstrap before children spawn → reliable in the sandbox single-boot (unlike the depth-dependent PROCD fork/exec gates).
- **No "lost"** — assert the legacy `record_exit: ... lost` wording is gone (the honest "evicted oldest" wording replaces it). The smoke can also assert absence of the literal `pid=.* lost`.
- **Must-stay-green (regression-delta, not exit 0)** — the existing reaper path: `PROCD·fork`/`exec`/`wait4` gates where they fire, `STRESS·simreboot-10x`, `REPLAY·*`, and the A2 RWBIN gates on a fresh image. The wait4/wakeup path is untouched, so these must not regress.

---

## 5 · Phasing (→ implementation plan)

~3 PRs, stacked, super-PR squashed to main on close:

1. **Ring + eviction + counter** — `MAX_ZOMBIES` 8→32, add `seq` to the entry, evict-oldest on full, `g_zombies_evicted` + `sotbox_zombies_evicted()`, honest log line. *The behaviour change → first.* No new gate yet; existing reaper gates stay green.
2. **Boot self-test + gate** — `sotbox_reaper_selftest()` + bootstrap hook + `REAPER·selftest` gate. Deterministic over-capacity proof.
3. **Closure** — HORIZON (mark the interim reaper done, note procd-authoritative GC still gated on the writer-gate) + CHANGELOG; tag `v0.37.0-reaper`.

---

## 6 · Architectural risks

1. **Touching the load-bearing reaper (PR1)** — `record_exit` feeds `wait4`. *Mitigation: reap/dump/has_children are order-independent and unchanged; only the full-branch changes; the self-test exercises record→evict→reap end-to-end; the existing PROCD gates guard the live path.*
2. **Self-test polluting the real table (PR2)** — synthetic pids must not collide with real fake_pids and must be fully drained. *Mitigation: reserved high pid base + drain-to-empty + run before children spawn.*
3. **Eviction masking a real leak** — evicting silently could hide a parent that never reaps. *Mitigation: the evicted counter + honest per-event log make it observable (ties to demo-feedback #15 "bounded claims" — the demo can state "N exits evicted, bounded by design").*

---

## 7 · Self-review · spec coverage

| Requirement (§1.2) | Section |
|---|---|
| (1) evict-oldest ring, never lose newest | §2, §5 PR1 |
| (2) evicted counter + honest log + accessor | §2, §3, §5 PR1 |
| (3) MAX_ZOMBIES 8→32 | §2, §5 PR1 |
| (4) deterministic boot self-test + gate | §2.1, §4, §5 PR2 |
| ppid-scoping / procd-authoritative GC deferred (writer-gate) | §1.3 |
| wait4/wakeup path untouched | §1.3, §6 |
| closure + tag | §5 PR3 |

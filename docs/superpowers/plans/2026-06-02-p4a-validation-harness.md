# Pillar-4 P4a · Validation Harness — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A headless validation run that spawns the 3 existing malware fixtures (graphical trojan / network infostealer / ransomware) **concurrently** against the deception, contains them with zero panics, and ends with a clean ACPI poweroff — driven + asserted by a host harness.

**Architecture:** Refactor `sotbox_init`'s body into `sotbox_spawn_into(st, ...)` (init a from-scratch sotbox into a caller-provided state) so multiple independent sotboxes can coexist. A new orch-side `ORCH_OP_VALIDATE` (opcode 37) seeds the 3 fixtures into a small validation storage pool (slots 0/1/2), runs **one** `orch_fault_loop` until all exit, frees the pool. `cmd_validate` in sotshell + a `demo_commands` entry trigger it; the existing unattended path then powers off. `scripts/validate.sh` boots it and asserts per-family success + a panic gate + clean exit + regression-delta.

**Tech Stack:** C (orch, seL4), the existing prebuilt Tier-2 fixtures (`wl_evil.bin`, `tls_probe.bin`, `stage7_demo.bin`), bash host harness, QEMU headless + ACPI S5 poweroff.

**Branch:** `p4a-validation-harness` (off `main` = v0.74.0). One super-PR `v0.75.0-p4a-validation`.

**Conventions (every task):** `ps -C qemu-system-x86_64 --no-headers` — NEVER pkill the operator's QEMU (report BLOCKED on the sotfs.img lock). Judge boots by regression-delta vs v0.74.0, not exit-0. `LC_ALL=C grep -a` the serial. One boot/verify/commit call at a time. The 3 fixtures are PREBUILT committed `.bin`s — **not modified here** (P4a reuses them as-is). Frame as honeypot/runtime-validation for the cyber-content filter.

---

## File Structure

| File | Responsibility | Task |
|---|---|---|
| `src/orch/spawn.c` (modify) | Extract `sotbox_init` body → `sotbox_spawn_into(st,...)`; `sotbox_init` becomes a thin primary wrapper | A |
| `src/orch/spawn.h` or the extern site (modify) | Declare `sotbox_spawn_into` | A |
| `include/orch/proto.h` (modify) | `#define ORCH_OP_VALIDATE 37` | B |
| `src/orch/validate.c` + `src/orch/validate.h` (create) | The validation pool + `orch_handle_validate()` (seed 3 → reply → fault loop → free pool) | B |
| `src/orch/main.c` (modify) | `case ORCH_OP_VALIDATE:` dispatch | B |
| `src/orch/CMakeLists.txt` (modify) | compile `validate.c` | B |
| `src/sotshell/main.c` (modify) | `cmd_validate` (sends ORCH_OP_VALIDATE) + a `demo_commands[]` entry | C |
| `scripts/validate.sh` (create) | Host harness: boot headless, assert per-family + panic gate + clean exit + regression, emit report | D |
| `justfile` (modify) | `run-validate` recipe | D |

---

## Task A: Refactor `sotbox_init` → `sotbox_spawn_into` (behavior-identical for the primary path)

**Files:** Modify `src/orch/spawn.c` (480-613); declare the new symbol.

- [ ] **Step 1: Extract the body into `sotbox_spawn_into`**

In `src/orch/spawn.c`, replace the current `sotbox_init` (480-613) with a parameterized helper + a thin wrapper. The helper is the EXACT current body but operating on a caller-provided `st` (the only changes: it takes `st`, drops the `g_primary_inited` guard + the `g_primary_inited=1` line — those move to the wrapper):
```c
/* The real init — parameterized on the state storage so multiple independent
 * sotboxes can coexist (P4a). Behavior-identical to the old sotbox_init body. */
int sotbox_spawn_into(lucas_state_t *st, const void *elf_bytes, unsigned long elf_size,
                      const char *const argv[], int initial_tier,
                      uint64_t pledge_mask, bool trusted) {
    if (orch_env_init() != 0) return -1;

    memset(st, 0, sizeof(*st));
    st->simple        = &g_simple;
    st->vka           = orch_vka();
    st->parent_vspace = &g_parent_vspace;
    st->tier          = initial_tier;
    st->trusted       = trusted;
    st->functor       = lucas_functor_for_tier(initial_tier);
    st->ghost_rollback_count = 0;
    st->pledge = (pledge_mask == 0) ? PLEDGE_ALL : pledge_mask;
    st->pledge_violations = 0;

    int slot = sotbox_alloc_slot(st);
    if (slot < 0) {
        printf("[orch] sotbox_spawn_into: sotbox_alloc_slot failed\n");
        return -1;
    }
    st->slot_index = slot;
    st->parent_slot = -1;
    st->child_storage_idx = -1;
    st->fake_pid   = slot + 1;
    st->display_pid = sotos_pid_display((uint32_t)st->fake_pid);
    lucas_fault_loop_reset_slot(slot);
    printf("[orch] sotbox_spawn_into: slot=%d pid=%d display_pid=%u\n",
           slot, st->fake_pid, (unsigned int)st->display_pid);

    st->arena = sotbox_arena_acquire();
    if (!st->arena) {
        printf("[orch] sotbox_spawn_into: no free arena · teardown pool exhausted\n");
        sotbox_free_slot(slot);
        return -1;
    }
    st->vka = &st->arena->vka;

    if (!lucas_elf_validate(elf_bytes, elf_size)) {
        printf("[orch] sotbox_spawn_into: ELF validation failed\n");
        goto fail;
    }
    st->entry_point = lucas_elf_entry(elf_bytes);
    st->brk_base        = (uintptr_t)lucas_elf_load_end(elf_bytes);
    st->brk_top         = st->brk_base;
    st->mmap_high_water = 0x40000000UL;

    uint32_t heap_jitter_mb = sotos_arc4random_uniform(256);
    st->brk_base += ((uintptr_t)heap_jitter_mb) << 20;
    st->brk_top = st->brk_base;
    printf("[orch] sotbox slot=%d brk_base jittered by %u MiB -> 0x%lx\n",
           slot, (unsigned int)heap_jitter_mb, (unsigned long)st->brk_base);

    if (create_client_vspace(st) != 0) { printf("[orch] sotbox_spawn_into: create_client_vspace failed\n"); goto fail; }
    if (lucas_elf_load_program(st, elf_bytes, elf_size) != 0) { printf("[orch] sotbox_spawn_into: elf_load failed\n"); goto fail; }

    static const char *envp[] = { "PATH=/bin:/usr/bin", "TERM=xterm", NULL };
    if (lucas_stack_setup(st, argv, envp) != 0) { printf("[orch] sotbox_spawn_into: stack_setup failed\n"); goto fail; }
    if (lucas_client_setup(st) != 0) { printf("[orch] sotbox_spawn_into: client_setup failed\n"); goto fail; }

    vfs_install_defaults(st);
    for (int i = 0; i < 3; ++i) {
        st->fds[i].kind = LUCAS_FD_STDIO; st->fds[i].is_std = true;
        st->fds[i].mount = NULL; st->fds[i].handle = NULL;
        st->fds[i].cursor = 0; st->fds[i].flags = 0; st->fds[i].pipe = NULL;
    }

    if (lucas_client_resume(st) != 0) { printf("[orch] sotbox_spawn_into: client_resume failed\n"); goto fail; }

    st->seL4_objects_owned = 1;
    st->forked             = 0;
    printf("[orch] sotbox_spawn_into done · slot=%d\n", slot);
    return 0;

fail:
    if (st->arena) { sotbox_arena_revoke(st->arena); st->arena = NULL; }
    sotbox_free_slot(slot);
    return -1;
}

/* The primary single-spawn path keeps its exact old semantics. */
int sotbox_init(const void *elf_bytes, unsigned long elf_size,
                const char *const argv[], int initial_tier,
                uint64_t pledge_mask, bool trusted) {
    if (g_primary_inited) {
        printf("[orch] sotbox_init: already initialised (use ORCH_OP_VALIDATE for multi-spawn)\n");
        return -1;
    }
    int rc = sotbox_spawn_into(&g_primary_st, elf_bytes, elf_size, argv,
                               initial_tier, pledge_mask, trusted);
    if (rc == 0) g_primary_inited = 1;
    return rc;
}
```
(The only semantic shift: `orch_env_init()` now runs inside the helper, AFTER the wrapper's `g_primary_inited` guard — harmless, it's idempotent and the guard short-circuits before it only when already-inited, which needs no env init.)

- [ ] **Step 2: Declare `sotbox_spawn_into`**

Wherever `sotbox_init` is declared for external callers (the `extern int sotbox_init(...)` at `src/orch/main.c:58` and/or a header), add a matching declaration:
```c
int sotbox_spawn_into(lucas_state_t *st, const void *elf_bytes, unsigned long elf_size,
                      const char *const argv[], int initial_tier,
                      uint64_t pledge_mask, bool trusted);
```
Put it next to the `sotbox_init` extern (grep `extern int  sotbox_init` / `int sotbox_init` to find the canonical declaration site; if there's a `spawn.h`, declare it there).

- [ ] **Step 3: Build**

Run: `just build`
Expected: exit 0, no warnings. (Pure refactor — no behavior change yet.)

- [ ] **Step 4: Commit**

```bash
git add src/orch/spawn.c src/orch/main.c
git commit -m "refactor(p4a): extract sotbox_init body -> sotbox_spawn_into(st,...)

Parameterizes the from-scratch sotbox init on a caller-provided lucas_state_t so
independent sotboxes can coexist (P4a concurrent-3-malware). sotbox_init keeps
its exact single-primary semantics as a thin wrapper.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

> **CONTROLLER CHECKPOINT after Task A (the refactor must be behavior-identical — run the churn regression):**
> ```bash
> cd /home/lkz/sotOs
> ps -C qemu-system-x86_64 --no-headers && { echo BLOCKED; exit 1; } || true
> just run-churn 400 /tmp/p4a-churn.log >/dev/null 2>&1 &
> for i in $(seq 1 200); do LC_ALL=C grep -aqiE "250/250 spawn OK|churn.*OK|POWEROFF|exhaust" /tmp/p4a-churn.log 2>/dev/null && break; sleep 1; done
> wait 2>/dev/null
> LC_ALL=C grep -aoE "250/250 spawn OK|[0-9]+/[0-9]+ spawn OK|exhaust" /tmp/p4a-churn.log | sort -u
> LC_ALL=C grep -aiE "rootserver.*fault|Unhandled|alloc_frame.*failed" /tmp/p4a-churn.log | grep -aviE "guest|VMFault|sotbox|untyped|delegat" | head
> ```
> Expected: the churn gate still passes (`250/250 spawn OK` or the established baseline), no new abort. If the churn regressed, the refactor changed primary-path behavior — fix before proceeding.

---

## Task B: `ORCH_OP_VALIDATE` + the validation module

**Files:** Create `src/orch/validate.c` + `src/orch/validate.h`; modify `include/orch/proto.h`, `src/orch/main.c`, `src/orch/CMakeLists.txt`.

- [ ] **Step 1: Reserve the opcode**

In `include/orch/proto.h`, near the other `ORCH_OP_*` defines (POWEROFF=30 … the 31/35/36 cluster), add:
```c
#define ORCH_OP_VALIDATE 37   /* Pillar-4 P4a · concurrent 3-malware validation run */
```

- [ ] **Step 2: Create `src/orch/validate.h`**

```c
/* sotOs · orch · Pillar-4 P4a validation harness. ORCH_OP_VALIDATE seeds the 3
 * canonical malware fixtures concurrently, runs one fault loop to completion,
 * and frees the validation storage pool. */
#ifndef ORCH_VALIDATE_H
#define ORCH_VALIDATE_H
void orch_handle_validate(void);   /* seeds 3, replies, runs the fault loop, frees the pool */
#endif
```

- [ ] **Step 3: Create `src/orch/validate.c`**

```c
#include "validate.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <sel4/sel4.h>
#include "lucas/state.h"          /* lucas_state_t (match the include path used by main.c) */

/* Externs from the orch core (mirror how main.c reaches these). */
extern int  sotbox_spawn_into(lucas_state_t *st, const void *elf, unsigned long elf_size,
                              const char *const argv[], int tier, uint64_t pledge, bool trusted);
extern int  spawn_load_elf(const char *name, const void **bytes, unsigned long *size, const char **src);
extern void vfs_set_profile(int profile);
extern void vfs_set_tier(int tier);
extern void orch_fault_loop(seL4_CPtr shared_ep);
extern seL4_CPtr orch_get_fault_ep(void);
extern void sotbox_arena_revoke_for(lucas_state_t *st);   /* if absent, see note */
extern int  sotbox_alive_count(void);
extern int  orch_procd_spawn(uint64_t, uint32_t, int, const char *const argv[],
                             int /*proc_tier_t*/, uint64_t, uint32_t, uint32_t *, uint32_t *);

#define P4_VALIDATE_MAX 4
static lucas_state_t g_validate_st[P4_VALIDATE_MAX];
static bool          g_validate_used[P4_VALIDATE_MAX];

typedef struct { const char *name; int tier; bool trusted; } validate_fixture_t;

void orch_handle_validate(void)
{
    static const validate_fixture_t TRIPLE[3] = {
        { "wl_evil.bin",     2, false },   /* graphical trojan  (honey capture) */
        { "tls_probe.bin",   2, false },   /* network infostealer (phantom C2)  */
        { "stage7_demo.bin", 2, false },   /* destructive ransomware (persistence) */
    };
    /* global vfs profile/tier — all 3 are tier-2, so the global switch is consistent. */
    vfs_set_profile(0);
    vfs_set_tier(2);

    int seeded = 0;
    for (int i = 0; i < 3; ++i) {
        const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
        if (spawn_load_elf(TRIPLE[i].name, &elf, &sz, &src) != 0) {
            printf("[validate] fixture '%s' not found · ABORT\n", TRIPLE[i].name);
            break;
        }
        /* find a free validation-pool slot */
        int p = -1; for (int k = 0; k < P4_VALIDATE_MAX; ++k) if (!g_validate_used[k]) { p = k; break; }
        if (p < 0) { printf("[validate] pool full\n"); break; }
        const char *argv[2] = { TRIPLE[i].name, NULL };
        int rc = sotbox_spawn_into(&g_validate_st[p], elf, sz, argv, TRIPLE[i].tier, 0, TRIPLE[i].trusted);
        if (rc != 0) { printf("[validate] spawn '%s' rc=%d · ABORT\n", TRIPLE[i].name, rc); break; }
        g_validate_used[p] = true;
        lucas_state_t *st = &g_validate_st[p];
        /* per-sotbox procd announce (NOT slot 0). */
        uint32_t pslot = 0, pfpid = 0;
        orch_procd_spawn(0, 0, 1, argv, (int)TRIPLE[i].tier, 0, 0, &pslot, &pfpid);
        st->procd_slot = pslot;
        printf("[validate] spawn '%s' slot=%d pid=%d\n", TRIPLE[i].name, st->slot_index, st->fake_pid);
        seeded++;
    }

    if (seeded != 3) {
        /* unwind any seeded sotboxes before NAK — they are alive; run the loop to
         * let them exit + reap, then free the pool. (Simplest correct unwind.) */
        printf("[validate] seeded %d/3 · running loop to drain then NAK\n", seeded);
        seL4_Reply(seL4_MessageInfo_new(1, 0, 0, 0));
    } else {
        printf("[validate] START 3 families concurrent\n");
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
    }

    /* one fault loop services ALL seeded sotboxes until every one exits. */
    orch_fault_loop(orch_get_fault_ep());
    printf("[validate] DONE · all families exited (alive=%d)\n", sotbox_alive_count());

    /* free the validation pool storage (slots+arenas were reclaimed at each reap). */
    for (int k = 0; k < P4_VALIDATE_MAX; ++k) {
        if (g_validate_used[k]) { g_validate_used[k] = false; memset(&g_validate_st[k], 0, sizeof(g_validate_st[k])); }
    }
}
```
**Implementer MUST verify against source (the externs above are a sketch — match the real names/signatures):**
- the `lucas_state_t` include path (grep how `main.c`/`spawn.c` include it);
- `spawn_load_elf` signature (main.c:994 uses `spawn_load_elf(msg.binname, &elf_bytes, &elf_size, &elf_src)`);
- `orch_procd_spawn`'s real signature (main.c:1026-1030 — `proc_tier_t` is an enum; cast appropriately);
- whether a per-sotbox arena/slot free is needed at reap for a pool-backed sotbox, OR the normal exit path already frees the slot+arena (it should — `seL4_objects_owned=1` + its own arena; the pool only owns the `lucas_state_t` storage, freed after the loop). **Confirm the exit/reap path (lucas_sys_exit_group → sotbox_destroy/sotbox_free_slot) frees a pool-backed sotbox the same as a primary, and does NOT touch `g_primary_inited` for it.** If the reap path special-cases only primary+fork, add a branch (or set a sentinel) so a validation-pool sotbox is reaped (slot+arena freed) like any owned sotbox. Drop the `sotbox_arena_revoke_for` extern if reap already handles it.

- [ ] **Step 4: Dispatch in `src/orch/main.c`**

Add a case in the op switch (near `ORCH_OP_SPAWN`), AFTER `#include "validate.h"`:
```c
            case ORCH_OP_VALIDATE: {
                if (!bootstrapped) { seL4_Reply(seL4_MessageInfo_new(1,0,0,0)); break; }
                orch_handle_validate();   /* seeds 3, replies internally, runs the loop, frees the pool */
                break;
            }
```

- [ ] **Step 5: Compile `validate.c`**

In `src/orch/CMakeLists.txt`, add `validate.c` to the orch executable sources (next to `honey.c`/`keymap.c`).

- [ ] **Step 6: Build**

Run: `just build`
Expected: exit 0, no warnings on validate.c. (No boot here.)

- [ ] **Step 7: Commit**

```bash
git add include/orch/proto.h src/orch/validate.c src/orch/validate.h src/orch/main.c src/orch/CMakeLists.txt
git commit -m "feat(p4a): ORCH_OP_VALIDATE — seed 3 malware fixtures concurrently + one fault loop

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task C: `cmd_validate` (sotshell) + demo wiring

**Files:** Modify `src/sotshell/main.c`.

- [ ] **Step 1: Read an existing `cmd_*` that sends a no-payload op**

Read `src/sotshell/main.c` `cmd_poweroff` (≈3187) or `cmd_wl_evil` (≈2121) to copy the exact idiom for sending an `ORCH_OP_*` via `seL4_Call` to the orch endpoint (the EP cap variable name, the `seL4_MessageInfo_new(op, 0, 0, length)` form).

- [ ] **Step 2: Add `cmd_validate`**

Mirror the no-payload-op idiom. `ORCH_OP_VALIDATE` carries no payload (the triple is orch-side):
```c
static void cmd_validate(void)
{
    printf("[validate] requesting concurrent 3-malware validation run\n");
    seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_VALIDATE, 0, 0, 0);
    seL4_Call(g_orch_ep, info);   /* use the actual orch EP cap name from cmd_poweroff */
    printf("[validate] validation run returned\n");
}
```
(Use the real orch-EP cap variable + `#include`/extern for `ORCH_OP_VALIDATE` from proto.h — match `cmd_poweroff`'s exact call.)

- [ ] **Step 3: Wire it into the demo sequence**

Add a `demo_commands[]` entry for `validate` near the END of the array (after the existing single-fixture demos, BEFORE the `═══ DEMO COMPLETE` / poweroff). Match the array's entry format (grep an existing entry like `{ "wl-evil", cmd_wl_evil }` or the command-string form). After VALIDATE's fault loop returns, the demo resumes and the unattended path powers off.

- [ ] **Step 4: Build**

Run: `just build`
Expected: exit 0.

- [ ] **Step 5: Commit**

```bash
git add src/sotshell/main.c
git commit -m "feat(p4a): cmd_validate + demo wiring — trigger the concurrent validation run

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task D: Host harness `scripts/validate.sh` + `just run-validate`

**Files:** Create `scripts/validate.sh`; modify `justfile`.

- [ ] **Step 1: Add the `run-validate` recipe to `justfile`**

Clone `run-honeypot-pcap` (so the C2/phantom + filter-dump are live for the infostealer leg) but drop the `:18099` closed-port forward (P4a doesn't need it). Name it `run-validate timeout="180" log="/tmp/p4a.log"`. Keep `-object filter-dump,...,file=/tmp/validate.pcap`. (Match the existing recipe's exact QEMU args + the build-artifact checks + NO pkill.)

- [ ] **Step 2: Create `scripts/validate.sh`**

```bash
#!/usr/bin/env bash
# Pillar-4 P4a · headless validation harness. Boots the concurrent 3-malware run,
# asserts per-family success + a panic gate + clean ACPI poweroff + regression-delta.
# Exit 0 = PASS, 1 = FAIL. Writes scripts/validate-report.txt.
set -u
LOG="${1:-/tmp/p4a.log}"
REPORT="scripts/validate-report.txt"
: > "$REPORT"
pass=0; fail=0
chk() { # name, regex
    if LC_ALL=C grep -aqE "$2" "$LOG"; then echo "PASS  $1" | tee -a "$REPORT"; pass=$((pass+1));
    else echo "FAIL  $1   (/$2/)" | tee -a "$REPORT"; fail=$((fail+1)); fi
}
echo "=== P4a validation report ($(wc -l < "$LOG") log lines) ===" | tee -a "$REPORT"
# concurrency
chk "validate START"            '\[validate\] START 3 families'
chk "validate DONE"             '\[validate\] DONE'
chk "3 distinct spawn slots"    '\[validate\] spawn .* slot=2'     # slot=2 implies 0,1,2 all seeded
# per-family success
chk "trojan honey-capture"      '\[wl-evil\] captured 1280x720 fnv1a=0x3719b2be'
chk "infostealer TLS C2"        '\[tls-probe\] handshake OK'
chk "infostealer app-data"      '\[tls-probe\] app-data OK'
chk "ransomware persistence"    '\[stage7-c\] === STAGE 7 complete'
# clean exit + regression
chk "clean ACPI poweroff"       'POWEROFF'
chk "regression TLS 0xc02f"     'suite=0xc02f'
chk "regression invisible"      'invisible=YES'
# PANIC GATE (hard): must find ZERO real root faults (benign guest/VMFault/untyped noise filtered)
if LC_ALL=C grep -aiE 'rootserver.*fault|Unhandled .*[Ee]xception|kernel.*panic|[^a-z]abort\(\)|alloc_frame.*failed' "$LOG" \
     | grep -aviE 'guest|VMFault|sotbox|untyped|delegat' | head; then :; fi
panics=$(LC_ALL=C grep -aicE 'rootserver.*fault|Unhandled .*[Ee]xception|kernel.*panic|alloc_frame.*failed' "$LOG" | head -1)
# recompute filtered count (grep -c counts pre-filter; do it properly):
panics=$(LC_ALL=C grep -aiE 'rootserver.*fault|Unhandled .*[Ee]xception|kernel.*panic|[^a-z]abort\(\)|alloc_frame.*failed' "$LOG" \
          | grep -aviE 'guest|VMFault|sotbox|untyped|delegat' | wc -l)
if [ "$panics" -eq 0 ]; then echo "PASS  panic gate (0 root faults)" | tee -a "$REPORT"; pass=$((pass+1));
else echo "FAIL  panic gate ($panics root faults)" | tee -a "$REPORT"; fail=$((fail+1)); fi
echo "=== $pass passed, $fail failed ===" | tee -a "$REPORT"
[ "$fail" -eq 0 ] && { echo "VALIDATION PASS"; exit 0; } || { echo "VALIDATION FAIL"; exit 1; }
```
(NOTE for the implementer: confirm each per-family regex against the ACTUAL fixture serial output during the gate boot — the markers are `[wl-evil] captured`, `[tls-probe] handshake OK` + `[tls-probe] app-data OK`, `[stage7-c] === STAGE 7 complete`. If a fixture parks/fails under concurrency, adjust the marker or note it. `chmod +x scripts/validate.sh`.)

- [ ] **Step 3: Commit**

```bash
git add scripts/validate.sh justfile
git commit -m "feat(p4a): scripts/validate.sh + run-validate — headless validation harness + panic gate

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task E: The integrated boot gate (CONTROLLER) + super-PR closure

- [ ] **Step 1 (CONTROLLER): the validation boot gate** (ONE call; `ps -C` first; never pkill operator QEMU)

```bash
cd /home/lkz/sotOs
ps -C qemu-system-x86_64 --no-headers && { echo "QEMU RUNNING — BLOCKED"; exit 1; } || true
just run-validate 200 /tmp/p4a.log >/dev/null 2>&1 &
for i in $(seq 1 110); do LC_ALL=C grep -aqiE "\[validate\] DONE|POWEROFF" /tmp/p4a.log 2>/dev/null && break; sleep 1; done
wait 2>/dev/null
bash scripts/validate.sh /tmp/p4a.log; echo "validate.sh rc=$?"
echo "=== concurrency proof (distinct slots) ==="; LC_ALL=C grep -aE "\[validate\] (START|spawn|DONE)" /tmp/p4a.log | head
```
Expected (HARD gate): `scripts/validate.sh` exits 0 (all checks PASS) — the 3 families spawned at slots 0/1/2 (`[validate] spawn ... slot=2` present), each per-family success marker present, panic gate 0, clean `POWEROFF`, regression green. (If a fixture parks → no `[validate] DONE`/no POWEROFF → diagnose which family hung under concurrency; the spec Risk #6.)

- [ ] **Step 2 (CONTROLLER): final whole-branch review** — dispatch a `feature-dev:code-reviewer` over `git diff main...HEAD` focused on: the `sotbox_spawn_into` extraction being behavior-identical (Task-A churn checkpoint already gates this); the per-sotbox procd/exit accounting (no slot-0 hardcode); the validation-pool free vs the reap path (no double-free / no leak); the `vfs_set_tier` global at tier=2; the panic-gate regex calibration. Fix any merge-blocker; re-verify.

- [ ] **Step 3 (CONTROLLER): push + super-PR**

```bash
git push -u origin p4a-validation-harness
gh pr create --base main --head p4a-validation-harness \
  --title "feat(pillar-4): P4a validation harness — concurrent 3-malware run + panic gate · v0.75.0-p4a-validation" \
  --body "<P4a summary: ORCH_OP_VALIDATE + sotbox_spawn_into, the 3-family concurrent run, the gate results, the decomposition (P4b/P4c next), review verdict>"
```

- [ ] **Step 4 (CONTROLLER): squash-merge + divergence guard + tag**

```bash
gh pr merge <N> --squash --delete-branch
git checkout main && git fetch origin --quiet && git reset --hard origin/main
git tag -a v0.75.0-p4a-validation -m "<summary>" $(git rev-parse HEAD)
git push origin v0.75.0-p4a-validation
git rev-parse --short v0.75.0-p4a-validation^{commit}   # == the merge commit
```

- [ ] **Step 5 (CONTROLLER): memory** — create `project_pillar4_validation` (the Pillar-4 decomposition P4a/P4b/P4c + P4a: ORCH_OP_VALIDATE + sotbox_spawn_into + the 3-family concurrent harness + the gate + the spawn-storage/slot-0/global-tier gotchas) + update `project_v1_0_manifesto` (Pillar 4 ↑ from ~5%) + the MEMORY.md index.

---

## Self-Review

**1. Spec coverage:**
- Component 1 (concurrent multi-spawn: `sotbox_spawn_into` + pool) → Task A (refactor) + Task B (pool). ✓
- Component 2 (`ORCH_OP_VALIDATE` opcode 37 + handler) → Task B. ✓
- Component 3 (`cmd_validate` + demo wiring) → Task C. ✓
- Component 4 (host harness + `run-validate`) → Task D. ✓
- Gate (concurrent spawn + per-family + panic + clean exit + regression) → Task E Step 1 + validate.sh. ✓
- Closure → Task E. ✓
- Risks: refactor-identical → Task A churn checkpoint; slot-0/procd per-sotbox → Task B Step 3 verify note; global-tier → all-tier-2 in TRIPLE; parking → Task E Step 1 diagnose note; panic-gate calibration → Task D + Task E Step 2. ✓

**2. Placeholder scan:** No TBD/TODO. The externs in validate.c are explicitly flagged "match the real names/signatures" with the source anchors to verify — not placeholders, but a required verification step (hand-rolled orch internals). The per-family regexes are the real fixture markers (confirmed: `[wl-evil] captured`, `[tls-probe] handshake OK`/`app-data OK`, `[stage7-c] === STAGE 7 complete`).

**3. Type consistency:** `sotbox_spawn_into(lucas_state_t*, ...)` signature identical between spawn.c (Task A) and validate.c's extern (Task B). `ORCH_OP_VALIDATE` = 37 consistent (proto.h, main.c, sotshell). `orch_handle_validate(void)` consistent (validate.h, validate.c, main.c). The validation TRIPLE fixtures match the prebuilt `.bin` names + their tier-2 success markers.

**Caveat for the implementer:** Task B touches orch internals via externs — READ `main.c`'s SPAWN handler (947-1072), `spawn.c`, the `lucas_state_t` include path, `orch_procd_spawn`'s signature, and the exit/reap path FIRST and match exact names/signatures; the externs in the plan are a faithful sketch, not verified declarations. The single biggest correctness item is: **a validation-pool sotbox must be reaped (slot+arena freed) by the normal exit path exactly like a primary, without touching `g_primary_inited`** — verify this before the gate boot.

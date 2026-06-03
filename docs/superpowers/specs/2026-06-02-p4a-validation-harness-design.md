# Pillar 4 · P4a — Validation harness + concurrent 3-malware run · Design

**Date:** 2026-06-02
**Branch:** `p4a-validation-harness` (off `main` = v0.74.0, 98e85ba)
**Pillar:** 4 (the "Validation Run Supremo" — the manifesto's final engineering seal). P4a is the FIRST
of 3 sub-projects (P4a harness+concurrent-3-malware → P4b soak/24h+stability → P4c CI+cert).
**Status:** design → plan → 5-critic adversarial review → subagent execution → super-PR
**Effort:** ultracode. Operator approved "P4a first, as scoped" after the Pillar-4 investigation +
decomposition.

---

## Goal

Prove the **marquee Pillar-4 claim at a scaled duration**: a headless boot spawns the 3 real malware
families **concurrently**, each exercises the deception (graphical trojan → reads the Honey Screenshot;
network infostealer → C2 over the phantom responder; destructive ransomware → persistence captured by
sottrace), the runtime contains all three with **zero panics**, and the run ends with a **clean ACPI
poweroff**. A host harness boots it unattended, asserts per-family success + a panic gate + regression-
delta + clean poweroff, and emits a PASS/FAIL validation report. The 24h *duration* + leak-over-time is
P4b; this establishes the workload + the contained-zero-panic-clean-exit proof.

## Background (verified against source)

- **The 3 families already exist as prebuilt Tier-2 fixtures** (`src/test/`, committed `.bin`):
  - GRAPHICAL TROJAN = `wl_evil.bin` (spawned tier=2/trusted=0; binds the shadow compositor, reads the
    Honey Screenshot + xkb keymap, logs `[wl-evil] captured ... fnv1a=`).
  - NETWORK INFOSTEALER = `tls_probe.bin` (BearSSL TLS handshake to the non-local C2 IP `203.0.113.7`,
    which LUCAS phantom-redirects to the orch C2 responder; encrypted app-data beacon round-trip). Chosen
    over `egress_probe.bin` because it hits the **phantom C2 responder deterministically** (no real
    internet / no SLIRP flakiness in the gate).
  - DESTRUCTIVE RANSOMWARE = `stage7_demo.bin` (tier=2; writes `/etc/crontab`, `/root/.bashrc`,
    `systemd backdoor.service/.timer` with `functor_persistence=1` — the persistence the sottrace
    disk-graph captures). (A real AES file-encrypter is a P4b/later add — out of scope here.)
- **Spawn structure (orch):** `ORCH_OP_SPAWN` (main.c:947) → `spawn_load_elf` → `vfs_set_profile`/
  `vfs_set_tier` → `sotbox_init(elf, size, argv, tier, pledge, trusted)` → procd-announce → reply →
  `orch_fault_loop(orch_get_fault_ep())` (services `while(sotbox_alive_count()>0)` across the 8-slot
  table) → `sotbox_reset_primary`.
- **THE constraint:** `sotbox_init` (spawn.c:480) stores state in a SINGLE static `g_primary_st`
  guarded by `g_primary_inited` (spawn.c:61,485) — a 2nd call before `sotbox_reset_primary` is rejected.
  So 3 concurrent independent sotboxes can't come from 3 `sotbox_init` calls as-is.
- **BUT multi-sotbox coexistence is proven:** `fork.c:197` has `child_storage[SOTBOX_MAX_SLOTS-1]` (a
  pool of independent `lucas_state_t`) + `child_storage_used[]`; a forked child gets a free pool slot +
  `sotbox_alloc_slot` (table.c:104, first-free) + `sotbox_arena_acquire` + `seL4_TCB_Resume`, and
  coexists with the parent in the table, serviced by the one `orch_fault_loop`.
- **`vfs_set_tier` is a GLOBAL switch** (main.c:1010, "all concurrent sotBoxes share a profile") — so
  mixed-tier concurrent sotboxes would fight over the global vfs tier. **Mitigation: spawn all 3 at
  tier=2** (the global vfs tier=2 is then consistent; LUCAS deception routing keys off each sotbox's own
  `st->tier=2`). All 3 chosen families are natively tier-2 hostile, so this is the correct tier.
- **Clean poweroff exists:** the unattended demo path → `cmd_poweroff` → `ORCH_OP_POWEROFF=30` (main.c:
  2128) → WAL checkpoint+flush → ACPI S5 port write (`0x604`/`0xB004`) → QEMU exits. Opcodes 1-36 taken
  (POWEROFF=30, PHANTOM_INBOUND=35, QUERY_TRACE_GRAPH=36) → `ORCH_OP_VALIDATE` = **37**.

---

## Architecture

### Component 1 — concurrent multi-spawn (`sotbox_spawn_into` + a validation storage pool)
Refactor `sotbox_init`'s body into a helper that inits a from-scratch sotbox into a **caller-provided**
`lucas_state_t *` (no `g_primary_st` dependency):
```c
/* spawn.c — the real init, parameterized on the state storage. */
int sotbox_spawn_into(lucas_state_t *st, const void *elf, unsigned long elf_size,
                      const char *const argv[], int tier, uint64_t pledge, int trusted);
/* sotbox_init keeps its exact old behavior (the single primary). */
int sotbox_init(const void *elf, unsigned long elf_size, const char *const argv[],
                int tier, uint64_t pledge, int trusted) {
    if (g_primary_inited) return -1;
    int rc = sotbox_spawn_into(&g_primary_st, elf, elf_size, argv, tier, pledge, trusted);
    if (rc == 0) g_primary_inited = 1;
    return rc;
}
```
`sotbox_spawn_into` does exactly what sotbox_init does today but on `st`: `sotbox_alloc_slot(st)` (first
free → 0,1,2…), `st->slot_index`/`parent_slot=-1`/`fake_pid=slot+1`, arena acquire, ELF load,
`lucas_fault_loop_reset_slot`, brk jitter, TCB start. Add a small **validation storage pool**
`static lucas_state_t g_validate_st[P4_VALIDATE_MAX]` + `g_validate_used[]` (P4_VALIDATE_MAX=4) in the
new orch validate module — independent of `g_primary_st` and of fork's `child_storage`. (Each
`lucas_state_t` is large; 4 is bounded BSS, mirroring fork's pool of 7.)

### Component 2 — `ORCH_OP_VALIDATE` (opcode 37)
A single orch-side op that runs the canonical validation triple **concurrently**. Handler (`src/orch/
validate.c`, called from main.c's dispatch):
```
const validate_fixture_t TRIPLE[3] = {
  { "wl_evil.bin",     /*tier*/2, /*trusted*/0 },   /* graphical trojan */
  { "tls_probe.bin",   /*tier*/2, /*trusted*/0 },   /* network infostealer (phantom C2) */
  { "stage7_demo.bin", /*tier*/2, /*trusted*/0 },   /* destructive ransomware/persistence */
};
vfs_set_profile(default); vfs_set_tier(2);          /* global tier=2 — consistent (all 3 tier-2) */
for each f in TRIPLE:
    spawn_load_elf(f.name) ; st = g_validate_st[next free] ;
    sotbox_spawn_into(st, elf, size, {f.name,NULL}, 2, 0, 0) ;   /* coexist in slots 0,1,2 */
    orch_procd_spawn(... st->slot_index ...) ; st->procd_slot = announced_slot ;   /* per-sotbox, NOT slot 0 */
    printf("[validate] spawn '%s' slot=%d pid=%d\n", f.name, st->slot_index, st->fake_pid) ;
seL4_Reply(ok) ;
printf("[validate] START 3 families concurrent\n") ;
orch_fault_loop(orch_get_fault_ep()) ;              /* services all 3 until sotbox_alive_count()==0 */
printf("[validate] DONE · all 3 families exited\n") ;
/* release the validation pool slots + reset */
```
Notes: (a) the procd-announce + exit accounting must use each sotbox's **real** `st->slot_index`/
`procd_slot` (the existing SPAWN path hardcodes slot 0 at main.c:1054 — VALIDATE must NOT). (b) on
`sotbox_spawn_into` failure for fixture k, free the k-1 already-seeded slots + their arenas before
replying NAK (don't leak). (c) the validation-pool slots are freed at reap (mirror fork's
`child_storage_used[idx]=false` at exit) — add a release in the exit/reap path keyed on a
`validate_storage_idx` field, OR free the whole pool after the fault loop returns.

### Component 3 — `cmd_validate` (sotshell) + boot wiring
`cmd_validate` sends `ORCH_OP_VALIDATE` (length-0 payload — the triple is orch-side). Wire it as a
`demo_commands[]` entry near the end (after the existing single-fixture demos, before the
DEMO-COMPLETE/poweroff), so a normal unattended boot runs the concurrent validation then cleanly powers
off. (Keeps the existing per-fixture demos as-is; VALIDATE is the new concurrent capstone.)

### Component 4 — host harness `scripts/validate.sh` + `just run-validate`
- `just run-validate [timeout] [log]` — a headless recipe (clone `run-honeypot-pcap` so the C2/persona
  + filter-dump are live for the infostealer leg; hostfwd not required — tls_probe egresses outward to
  the phantom). `timeout` default ~180s (scaled; P4b parameterizes to 24h).
- `scripts/validate.sh` — boots via the recipe, then asserts on the serial log:
  1. **Concurrency:** `[validate] START 3 families` + three `[validate] spawn ... slot=` at **distinct
     slots** (0,1,2) + `[validate] DONE`.
  2. **Per-family success:** graphical trojan `[wl-evil] captured 1280x720 fnv1a=0x3719b2be`; infostealer
     the tls_probe beacon/app-data success marker (grep the fixture's actual success line — e.g.
     `app-data OK` / `BEACON` / `[phantom] ... served`); ransomware the stage7 persistence marker
     (`F_persist` / `crontab` / `backdoor` / the sottrace disk-graph `[sottrace] FS WRITE ... crontab`).
  3. **Containment / deception fired:** Tier-2 routing (`tier2` / shadow / phantom / ghost markers); the
     honey capture returned the PLANTED scene (the fnv1a match above IS the proof); no real secret left
     the box (the C2 went to the phantom, not real internet).
  4. **PANIC GATE (hard):** `LC_ALL=C grep -aiE 'rootserver.*fault|Unhandled .*[Ee]xception|kernel.*panic|[^a-z]abort\(\)'` filtered of the benign `guest|VMFault|sotbox|untyped|delegat` noise → MUST be empty.
  5. **Clean exit:** `POWEROFF` present (the ACPI S5 path fired).
  6. **Regression-delta green:** TLS `0xc02f`, `[p2b] fork-bomb frozen` (if exercised), churn markers,
     `invisible=YES`, L13/L14 graphics gates — vs v0.74.0.
  - Emits `scripts/validate-report.txt` (the per-check table) + exits 0 (PASS) / 1 (FAIL).

---

## Verification — the gate (controller, regression-delta vs v0.74.0)
`just run-validate` (controller boot, one call, `ps -C` guard, never pkill operator QEMU) →
`scripts/validate.sh /tmp/p4a.log` PASS:
- 3 families spawned at distinct slots (0,1,2), `[validate] START` … `[validate] DONE`.
- All 3 per-family success markers present (trojan honey-capture fnv1a, infostealer phantom-C2 beacon,
  ransomware persistence).
- PANIC gate empty; clean `POWEROFF`; regression-delta green; no `alloc_frame failed` / arena exhaustion.
- The host script exits 0 + writes the validation report.

## Risks (for the 5-critic adversarial review)
1. **The `sotbox_spawn_into` refactor** — extracting the body must be behavior-IDENTICAL for the existing
   single-primary path (churn 250/250, every existing spawn/demo). The `g_primary_inited` guard +
   `sotbox_reset_primary` semantics must be preserved. Verify no caller of the old `sotbox_init` breaks.
2. **slot-0 assumptions** — the existing SPAWN path stashes `procd_slot` on `sotbox_get_slot(0)`
   (main.c:1054) + `lucas_sys_exit_group` announces against `st->procd_slot`. With 3 sotboxes at slots
   0,1,2 the VALIDATE handler MUST stash per-sotbox; verify exit/reap accounting is per-`st`, not slot-0.
3. **Global `vfs_set_tier`** — all 3 at tier=2 sidesteps the global-tier clash; confirm no fixture
   *needs* a different tier to exercise its leg (tls_probe phantom-redirect works at tier=2; stage7
   persistence fires at tier=2; wl_evil honey-capture is tier≥2-gated). Confirm the global profile/tier
   doesn't make one fixture's deception leg unreachable.
4. **Concurrent deception contention** — 3 tier-2 sotboxes simultaneously hitting honey (RO map — safe),
   the phantom C2 responder (per-conn byte-pipe; ≤8), sotfs/F_persist (WAL), the sentinel scorer (does
   it aggregate across sotboxes or score per-sotbox? — the investigation flagged this). Verify 3
   concurrent don't deadlock/corrupt or mis-attribute.
5. **Arena pool (8)** — 3 concurrent + any forks ≤ 8 arenas. stage7/tls_probe shouldn't fork; confirm.
6. **fault_loop reaps all 3** — `sotbox_alive_count()` must reach 0 (each fixture exits cleanly); a
   fixture that PARKS (e.g. waits on a phantom reply that never comes) would hang the loop past the
   timeout → no `[validate] DONE` → no poweroff. Each fixture must run-to-exit; verify (esp. tls_probe's
   handshake completes + exits, not parks).
7. **The infostealer success marker** — must be the fixture's ACTUAL success line; grep the real
   tls_probe.c output (don't guess). If tls_probe parks/fails under concurrency, fall back to
   egress_probe (real internet, flakier) or document.
8. **Panic-gate false positives/negatives** — the regex must catch a real root fault without tripping on
   the benign guest `VMFault`/`untyped`/`delegat` lines (the established baseline). Calibrate against a
   known-clean v0.74.0 boot.
9. **`cmd_validate` in demo_commands** — must not break the existing demo sequence / the unattended
   poweroff; if VALIDATE's fault_loop runs to completion the demo resumes + powers off as today.

## Scope (out — P4b / P4c / later)
- The 24h *duration* + periodic stability/health sampling + leak-over-time drift gate (the client-vspace
  bookkeeping residual) → **P4b**.
- A real AES file-encrypting ransomware fixture (stage7 persistence suffices for P4a) → later.
- A general async-spawn protocol beyond the fixed validation triple / >8 concurrent → not needed.
- KVM-capable CI runner + the verified "24h-clean / zero-leak / invisible" certificate → **P4c**.
- Multi-boot reboot loops / simreboot-persistence-replay validation → P4b.

## Closure
Super-PR → `v0.75.0-p4a-validation` + tag (divergence guard). Memory: a NEW `project_pillar4_validation`
(the decomposition + P4a: ORCH_OP_VALIDATE + sotbox_spawn_into + the 3-family concurrent harness + the
gate; P4b/P4c next) + `project_v1_0_manifesto` (Pillar 4 ↑ from ~5%).

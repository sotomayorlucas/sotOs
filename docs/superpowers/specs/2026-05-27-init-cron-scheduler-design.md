# Init + Cron Scheduler (Stage 7 · spec β) — Design Spec

**Date:** 2026-05-27
**Status:** Approved, ready for implementation plan
**Authors:** Lucas Sotomayor, w/ Claude Opus 4.7 (brainstorming partner)
**Tag target:** `v0.27.0-init-cron`

---

## 1 · Goal, scope, non-goals

### 1.1 Goal

Provide the **real infrastructure** that γ (Stage 7 demo · fake persistence)
will lie about. β introduces:

1. **`sotinit`** · a Path D process spawned by root after the α replay phase
   completes. Scans `/etc/systemd/system/*.service` and `*.target`, resolves
   `After=` dependencies, exec-spawns each active service via procd OP_SPAWN.
2. **`sotcron`** · a Path D process that polls TSC, reads
   `/etc/systemd/system/*.timer` files, and dispatches `.service` activations
   to sotinit when their next-fire reaches now.
3. **Lucas shell hook** · an extension to `lucas_sys_execve` that detects
   shell-binary targets (`/bin/sh`, `/bin/bash`, etc.) and injects a
   `source /root/.bashrc; exec ...` wrapper so the rc file runs as part of
   shell startup.

Together these three pieces give the operator (and any malware running on a
sotbox) the **expected Linux persistence surface**: services that start at
boot, timers that fire on schedule, shell hooks that execute on every shell
spawn. β provides the REAL machinery · γ will instantiate `F_persistence`
on top of it to shape the lies for Tier-2 sotboxes.

### 1.2 Scope (this spec · β)

- `sotinit` ELF · INI-style unit-file parser, topological dependency
  resolution, restart policy, operator query EP (`systemctl`-style).
- `sotcron` ELF · TSC-calibrated polling loop, `OnCalendar` + `OnUnitActiveSec`
  parsers, dispatch via IPC to sotinit.
- Lucas shell hook in `lucas_sys_execve` · argv overwrite to source rc files.
- systemd-style unit file format (minimal subset) for `.service`, `.timer`,
  `.target`.
- Persistence integration with α · unit files in `/etc/systemd/system/` are
  sotfs files, automatically WAL-persisted. β adds no new WAL record kinds.
- Smoke harness · unit-test ELFs + cron-fire observation gate + shell-hook
  end-to-end gate.

### 1.3 Non-goals (out of β · each gets its own follow-up if needed)

- **γ · F_persistence functor + Stage 7 demo narrative.** β provides
  mechanism; γ provides the deception layer.
- **Full systemd compatibility.** Socket activation, D-Bus integration, user
  services (`~/.config/systemd/user/`), Slice / Scope / Mount units,
  `DynamicUser=`, security hardening · all out.
- **Real-time clock (RTC).** sotOs has no RTC · `OnCalendar` times are
  interpreted relative to a fake boot epoch. Acceptable lie · malware code
  under Linux ABI doesn't observe walltime distinctions on lucas.
- **Persistent timers** (systemd's `Persistent=true` catch-up). β always
  schedules forward from now.
- **Classic 5-field cron syntax (`* * * * *`).** Only `OnCalendar=` /
  `OnUnitActiveSec=` syntax supported.
- **MCS-based fine-grained timing.** β's TSC polling has ±15% drift on busy
  systems. For "every minute" granularity this is fine. MCS migration is its
  own spec.
- **Cross-shell rc file variants.** Only `~/.bashrc` and `~/.profile` (and
  their `/etc/` siblings); zsh / fish / inputrc out.

---

## 2 · Context

### 2.1 What exists today (as of `dc63ef4` · v0.26.0-persistence-substrate)

- sotOs spawns 6 Path D children at boot · sotfs, sentinel, procd, sotnet,
  net-phantom, orch · all in root's main.c sequence.
- α landed: WAL v2 with per-mutation records (FS_WRITE, PROCD_MUT,
  SENTINEL_EV, SOTNET_PHANTOM, CHECKPOINT) and replay-applies on boot.
  `simreboot` cascade has Phases 1+5 real and Phases 2-4 banner-only.
- procd manages sotbox lifecycle · 18 ops, SHM proc_t table, tier/functor
  binding. OP_SPAWN already supports spawning new sotboxes from CPIO ELF
  blobs.
- sotShell exposes `inject-script`, `sentinel-log`, `sotinfo`, `simreboot`
  commands. Already routes IPC to root and orch.
- Demo `agent_deception.py` reaches 6 stages including phantom-fork
  (γ-eligible).
- No init system. No cron. No timer EP machinery. No `/etc/cron.d` or
  `/etc/systemd/` handling anywhere in lucas backends. β is greenfield.

### 2.2 Why this matters

γ's narrative (Stage 7 fake-persistence demo) needs a believable target for
malware to install persistence INTO. Today's sotOs has nowhere for malware
to write a cron entry or install a service · the FS layer would accept the
write but nothing reads it back. γ can shape lies (F_persistence functor)
only on a substrate that ACTUALLY honors the install on Tier 0/1 and lies
about it on Tier 2.

β is the substrate. Without β, γ has nothing to deceive.

### 2.3 Relationship to other specs

- **Pre-req · α (persistence substrate, v0.26.0)** · unit files in
  `/etc/systemd/system/` persist across simreboot via sotfs WAL.
- **Pre-req · procd (v0.25.0)** · sotinit uses OP_SPAWN to spawn services
  as sotboxes (proc_t slots in procd's table).
- **Post-req · γ (next spec)** · `F_persistence` functor + Stage 7 demo
  narrative · operates on the substrate β provides.

---

## 3 · Architecture

`sotinit` and `sotcron` are two new Path D processes. The lucas shell hook
is an extension to existing `lucas_sys_execve`.

```
                root (sotos)
                 │ Path D spawn (post-α-replay phase 5)
        ┌────────┼────────────────────────────────────┐
        │        │             │                      │
       sotfs   procd       sentinel                 (existing)


                                                  ┌──────────┐  ┌─────────┐
                                              ┌──►│ sotinit  │  │ sotcron │
                                              │   └────┬─────┘  └────┬────┘
                                  Path D spawn │        │             │
                                              │   exec │     TSC poll │
                                              │        ▼              ▼
                                              │   /etc/systemd/system/
                                              │     *.service, *.timer, *.target
                                              │
                                              │   ┌─────────────┐
                                              │   │ lucas       │
                                              │   │             │
                                              │   │ execve hook │  ← reads ~/.bashrc on
                                              │   │ (~/.bashrc) │     shell binary spawn
                                              │   └─────────────┘
                                              │
                                              └── lucas-orch (existing)
```

### 3.1 New components

1. `sotinit` (`sotOs-sotinit`) · ELF. Path D sibling. Spawned by root after
   α replay completes so persisted unit files are available. Reads
   `/etc/systemd/system/*.service` + `*.target`, exec-spawns each enabled
   service via procd OP_SPAWN.

2. `sotcron` (`sotOs-sotcron`) · ELF. Path D sibling. Main loop polls TSC at
   ~1 Hz. Reads `/etc/systemd/system/*.timer` files. When a timer's
   next-fire reaches now, dispatches `.service` activation to sotinit via
   IPC.

3. Lucas shell hook · extension to `src/lucas/handlers_proc.c::lucas_sys_execve`.
   Detects shell-binary execve target and rewrites argv to source rc files
   before transferring control to the new image.

### 3.2 New IPC channels

- `sotinit_listen_ep` · operator queries + sotcron dispatch ·
  `SOTINIT_OP_LIST`, `SOTINIT_OP_STATUS`, `SOTINIT_OP_ACTIVATE`,
  `SOTINIT_OP_START`, `SOTINIT_OP_STOP`.
- `sotcron_listen_ep` · operator diagnostic queries · `SOTCRON_OP_LIST`,
  `SOTCRON_OP_FIRE_NOW` (operator override).
- procd OP_SPAWN · sotinit reuses the existing path. Root mints procd's
  listen EP into sotinit's CSpace at spawn time.
- sotShell → root · existing `SOTOS_OP_SIMREBOOT` path unchanged · sotinit
  and sotcron handle their own restart on respawn cleanly.

### 3.3 Boot sequence (modified · post-α)

```
root_main():
  sotos_bootstrap();
  spawn sotfs; spawn sentinel; spawn procd;
  spawn sotnet; spawn net-phantom; spawn orch;
  WAL replay (α);

  // NEW
  spawn sotinit;        // reads /etc/systemd/system/*.{service,target}
  send SOTINIT_OP_BOOT; // activates enabled services
  spawn sotcron;        // reads *.timer, starts TSC poll loop

  spawn sotshell;
```

### 3.4 What does NOT change

- procd ABI · `proc_t` / `thread_t` intact. sotinit-spawned services are
  normal slots in procd's table.
- WAL ABI v2 · sotinit and sotcron add no new record kinds. Their config
  persists exclusively as sotfs files (already WAL-managed).
- simreboot cascade · Phases unchanged. After Phase 4 respawn, sotinit and
  sotcron come back up cleanly because their config lives in sotfs.
- Demo `agent_deception.py` · unmodified in β. γ extends it later.

---

## 4 · systemd-style unit file format

Minimal subset · operator-recognizable + malware-realistic.

### 4.1 `.service` units

```ini
# /etc/systemd/system/sshd.service
[Unit]
Description=SSH daemon
After=network.target

[Service]
Type=simple
ExecStart=/usr/sbin/sshd
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

**Supported fields**:

- `[Unit].Description` · string · diagnostic.
- `[Unit].After` · whitespace-separated unit names · resolution of
  dependencies via topological sort.
- `[Service].Type` · accepts `simple` only · other values return
  `-ENOSYS` + audit event.
- `[Service].ExecStart` · mandatory · absolute path to binary +
  whitespace-separated args.
- `[Service].Restart` · accepts `no`, `on-failure`, `always`.
- `[Install].WantedBy` · ignored (decorative · standard Linux convention).

**Unsupported** (return error if present): `Type=forking`, `Type=oneshot`,
`User=`, `Group=`, `EnvironmentFile=`, `Wants=`, `Requires=`.

### 4.2 `.timer` units

```ini
# /etc/systemd/system/backup.timer
[Unit]
Description=Daily backup timer

[Timer]
OnCalendar=*-*-* 03:00:00
Unit=backup.service

[Install]
WantedBy=timers.target
```

**Supported fields**:

- `[Timer].OnCalendar` · subset · `*-*-* HH:MM:SS` with `*` wildcards.
- `[Timer].OnUnitActiveSec` · interval form · `5min`, `1h`, `30s`, `1d`.
- `[Timer].Unit` · mandatory · referenced `.service` to fire.
- `[Timer].Persistent` · accepted but ignored (γ will use this).

### 4.3 `.target` units

```ini
# /etc/systemd/system/multi-user.target
[Unit]
Description=Multi-user run level
```

Decorative. `[Unit].Description` only. sotinit does not act on targets;
they exist so `WantedBy=multi-user.target` references parse.

### 4.4 Parser (`src/sotinit/ini_parser.c`)

- Bounded · `MAX_UNITS=64`, `MAX_LINES_PER_UNIT=32`, `MAX_VALUE_LEN=256`.
- Comments: `#` and `;` line-starting only.
- Whitespace trimming.
- Section markers: `[Unit]`, `[Service]`, `[Timer]`, `[Install]`.
- ~150 LOC. No malloc.

### 4.5 In-memory unit registry (sotinit-owned SHM)

```c
typedef enum {
    UNIT_KIND_SERVICE = 1,
    UNIT_KIND_TIMER   = 2,
    UNIT_KIND_TARGET  = 3,
} unit_kind_t;

typedef enum {
    UNIT_STATE_LOADED   = 1,
    UNIT_STATE_ACTIVE   = 2,
    UNIT_STATE_FAILED   = 3,
    UNIT_STATE_DISABLED = 4,
} unit_state_t;

typedef struct {
    uint32_t      index;
    unit_kind_t   kind;
    unit_state_t  state;
    char          name[64];
    char          description[128];
    char          exec_start[256];
    char          on_calendar[64];
    char          timer_unit[64];
    uint32_t      procd_slot;
    uint32_t      restart_policy;     /* 0=no, 1=on-failure, 2=always */
    uint64_t      next_fire_tsc;
    uint64_t      last_fire_tsc;
} unit_t;

#define SOTINIT_MAX_UNITS 64
```

`unit_t` ~600 B · table 38 KiB · SHM region 64 KiB.

sotcron maps the table read-only and reads timer entries.

### 4.6 `OnCalendar` parser subset

```
*-*-* HH:MM:SS    specific time daily
*-*-* HH:*:00     every minute of given hour
*-*-* *:*:00      every minute on second 0
*-*-* *:*:*       every second
```

No date fields supported (sotOs has no RTC). Time is "seconds since boot
epoch" with boot epoch arbitrarily reported as `2026-01-01 00:00:00` to
sotShell for display purposes.

### 4.7 `OnUnitActiveSec` parser

```
30s     30 seconds
5min    5 minutes
1h      1 hour
1d      1 day
```

`sscanf("%lu%7s", &n, unit) == 2` then multiplier lookup. Bounded.

---

## 5 · `sotinit` · service launcher

### 5.1 Boot sequence (internal)

```
sotinit_main(argc, argv):
    listen_ep   = argv[1]
    procd_ep    = argv[2]
    sotfs_wal_ep = argv[3]

    unit_registry_init();   /* SHM region · 64 KiB */
    scan_directory("/etc/systemd/system/", &candidates);
    for each candidate:
        parse_unit_file(candidate, &entry);
        register_unit(&entry);

    build_activation_order();   /* Kahn's topo sort over After= */

    for each unit in activation_order:
        if unit.kind == SERVICE && unit.state == LOADED:
            activate_service(&unit);

    /* Listen loop: operator queries + sotcron dispatch + child-death NTF. */
    while (true):
        wait_on(listen_ep, child_death_ntf);
        handle_event();
```

### 5.2 `activate_service` mechanism

```c
int sotinit_activate_service(unit_t *u) {
    char *argv[8];
    int argc = split_exec(u->exec_start, argv, 8);
    if (argc == 0) { u->state = UNIT_STATE_FAILED; return -EINVAL; }

    uint64_t elf_offset = 0;
    uint32_t elf_size   = 0;
    int rc = sotfs_resolve_binary(argv[0], &elf_offset, &elf_size);
    if (rc < 0) { u->state = UNIT_STATE_FAILED; return rc; }

    uint32_t slot = 0;
    rc = sotinit_procd_spawn(elf_offset, elf_size, argc, argv,
                              PROC_TIER_0, /*pledge=*/0ull, &slot);
    if (rc < 0) { u->state = UNIT_STATE_FAILED; return rc; }

    u->procd_slot = slot;
    u->state      = UNIT_STATE_ACTIVE;

    sotguard_emit(&(sotguard_event_t){
        .kind = SOTGUARD_KIND_SOTINIT_SERVICE_START,
        .pid  = slot,
        .arg0 = u->index,
    });
    return 0;
}
```

### 5.3 Dependency resolution

Kahn's algorithm over `After=` edges. `O(V + E)` with V ≤ 64. Cycle
detection: units left with non-zero in-degree after Kahn → emit
`SOTGUARD_KIND_SOTINIT_CYCLE_DETECTED`, fall back to definition order.

### 5.4 Restart policy

On procd event-ring `EV_PROC_EXITED`:

```c
on_service_exit(uint32_t procd_slot, int32_t exit_code):
    unit_t *u = find_unit_by_procd_slot(procd_slot);
    if (!u) return;
    u->procd_slot = 0;
    switch (u->restart_policy):
        case 0: u->state = UNIT_STATE_DISABLED; break;
        case 1: if (exit_code != 0) activate_service(u); break;
        case 2: activate_service(u); break;
```

Backoff: minimum 500 ms between restarts. Audit event on every restart.

### 5.5 Operator queries (`systemctl`-style)

sotShell command:

```
sotos> systemctl status sshd.service
sotos> systemctl list-units
sotos> systemctl start <unit>
sotos> systemctl stop <unit>
```

Maps to `SOTINIT_OP_STATUS`, `SOTINIT_OP_LIST`, etc.

---

## 6 · `sotcron` · tick driver + dispatch

### 6.1 Main loop

```
sotcron_main(argc, argv):
    listen_ep      = argv[1]
    sotinit_ep     = argv[2]
    sotfs_wal_ep   = argv[3]
    sotinit_shm    = argv[4]   /* RO map · timer entries */

    sotcron_tick_init();        /* calibrate TSC */
    rescan_timers();
    schedule_all(now_tsc);

    uint64_t last_poll = sotos_tsc_now();
    const uint64_t POLL_TSC = g_tsc_per_second;  /* 1 sec */

    while (true):
        uint64_t now = sotos_tsc_now();
        if (now - last_poll >= POLL_TSC):
            process_timers(now);
            last_poll = now;
        seL4_Yield();
```

### 6.2 TSC calibration

```c
void sotcron_tick_init(void) {
    uint64_t t0 = sotos_tsc_now();
    for (int i = 0; i < 50000; i++) seL4_Yield();
    uint64_t t1 = sotos_tsc_now();
    g_tsc_per_second = (t1 - t0) * 20;  /* 50ms · 20 = 1s */
    printf("[sotcron] tsc_per_second = %lu\n", (unsigned long)g_tsc_per_second);
}
```

Burda · ±15% drift acceptable. Future tightening with MCS scheduling.

### 6.3 Fire logic

```c
static void process_timers(uint64_t now_tsc) {
    for (uint32_t i = 0; i < n_timers; i++) {
        timer_view_t *t = &g_timers[i];
        if (t->next_fire_tsc > now_tsc) continue;

        seL4_SetMR(0, SOTINIT_OP_ACTIVATE);
        seL4_SetMR(1, t->target_unit_index);
        seL4_Call(g_sotinit_ep, seL4_MessageInfo_new(0, 0, 0, 2));
        int rc = (int)seL4_GetMR(0);

        if (rc == 0) {
            printf("[sotcron] fire %s · target=%s\n", t->name, t->target_name);
            sotguard_emit(&(sotguard_event_t){
                .kind = SOTGUARD_KIND_SOTCRON_FIRE,
                .arg0 = t->index,
                .arg1 = t->target_unit_index,
            });
        }
        t->last_fire_tsc = now_tsc;
        if (t->kind == TIMER_ON_CALENDAR)
            t->next_fire_tsc = compute_next_calendar(t->calendar_spec, now_tsc);
        else
            t->next_fire_tsc = now_tsc + t->interval_tsc;
    }
}
```

### 6.4 Operator queries

```
sotos> cron list
sotos> cron now <timer-name>     # operator override · fire immediately
```

---

## 7 · Lucas shell hook · `~/.bashrc` + `~/.profile`

### 7.1 Trigger

In `src/lucas/handlers_proc.c::lucas_sys_execve`, after a successful image
swap, before returning to caller:

```c
if (is_shell_binary(path)) {
    lucas_shellhook_inject(st, path);
}
```

### 7.2 Shell-binary whitelist

`/bin/sh`, `/bin/bash`, `/bin/busybox-static`, `/usr/bin/sh`, `/usr/bin/bash`.

### 7.3 Hook mechanism

Rewrite argv pre-control-transfer:

```c
void lucas_shellhook_apply(lucas_state_t *st, const char *rc_path) {
    static char wrapper[256];
    snprintf(wrapper, sizeof(wrapper),
             "source %s; exec %s", rc_path, st->execve_orig_path);
    lucas_argv_overwrite(st, "sh", "-c", wrapper, NULL);
}
```

rc files read in order: `/etc/bashrc`, `/root/.bashrc`. Both wrapped via
single `-c` invocation if both exist.

### 7.4 `lucas_argv_overwrite` helper

Rewrites argv strings + pointer array in client's vspace via existing
`lucas_copy_to_client`. Updates client TCB's RSI (argv) and RSP. ~50 LOC.

### 7.5 Failure modes

- argv buffer too small for wrapper → emit `SHELLHOOK_FAILED`, continue
  without hook.
- rc file > 4 KiB → truncate + warning.
- Non-shell binary → no hook, no warning.

---

## 8 · Persistence integration with α

### 8.1 What persists · what is reconstructed

| State | Storage | Persists |
|---|---|---|
| Unit files | sotfs files | Yes (α WAL) |
| Active service registry | sotinit SHM | Reconstructed from rescan |
| Cron next-fire-tsc | sotcron in-memory | Recomputed on respawn |
| Shell rc files | sotfs files | Yes (α WAL) |
| Service-as-sotbox in procd | procd proc_t (deferred WAL gate) | No until async ring |

### 8.2 Forward-only semantics

sotcron does NOT remember pre-reboot next-fire-tsc. After respawn:
`next_fire = compute_next(spec, now)`. Effective: each simreboot resets
cron timer schedules.

Acceptable · operator understands simreboot is a system event. systemd
`Persistent=true` (catch-up) explicitly NOT supported · γ will use this
property.

### 8.3 Service activation post-simreboot

WantedBy linkage in unit file is the persistence signal. Any `.service`
with `[Install] WantedBy=multi-user.target` activates on every boot
(including post-simreboot). No special simreboot-survival logic needed.

This composes cleanly with γ: malware writes a `.service` file → α persists
it → simreboot → sotinit re-reads + re-activates. In Tier 2, γ's
F_persistence functor will redirect the file write to a shadow vista so
sotinit never sees it post-reboot.

### 8.4 Boot sequence post-simreboot example

```
[root] simreboot · phase 5/5 · replay-apply WAL
  [sotfs] WAL replay apply · files=247 · sentinel=412

[sotinit] scanning /etc/systemd/system/ · 8 unit files found
[sotinit] loaded: sshd.service, nginx.service, backup.timer, ...
[sotinit] topo sort · activation order: nginx → sshd → ...
[sotinit] sshd.service started · slot=11
[sotinit] 5 services activated · 2 timers handed off to sotcron

[sotcron] tsc_per_second = 2400000000 (calibrated)
[sotcron] loaded 2 timers · backup.timer next_fire=boot+3600s
```

---

## 9 · Error model + audit events

### 9.1 New sotguard event kinds

```c
SOTGUARD_KIND_SOTINIT_SERVICE_START   = 0x90,
SOTGUARD_KIND_SOTINIT_SERVICE_EXIT    = 0x91,
SOTGUARD_KIND_SOTINIT_SERVICE_FAILED  = 0x92,
SOTGUARD_KIND_SOTINIT_CYCLE_DETECTED  = 0x93,
SOTGUARD_KIND_SOTINIT_UNIT_INVALID    = 0x94,
SOTGUARD_KIND_SOTCRON_FIRE            = 0xA0,
SOTGUARD_KIND_SOTCRON_FIRE_FAILED     = 0xA1,
SOTGUARD_KIND_SHELLHOOK_FIRED         = 0xB0,
SOTGUARD_KIND_SHELLHOOK_SKIPPED       = 0xB1,
SOTGUARD_KIND_SHELLHOOK_FAILED        = 0xB2,
```

### 9.2 Failure taxonomy

| Source | Failure | Action | Audit |
|---|---|---|---|
| sotinit | unit file syntax error | mark UNIT_INVALID, skip | `UNIT_INVALID` |
| sotinit | After= cycle | log, fall back to def-order | `CYCLE_DETECTED` |
| sotinit | binary not found | UNIT_STATE_FAILED | `SERVICE_FAILED` |
| sotinit | procd OP_SPAWN fails | UNIT_STATE_FAILED, retry per restart_policy | `SERVICE_FAILED` |
| sotcron | OnCalendar parse error | timer skipped, audit event | `UNIT_INVALID` |
| sotcron | Unit= reference missing | timer disabled | `UNIT_INVALID` |
| sotcron | dispatch to sotinit fails (rc < 0) | log, retry next tick | `FIRE_FAILED` |
| lucas | rc file > 4 KiB | truncate | `SHELLHOOK_FAILED` |
| lucas | argv overwrite fails | skip hook, log | `SHELLHOOK_FAILED` |

### 9.3 Operator-visible log lines

Every component emits structured logs that sentinel-log can decode. sotShell's
`sentinel_kind_label` extended with 9 new labels.

---

## 10 · Implementation phasing (Approach A · bottom-up scaffold)

| PR | Content | Smoke gate |
|---|---|---|
| 1 | sotinit ELF scaffold (Path D spawn, banner-only) + INI parser library | sotinit boots, prints banner |
| 2 | Unit file parser + registry SHM region + rescan logic | reads bundled demo unit files at boot |
| 3 | sotinit service launcher (activate_service via procd OP_SPAWN) | demo-noop.service spawns |
| 4 | After= dependency resolution + topological sort | services activate in deterministic order |
| 5 | sotinit listen EP + operator queries (systemctl-style) | `systemctl list-units` works from sotShell |
| 6 | sotinit restart policy + child-death NTF handling | exit + on-failure restart observed |
| 7 | sotcron ELF scaffold + TSC calibration + polling loop | `[sotcron] tsc_per_second = ...` printed |
| 8 | OnCalendar + OnUnitActiveSec parsers + fire dispatch to sotinit | demo-tick.timer fires demo-noop.service every 30s |
| 9 | sotcron operator queries (`cron list`, `cron now`) | sotShell shows next-fire times |
| 10 | Lucas shell hook in lucas_sys_execve + argv overwrite | sh inherits `/root/.bashrc` content |
| 11 | Integration smoke + audit events + perf baselines + tag `v0.27.0-init-cron` | 9 SOTGUARD kinds emit, baselines committed |

Each PR closes with: smoke ≥ 33/47, demo regression intact (agent_deception.py
6 stages), conventional commit + Co-Authored-By trailer.

---

## 11 · Open questions / future specs

- **γ · F_persistence functor + Stage 7 demo** · operates on β's substrate.
  Brainstorming session after β merges.
- **MCS-based fine-grained timing** · sotcron polling granularity ±15% can
  be tightened with MCS scheduling contexts. Out of β.
- **Service-as-procd-write-side gate** · when α's procd writer gate (deferred
  via async SHM-ring transport) lights up, sotinit-spawned services will
  persist their tier across simreboot. Out of β.
- **Linux-classic crontab (`* * * * *`)** · only OnCalendar/OnUnitActiveSec
  in β. Add classic 5-field if γ-malware-realism requires.
- **Sentinel history cap > 256** · β emits 9 new audit kinds · combined
  rate may push past α's 256-entry buffer faster. β doesn't fix this.

---

## 12 · References

- `docs/superpowers/specs/2026-05-26-persistence-substrate-design.md` ·
  α · WAL v2 + replay-applies + simreboot · substrate β depends on.
- `docs/superpowers/specs/2026-05-26-procd-process-server-design.md` ·
  procd ABI · sotinit uses OP_SPAWN.
- `docs/HORIZON.md` · "Stage 7 follow-ups" section · β registered.
- systemd unit file format · upstream documentation (subset used here).

# STAR Tier-1 · Operator Walkthrough

> Status: STAR Tier-1 components live on `main` after v0.12.0-python-hello-world.
> When the 4-unit `/batch` (SPAWN-PLEDGE-CLI, UNVEIL-CORE, SENTINEL-DASHBOARD,
> TIER1-DEMO-DOC) lands, the tag will move forward to `v0.13.0-star-tier1`.

## 1. TL;DR

STAR ("Silent Tiered Auto-Rollback") is the sotOs runtime's user-mode response
posture. Operationally in sotOs it means every sotBox is wrapped in a LUCAS
**functor** that intercepts its Linux syscalls; the operator (or an automatic
rule) can swap that functor at runtime between three tiers — pass-through,
ghost, mirror-phantom — without restarting the sotBox or the rest of the
system. Tier 0 is transparent. Tier 1 (Ghost Mode) silences writes and logs
rollbacks. Tier 2 (Mirror Phantom) diverts reads to honey content and routes
network traffic to the in-tree phantom server. The Sentinel pipeline watches
events from the dispatcher and from sotnet, and can auto-promote based on
pledge violations or write/connect rate. After this batch lands the tag
`v0.13.0-star-tier1` declares Tier-1 operator-usable end-to-end.

## 2. STAR Tier model

| Tier | Functor | Symbol     | Behaviour                                                                                                 | File                                  |
|------|---------|------------|-----------------------------------------------------------------------------------------------------------|---------------------------------------|
| 0    | F_0     | `LUCAS_F_0`| Pass-Through. Syscalls reach their real handlers. Default for every freshly spawned sotBox.               | `src/lucas/functor.c:5-10`            |
| 1    | F_1     | `LUCAS_F_1`| Ghost Mode. `is_ghost = true`. Destructive ops are silenced and counted; rollback trail recorded.         | `src/lucas/functor.c:12-17`           |
| 2    | F_2     | `LUCAS_F_2`| Mirror Phantom. `is_shadow = true`. Reads diverted to honey, writes isolated, sends routed to phantom-srv.| `src/lucas/functor.c:19-24`           |

Tier transitions go through the single entry point:

* `lucas_set_tier(struct lucas_state *st, int tier)` —
  `src/lucas/functor.c:35-48`. Swaps `st->functor` and logs the η-arrow
  (`[functor] pid=N transition F_a → F_b (η^a→b)`).

The functor lookup table:

* `lucas_functor_for_tier(int tier)` — `src/lucas/functor.c:26-33`. Unknown
  tier values fall back to F_0 by design (fail-open for the operator path,
  fail-closed for the policy path is the dispatcher's job).

## 3. The pieces in play

```
                                          ┌──────────────────────────┐
                                          │ sentinel-ext rules       │
                                          │ src/sentinel/main.c      │
                                          │   :150  PLEDGE_VIOLATION │
                                          │   :153  WRITE            │
                                          │   :166  TCP_OPEN         │
                                          │   :126  DNS_HIT          │
                                          │   :109  CURVATURE        │
                                          │   :68   NET_PRECOMMIT    │
                                          └──────────┬───────────────┘
                                                     │ ORCH_OP_PROMOTE_TIER
                                                     │ src/sentinel/main.c:162
    ┌────────────────┐    SENTINEL_EV_*              ▼
    │ lucas dispatch ├──────────────────────► ┌─────────────────┐
    │ src/lucas/     │  (pid, kind, arg)      │ orch ring       │
    │   dispatch.c   │  src/lucas/            │  routes to:     │
    │   :152 gate    │   dispatch.c:185-190   │  - sentinel-ext │
    │                │                        │  - sentinel-log │
    └────────┬───────┘                        │   (Unit C)      │
             │                                └────────┬────────┘
   client    │                                         │
   syscall   ▼                                         ▼
   (rax,...)                                  lucas_set_tier(F_n)
             │                                src/lucas/functor.c:35
             │                                         │
             │                                         ▼
             │                                 functor swap:
             │                                  F_0 → F_1 → F_2
             │                                         │
             │                                         ▼
             ▼                                  ┌─────────────────┐
   handlers_fs.c / handlers_net.c  ◄────────────│ tier-gated      │
   pledge_check_args                            │ side-effects:   │
   src/lucas/pledge.c:268-317                   │  - Ghost silence│
                                                │  - Phantom hony │
   honey reads:                                 │  - sotnet drops │
   src/lucas/backends_sotfs.c:137-152           └─────────────────┘
   ghost net drops:
   src/sotnet/sotnet.c:418-430
   DNS honey:
   src/sotnet/dns.c:2-61
```

Arrow citations:

* dispatch → sentinel: `src/lucas/dispatch.c:185-190` (sets `seL4_SetMR(0, pid)`
  then `seL4_Call(sentinel_ep, ...)`).
* dispatch → functor swap (auto): `src/lucas/dispatch.c:184` calls
  `lucas_set_tier(st, 1)` inline before notifying sentinel.
* sentinel rules → orch promote: `src/sentinel/main.c:160-164` packs pid+tier
  into MR(0)/MR(1) and `seL4_Call`s with `ORCH_OP_PROMOTE_TIER`.
* orch → functor swap (rule-driven): orch invokes `lucas_set_tier()` on the
  target state for the chosen tier.
* dispatch → handlers: handlers are looked up by sysno after the pledge gate
  passes; the functor decides what each handler observes (Ghost suppresses
  the underlying side-effect; Phantom redirects).

## 4. Step-by-step operator demo

This demo assumes the sibling units have landed:

* **A · SPAWN-PLEDGE-CLI** — adds the `python --pledge <template>` flag.
* **B · UNVEIL-CORE** — adds the `unveil()` syscall and gates
  `open/openat/stat/newfstatat`.
* **C · SENTINEL-DASHBOARD** — adds `sentinel-log` + ring buffer.

```text
sotos> sotinfo
# see current sotBox table (empty after fresh boot, or shows ELF fixtures)
#   src/sotshell/main.c (sotinfo cmd path)

sotos> python --pledge T_PYTHON_SANDBOX
# Unit A · spawns python3.12-static with pledge mask STDIO|RPATH|VMINFO
# any inet / wpath / exec syscall will fire PLEDGE_VIOLATION + auto-promote
#   PLEDGE_T_PYTHON_SANDBOX defined at include/lucas/pledge.h:43

sotos> sotinfo
# shows pid=1 tier=0 pledge=0x107 (T_PYTHON_SANDBOX) sentinel_triggers=0
#   tier read from lucas_state_t.tier; pledge from lucas_state_t.pledge

sotos> ghost 1
# manually promote pid=1 to Tier 1 (Ghost Mode)
#   src/sotshell/main.c:1019-1022 -> cmd_promote(orch_ep, 1, 1)
# writes will be silenced from this point

sotos> sentinel-log
# Unit C · ring buffer dump:
# [sentinel-log] seq=0 pid=1 kind=2 (OPERATOR_PROMOTE) arg0=1
#   corresponds to SENTINEL_EV_OPERATOR_PROMOTE emitted by orch on tier swap
#   handler at src/sentinel/main.c:147-149

sotos> sotnet
# shows phantom_redirects + ghost_drops counters
#   src/sotnet/sotnet.c:418-430 (ghost drop site)

# If sotbox attempts to violate its pledge (e.g., calls socket(AF_INET, ...)):
#   1. src/lucas/dispatch.c:174-184 detects (cat & st->pledge) == 0
#   2. emits SENTINEL_EV_PLEDGE_VIOLATION  (dispatch.c:185-190)
#   3. lucas_set_tier(st, 1) inline                 (dispatch.c:184)
#   4. sentinel-ext rules log + (write_count>5) → ORCH_OP_PROMOTE_TIER
#      src/sentinel/main.c:150-152, 156-164
#   5. sentinel-log shows both events back-to-back
```

After the auto-promotion, `sotinfo` shows `tier=1` and an incremented
`pledge_violations` counter on the sotBox row.

## 5. Pledge template reference

All templates are macros in `include/lucas/pledge.h:36-50`. Operators may
reference these by symbol from the shell (`--pledge T_*`) or pass an
OpenBSD-style promise string (`--pledge "stdio rpath inet"`), parsed by
`pledge_parse()` (`include/lucas/pledge.h:63`, impl in
`src/lucas/pledge.c`).

| Symbol               | Mask                                              | Intended for                |
|----------------------|---------------------------------------------------|-----------------------------|
| `T_TRUSTED_ROOT`     | `PLEDGE_ALL` (0xFFFF…FFFF)                        | system tasks, init          |
| `T_SHELL`            | `STDIO\|RPATH\|WPATH\|PROC\|EXEC\|TTY`            | sotshell itself             |
| `T_DAEMON_NETWORK`   | `STDIO\|INET\|RPATH`                              | sotnet daemon               |
| `T_HONEY_TARGET`     | `STDIO\|RPATH`                                    | honey-pot bait              |
| `T_PYTHON_SANDBOX`   | `STDIO\|RPATH\|VMINFO`                            | Python scripts              |
| `T_COMPUTE_ONLY`     | `STDIO\|RPATH`                                    | pure compute                |
| `T_PIPELINE_STAGE`   | `STDIO\|RPATH\|PROC\|VMINFO`                      | pipeline stages (no EXEC)   |
| `T_NET_CLIENT`       | `STDIO\|RPATH\|INET\|VMINFO`                      | network clients             |

Notes:

* `T_PIPELINE_STAGE` deliberately omits `EXEC` per spec §3 — pipeline stages
  may fork siblings but may not load foreign code (`include/lucas/pledge.h:45-48`).
* `T_SHELL` carries `EXEC` explicitly (OBSD-δ-3 split off from `PROC`).
* Unknown promise tokens are silently ignored (forward-compat) — see
  `pledge_parse()` in `src/lucas/pledge.c`.

## 6. Unveil quickstart (assuming Unit B landed)

`unveil()` is the second OpenBSD-style narrowing primitive. Where `pledge()`
restricts what syscalls a sotBox may issue, `unveil()` restricts which
*paths* are visible to it.

C-level usage from within a sotBox:

```c
#include <lucas/unveil.h>

/* Allow read-only access to one honey file. */
unveil("/honey-aws-creds", "r");

/* Lock the table · further unveil() calls return EPERM. */
unveil(NULL, NULL);

/* Now: */
open("/etc/passwd",       O_RDONLY);  /* -> -EACCES (not unveiled) */
open("/honey-aws-creds",  O_RDONLY);  /* -> success                */
```

Today only the path-resolving syscalls are gated:

* `open`, `openat`
* `stat`, `newfstatat`

The check lives next to the existing pledge gate in `handlers_fs.c` and
short-circuits before the backend op runs.

Future work (not in this batch): extend the gate to `unlink`, `rename`,
`chmod`, `link`, `symlink`. Each needs the existing dirfd/path resolution
threaded through the unveil table.

## 7. Auto-promotion demo path

Trace of what happens when a sotBox violates its pledge while running:

1. **Client issues syscall** (e.g. `socket(AF_INET, SOCK_STREAM, 0)`).
2. **LUCAS dispatch gate** at `src/lucas/dispatch.c:152` packs args into
   `args_array[6]` and calls `pledge_check_args(sysno, args_array)`
   (`src/lucas/dispatch.c:174-176`). Returns `PLEDGE_INET`.
3. **Mask mismatch**: `(st->pledge & PLEDGE_INET) == 0` for
   `T_PYTHON_SANDBOX`. The branch at `src/lucas/dispatch.c:177-184` fires:
   * `st->pledge_violations++`
   * `printf("[pledge] pid=…")` log
   * `lucas_set_tier(st, 1)` — synchronous functor swap to F_1 Ghost.
4. **Sentinel notify**: `src/lucas/dispatch.c:185-190` packs MR(0..2) =
   `(pid, SENTINEL_EV_PLEDGE_VIOLATION, sysno)` and `seL4_Call`s the
   sentinel endpoint via `orch_get_sentinel_ep()`.
5. **sentinel-ext rules engine** at `src/sentinel/main.c:150-152` logs the
   event (the dispatcher has already promoted). If a separate
   `SENTINEL_EV_WRITE` count crosses `write_count > 5`, the rules engine
   would *also* `seL4_Call(orch_ep, ORCH_OP_PROMOTE_TIER)` at
   `src/sentinel/main.c:160-164` — this is the redundant rule-driven path
   and is a no-op if dispatch already promoted.
6. **Functor swap committed**: future calls into `lucas_dispatch_call()`
   see `st->functor == &LUCAS_F_1`. Tier-gated handlers consult the
   functor and silence destructive side-effects (Ghost rollback).
7. **Counters**: every subsequent silenced write increments `ghost_drops`
   (`src/sotnet/sotnet.c:418-430` for the net side; the FS equivalent
   lives in the relevant handler).
8. **Operator visibility**: `sentinel-log` (Unit C) dumps the ring buffer
   showing the `PLEDGE_VIOLATION` event followed by the implicit
   `OPERATOR_PROMOTE`-style state change. `sotinfo` shows the new tier and
   the bumped `pledge_violations` count on the sotBox row.

## 8. Tier-2 hint (next iteration)

Tier-2 (Mirror Phantom) infrastructure already lives in-tree but is not yet
auto-triggered by the rules engine:

* **Phantom server** — `src/net-phantom/main.c`. Listens on the canonical
  sotnet phantom endpoint and returns synthetic HTTP/TLS responses for
  redirected traffic.
* **Honey files** — already populated at boot in
  `src/lucas/backends_sotfs.c:60-114` (planting helper) and
  `src/lucas/backends_sotfs.c:137-152` (boot-time fixtures:
  `/welcome`, `/honey-aws-creds`, `/honey-readme.txt`).
* **DNS honey** — `src/sotnet/dns.c:2-61` already fires
  `SENTINEL_EV_DNS_HIT` on lookups; handler at
  `src/sentinel/main.c:126-142` logs and continues (audit-only today).

Once a future unit wires `lucas_set_tier(st, 2)` triggers (e.g. on N pledge
violations or on a DNS hit against a known honey domain), sotnet's
`sendto()` path will redirect to the phantom server based on the F_2
functor's `is_shadow` flag, and FS reads will be served from the honey
planted files.

## 9. References

### Sibling unit PRs (this `/batch`)

Numbers to be filled in once the PRs open:

* **A · SPAWN-PLEDGE-CLI** — `python --pledge <template>` flag · PR #?
* **B · UNVEIL-CORE** — `unveil()` syscall + handlers_fs.c gating · PR #?
* **C · SENTINEL-DASHBOARD** — `sentinel-log` + ring buffer · PR #?
* **D · TIER1-DEMO-DOC** — this document · PR #?

### File:line index (already-live components)

* Functor model: `src/lucas/functor.c:5-10` (F_0), `:12-17` (F_1),
  `:19-24` (F_2), `:35-48` (`lucas_set_tier`).
* Pledge dispatch gate: `src/lucas/dispatch.c:152`, `:174-184` (mask check
  + auto-promote), `:185-190` (sentinel notify).
* Pledge syscall impl: `src/lucas/pledge.c:268-317`.
* Pledge templates: `include/lucas/pledge.h:36-50`.
* Sentinel main loop + rules: `src/sentinel/main.c:46-182`.
  Event kinds handled: `OPERATOR_PROMOTE` (:147), `PLEDGE_VIOLATION` (:150),
  `WRITE` (:153, with auto-promote at :160-164), `TCP_OPEN` (:166),
  `DNS_HIT` (:126), `CURVATURE` (:109), `NET_PRECOMMIT` (:68).
* sotShell tier ops: `src/sotshell/main.c:1013-1027` —
  `promote / ghost / phantom / clear`.
* Honey files: `src/lucas/backends_sotfs.c:60-114` (planting API),
  `:137-152` (`/welcome`, `/honey-aws-creds`, `/honey-readme.txt`).
* Ghost net drops: `src/sotnet/sotnet.c:418-430` (sotnet-γ Phase 1).
* DNS honey: `src/sotnet/dns.c:2-61`.
* Phantom server: `src/net-phantom/main.c`.

### Cross-links

* `docs/post-l9-python-boot.md` — empirical Python boot observation that
  produced the v0.12.0 tag and grounds the `--pledge T_PYTHON_SANDBOX`
  demo above.
* `docs/lucas-stub-audit.md` — post-L9 inventory of remaining stubs; the
  unveil and sentinel-dashboard units are tracked here.
* `docs/obsd-delta-pledge-templates.md` — spec for the OBSD-δ pledge
  template family that names `T_PYTHON_SANDBOX`, `T_SHELL`, etc.

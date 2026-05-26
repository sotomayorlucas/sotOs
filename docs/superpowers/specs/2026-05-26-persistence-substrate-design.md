# Persistence Substrate (Stage 7 · spec α) — Design Spec

**Date:** 2026-05-26
**Status:** Approved, ready for implementation plan
**Authors:** Lucas Sotomayor, w/ Claude Opus 4.7 (brainstorming partner)
**Tag target:** `v0.26.0-persistence-substrate`

---

## 1 · Goal, scope, non-goals

### 1.1 Goal

Extend sotOs's existing sotfs WAL into a **system-wide journal of all
mutations** (filesystem, procd, sentinel, sotnet) so that a userspace-only
"simreboot" cycle preserves enough state that the system comes back online
with proc_t tier/functor bindings, audit ledger, and phantom redirect table
restored to their pre-reboot values. The kernel seL4 itself keeps running
across the cycle.

This is **substrate-only**. No init system, no cron-like scheduler, no
deception narrative · those live in follow-up specs β and γ respectively.

### 1.2 Scope (this spec · α)

- WAL ABI v2 · 4 new record kinds (procd_mut, sentinel_ev, sotnet_phantom,
  checkpoint) on top of the existing file-write kind. Single union-style
  format with per-payload structs and `_Static_assert` budgets.
- Per-subsystem writer hooks · synchronous per-mutation WAL append called
  from procd seqlock-end, sotguard_emit, phantom_record_redirect, and
  existing sotfs paths.
- WAL replay-applies on boot · HORIZON v2 finally landed. Each subsystem
  exposes `*_wal_replay()` that reads its own record kinds and applies
  them to its in-memory state.
- `simreboot` command in sotShell · userspace-only reset · 5-phase
  cascade (checkpoint → suspend → free → respawn → replay-apply).
- Smoke harness extensions verifying files / proc_t / sentinel ledger /
  phantom table all survive simreboot.

### 1.3 Non-goals (each gets its own spec · explicitly out of α)

- **β · Init + Cron Scheduler**: `sotinit` ELF, unit file format, cron
  tick driver. α does not run anything at boot beyond existing replays.
- **γ · Fake-Persistence Functor + Stage 7 Demo**: `F_persistence`
  functor for `/etc/cron.d/*`, `~/.bashrc`, `~/.config/autostart/`
  paths · sentinel rules around persistence · the malware narrative
  itself. α only ensures these files survive simreboot; it does NOT
  lie about them.
- **True kernel restart**: QEMU restart with full save-state. α stays
  userspace-only. A future spec can lift simreboot to kernel restart
  by reusing α's WAL substrate.
- **Crash recovery**: α targets simreboot (graceful), not unexpected
  reset. CRC detects torn writes but recovery from mid-mutation crash
  is best-effort, not guaranteed.
- **WAL compaction beyond CHECKPOINT**: no log compaction algorithm
  beyond truncating before the last checkpoint. If the malware
  generates a 4 MiB burst of WAL records, we lose history. Acceptable
  for v0.26 demo · GC is a follow-up.

---

## 2 · Context

### 2.1 What exists today (as of commit `cf5fc8a`)

- `src/sotfs/wal.c` (211 LOC) · WAL writer for file write operations.
  Records persist in virtio-blk region 28..32 MiB of `sotfs.img`.
- `src/sotfs/storage_virtio_blk.c` (699 LOC) · the virtio-blk driver.
- `include/sotfs/layout.h` · pins the WAL region offset/size.
- procd's `proc_t` table (256 entries × 144 B) lives in SHM. Mutations
  happen under seqlock but are NOT persisted today.
- sotguard event ring · in-memory only · audit trail dies on each boot.
- sotnet phantom redirect table · in-memory only.

### 2.2 Why this matters

The deception narrative built up through v0.25 lives entirely in
process-lifetime state. The moment any sotbox dies (or any infrastructure
process restarts), the malware's tier resets, the sentinel ledger
vanishes, and the phantom redirects are forgotten. Stage 7 (γ) cannot
land without a substrate that keeps the lie consistent across at least
a graceful userspace reset.

This is the categorical evolution of the deception: F_proc closed the
**spatial** dimension (consistent lies across syscalls); persistence
substrate opens the **temporal** dimension (consistent lies across
the userspace boundary).

### 2.3 Relationship to HORIZON

`docs/HORIZON.md` lists "sotFS persistence v2 (WAL replay)" as deferred
work. α absorbs that line item: v2 means the WAL replay actually
applies state instead of just scanning. We extend it from file-only to
multi-subsystem.

---

## 3 · Architecture

α extends the WAL existing in `sotfs` to become the **single journal**
of all system mutations. Four subsystems (sotfs itself, procd, sentinel,
sotnet) write records to the WAL on every mutation; a `simreboot`
flushes plus resets; boot replay-applies the WAL to restore state.

```
                                                            virtio-blk (sotfs.img)
                                                            +---------------------+
                                                            | [stdlib zip]        |
   procd ---- procd_seqlock_end -------+                    | 0..28 MiB           |
                                       |                    +---------------------+
                                       |  wal_log_procd_mut |  WAL  28..32 MiB    |
   sentinel - sotguard_emit -----------+--- per mutation ---|  +---------------+  |
                                       |                    |  | WAL records   |  |
                                       |  wal_log_sentinel_ev|  | FS_WRITE     |  |
   sotnet --- phantom_record_redirect -+                    |  | PROCD_MUT    |  |
                                       |  wal_log_sotnet_   |  | SENTINEL_EV  |  |
                                       |    phantom         |  | SOTNET_PHANT |  |
   sotfs ---- existing write path -----+                    |  | CHECKPOINT   |  |
                                                            |  +---------------+  |
                                                            +---------------------+
                                                                       |
                                                                       | boot / simreboot:
                                                                       | wal_replay_apply()
                                                                       v
                                                            +---------------------+
                                                            | Per-subsystem       |
                                                            | replay handlers     |
                                                            +---------------------+
```

### 3.1 New components

1. `include/sotfs/wal.h` (extended) · new enum `wal_rec_kind_t`,
   union-style `wal_record_t`, version bump to v2, 4 new writer
   prototypes.
2. `src/sotfs/wal_replay.c` (new) · `int wal_replay_apply(void)` scans
   from last CHECKPOINT and dispatches each record to its subsystem's
   apply handler.
3. Per-subsystem `*_wal_replay` handlers in procd / sentinel / sotnet.
4. `src/sotshell/simreboot.c` (new) · the `simreboot` command with the
   5-phase cascade.
5. `SOTOS_OP_SIMREBOOT` op in the existing sotshell ↔ root protocol.

### 3.2 New IPC channels

- `wal_log_*` API · 4 new writer functions exposed to procd / sentinel /
  sotnet / sotfs. They forward to sotfs's WAL EP.
- `*_OP_WAL_REPLAY` op in each subsystem's existing IPC interface ·
  invoked by root after respawn during the simreboot Phase 5.
- `SOTOS_OP_SIMREBOOT` · sotShell to root · triggers the cascade.

### 3.3 Boot sequence (modified)

```
root_main():
  sotos_bootstrap();
  spawn sotfs;
  wait_for(sotfs_ready);

  // NEW · sotfs walks its own records first.
  ipc_call(sotfs_ep, SOTFS_OP_WAL_REPLAY);

  spawn sentinel, procd, sotnet, net-phantom, orch (Path D Phase 1+2);

  // NEW · each subsystem replays its own kind.
  ipc_call(procd_ep,    PROCD_OP_WAL_REPLAY);
  ipc_call(sentinel_ep, SENTINEL_OP_WAL_REPLAY);
  ipc_call(sotnet_ep,   SOTNET_OP_WAL_REPLAY);

  spawn sotshell;
```

### 3.4 What does NOT change

- Kernel seL4 · untouched.
- `proc_t` / `thread_t` ABI · structs unchanged. α only persists their
  current values.
- sotguard event format · unchanged. α just writes a mirror to WAL.
- Lucas-side · zero changes. Lucas continues reading procd state via
  SHM seqlock as in v0.25.

---

## 4 · WAL ABI v2

### 4.1 Header constants

```c
/* include/sotfs/wal.h · extended ABI v2 */

#define SOTFS_WAL_MAGIC      0x534F5446574154ull  /* "SOTFWAT" */
#define SOTFS_WAL_VERSION    2u                   /* was 1 · ABI bump */

typedef enum {
    WAL_REC_FS_WRITE       = 0x01,
    WAL_REC_FS_CREATE      = 0x02,
    WAL_REC_FS_UNLINK      = 0x03,

    /* α · new record kinds */
    WAL_REC_PROCD_MUT      = 0x10,
    WAL_REC_SENTINEL_EV    = 0x20,
    WAL_REC_SOTNET_PHANTOM = 0x30,
    WAL_REC_CHECKPOINT     = 0xF0,
} wal_rec_kind_t;
```

### 4.2 Record header (24 B, fixed)

```c
typedef struct {
    uint64_t seq;          /* monotonic */
    uint32_t kind;         /* wal_rec_kind_t */
    uint32_t len;          /* total bytes including this header */
    uint64_t crc64;        /* checksum of payload · detect torn writes */
} wal_rec_header_t;

_Static_assert(sizeof(wal_rec_header_t) == 24, "wal header v2 size");
```

### 4.3 Per-kind payload structs

```c
/* PROCD_MUT · 32 B · proc_t seqlock-end snapshot */
typedef struct {
    uint32_t slot;
    uint32_t fake_pid;
    uint32_t ppid;
    uint32_t pgid;
    uint32_t sid;
    uint16_t tier;
    uint16_t functor_fs;
    uint16_t functor_net;
    uint16_t functor_proc;
    uint8_t  state;
    uint8_t  _pad[7];
    uint64_t pledge_mask;
} wal_payload_procd_mut_t;

/* SENTINEL_EV · 16 B · mirror of sotguard_event_t */
typedef struct {
    uint64_t timestamp;
    uint32_t pid;
    uint16_t kind;
    uint16_t _pad;
    uint32_t arg0;
    uint32_t arg1;
} wal_payload_sentinel_ev_t;

/* SOTNET_PHANTOM · 16 B · per phantom redirect */
typedef struct {
    uint32_t src_slot;
    uint32_t dst_ip_be;
    uint16_t dst_port_be;
    uint16_t _pad;
    uint32_t bytes_redirected;
} wal_payload_sotnet_phantom_t;

/* FS_WRITE · variable · existing format wrapped in v2 header */
typedef struct {
    uint64_t tx_id;
    uint32_t inode_id;
    uint32_t offset;
    uint32_t length;
    uint8_t  data[];
} wal_payload_fs_write_t;

/* CHECKPOINT · 24 B · epoch marker */
typedef struct {
    uint64_t epoch_seq;
    uint32_t simreboot_count;
    uint32_t shutdown_reason;  /* 1=simreboot, 2=clean, 3=panic */
    uint64_t total_records;
} wal_payload_checkpoint_t;

_Static_assert(sizeof(wal_payload_procd_mut_t)      == 32, "procd_mut size");
_Static_assert(sizeof(wal_payload_sentinel_ev_t)    == 16, "sentinel_ev size");
_Static_assert(sizeof(wal_payload_sotnet_phantom_t) == 16, "sotnet size");
_Static_assert(sizeof(wal_payload_checkpoint_t)     == 24, "checkpoint size");
```

### 4.4 Sizing

- WAL region: 4 MiB (existing reservation at sotfs.img 28..32 MiB).
- Average record size: ~64 B (header 24 + small payload).
- Capacity: ~65k records before wrap.
- Sustained mutation rate during demo: ~50 records/sec.
- Time to wrap: ~22 minutes of sustained activity.
- Mitigation: periodic CHECKPOINT (every 4096 records) marks the
  truncation point. Replay scans only from last CHECKPOINT.

### 4.5 CRC and consistency

`crc64` in the header detects torn writes (partial record committed
to virtio-blk before a crash). Replay discards any record with
mismatched CRC. Per-mutation logging is synchronous · each
`wal_log_*` blocks until the `virtio_blk_write` completes. Estimated
latency: ~50-100 μs per record. Acceptable for low-rate mutations
(tier transitions, phantom forks, sentinel rule fires). If the
sustained rate exceeds ~500 records/sec we revisit batching.

---

## 5 · Per-subsystem writer hooks

### 5.1 Public API

```c
/* include/sotfs/wal.h · per-subsystem writers */
int wal_log_procd_mut    (const wal_payload_procd_mut_t    *p);
int wal_log_sentinel_ev  (const wal_payload_sentinel_ev_t  *p);
int wal_log_sotnet_phantom(const wal_payload_sotnet_phantom_t *p);
int wal_log_checkpoint   (const wal_payload_checkpoint_t   *p);
```

All four internally call `_wal_append(kind, payload, len)` which
appends to the WAL region and returns 0 on commit, -1 on full / IO
error.

### 5.2 procd writer hook

In `src/procd/handlers_lifecycle.c` (and every other handler that
mutates `proc_t`), immediately after each `procd_seqlock_end(p)`:

```c
procd_seqlock_end(p);

if (g_wal_attached) {
    wal_payload_procd_mut_t rec = {
        .slot = p->slot,
        .fake_pid = p->fake_pid,
        .ppid = p->ppid,
        .pgid = p->pgid,
        .sid = p->sid,
        .tier = p->tier,
        .functor_fs = p->functor_fs,
        .functor_net = p->functor_net,
        .functor_proc = p->functor_proc,
        .state = p->state,
        .pledge_mask = p->pledge_mask,
    };
    wal_log_procd_mut(&rec);
}
```

Helper macro `PROCD_SEQLOCK_END_LOGGED(p)` avoids duplicating the
code · ~14 call sites in procd.

### 5.3 sentinel writer hook

Single site · `src/sotguard/event_bus.c::sotguard_emit`:

```c
void sotguard_emit(const sotguard_event_t *e) {
    ring_publish(e);   /* existing */
    if (g_wal_attached) {
        wal_payload_sentinel_ev_t rec = {
            .timestamp = sotos_tsc_now(),
            .pid       = e->pid,
            .kind      = e->kind,
            .arg0      = e->arg0,
            .arg1      = e->arg1,
        };
        wal_log_sentinel_ev(&rec);
    }
}
```

### 5.4 sotnet writer hook

In `src/lucas/handlers_net.c::phantom_record_redirect`:

```c
phantom_record_redirect(pid, dst_ip_be, dst_port_be, len);

if (g_wal_attached) {
    wal_payload_sotnet_phantom_t rec = {
        .src_slot         = st->procd_slot,
        .dst_ip_be        = dst_ip_be,
        .dst_port_be      = dst_port_be,
        .bytes_redirected = (uint32_t)len,
    };
    wal_log_sotnet_phantom(&rec);
}
```

### 5.5 sotfs writer hook

Already exists · sotfs is the home of the WAL. Only change is to
wrap existing records in the new `wal_rec_header_t` format with
`kind = WAL_REC_FS_WRITE`. Minimal touches to `src/sotfs/wal.c`.

### 5.6 CHECKPOINT writer

`wal_log_checkpoint` is called from exactly two sites:
- `simreboot` command in sotShell, just before teardown.
- Background timer / counter · every 4096 records, for log truncation.

### 5.7 `g_wal_attached` synchronization

Bootstrap order:

1. root spawns sotfs · sotfs opens virtio-blk and mounts the WAL.
2. sotfs announces "WAL ready" via IPC to root.
3. root spawns orch / sentinel / procd / sotnet / net-phantom · all
   inherit `WAL_EP` slot.
4. Each subsystem in its init: `wal_attach(WAL_EP)` sets local
   `g_wal_attached = 1`.

Until step 4, mutations are not logged. Implication: the initial
proc_t state populated by procd's own bootstrap (slot 0 reserved,
no live slots) must be deterministic so post-replay state matches.

### 5.8 Failure modes

- **WAL full** (`_wal_append` returns -1): publish an in-memory event
  `WAL_FULL_DROP` and stop logging until the next CHECKPOINT.
- **virtio-blk write fails**: panic (sotOs has no degraded-mode
  storage today).
- **Subsystem crashes between log-call and commit**: WAL CRC catches
  the torn record on replay; that mutation is discarded as
  not-committed.

---

## 6 · Replay-applies on boot

### 6.1 Top-level dispatcher

```c
/* src/sotfs/wal_replay.c */
int wal_replay_apply(void) {
    uint64_t cursor = wal_find_last_checkpoint();
    const wal_record_t *rec;
    uint32_t applied = 0;
    while ((rec = wal_read_next(&cursor)) != NULL) {
        if (rec->header.crc64 != compute_crc(rec)) {
            printf("[wal-replay] skip torn record seq=%lu\n",
                   rec->header.seq);
            continue;
        }
        switch (rec->header.kind) {
            case WAL_REC_FS_WRITE:
            case WAL_REC_FS_CREATE:
            case WAL_REC_FS_UNLINK:
                /* applied later by sotfs_wal_replay invocation */
                break;
            case WAL_REC_PROCD_MUT:
            case WAL_REC_SENTINEL_EV:
            case WAL_REC_SOTNET_PHANTOM:
                /* dispatched to each subsystem's own replay */
                break;
            case WAL_REC_CHECKPOINT:
                /* informational · skip */
                break;
        }
        applied++;
    }
    printf("[wal-replay] %u records reviewed\n", applied);
    return 0;
}
```

Actual application is delegated per subsystem via the `*_OP_WAL_REPLAY`
IPC ops.

### 6.2 procd replay

`procd_wal_replay()` walks the WAL filtering for `WAL_REC_PROCD_MUT`
and applies each under seqlock:

```c
int procd_wal_replay(void) {
    uint64_t cursor = wal_find_last_checkpoint();
    const wal_record_t *rec;
    uint32_t applied = 0;
    while ((rec = wal_read_next(&cursor)) != NULL) {
        if (rec->header.kind != WAL_REC_PROCD_MUT) continue;
        if (rec->header.crc64 != compute_crc(rec)) continue;
        const wal_payload_procd_mut_t *p = &rec->payload.procd_mut;
        proc_t *slot = procd_table_get(p->slot);
        if (!slot) continue;
        procd_seqlock_begin(slot);
        slot->fake_pid     = p->fake_pid;
        slot->ppid         = p->ppid;
        slot->pgid         = p->pgid;
        slot->sid          = p->sid;
        slot->tier         = p->tier;
        slot->functor_fs   = p->functor_fs;
        slot->functor_net  = p->functor_net;
        slot->functor_proc = p->functor_proc;
        slot->state        = p->state;
        slot->pledge_mask  = p->pledge_mask;
        procd_seqlock_end(slot);
        applied++;
    }
    printf("[procd] WAL replay · %u records applied\n", applied);
    return 0;
}
```

Idempotent because each PROCD_MUT is a full snapshot · last-write-wins
per slot.

### 6.3 sentinel and sotnet replay

Analogous pattern. sentinel re-populates its historical-events buffer
(NOT the sotguard event ring · that's live and re-emit would double).
sotnet re-populates the phantom redirect table from
`WAL_REC_SOTNET_PHANTOM` records.

### 6.4 Idempotency and ordering

Per-subsystem replay applies only its own record kinds. Cross-kind
ordering does not matter because no subsystem's state depends on
another subsystem's records being applied first.

If γ later introduces cross-subsystem invariants (e.g. a sentinel event
that depends on procd state already restored), the replay loop must
serialize the kinds. α leaves this as a forward-looking note.

### 6.5 Performance

Worst case (4 MiB WAL full, 65k records): replay sequential read of
virtio-blk + in-memory application · estimated < 500 ms total. Boot
overhead added: < 1 s.

### 6.6 Replay failure handling

- Individual `*_apply` error: log + continue.
- Header magic mismatch: replay aborts, system boots clean (factory
  reset path).
- virtio-blk read error during replay: panic.

---

## 7 · `simreboot` command

### 7.1 Wire-level

New op in the sotShell ↔ root protocol:

```c
#define SOTOS_OP_SIMREBOOT  0x80
```

sotShell issues `seL4_Call(root_ep, SOTOS_OP_SIMREBOOT)`. Root is the
only process guaranteed to survive the cascade · it lives in an EP
sotShell holds via the original bootstrap.

### 7.2 Five-phase cascade

```
sotos> simreboot
[sotshell] requesting simreboot...
[root] simreboot · phase 1/5 · checkpoint WAL
[root] simreboot · phase 2/5 · suspend Path D children
[root] simreboot · phase 3/5 · free seL4 objects
[root] simreboot · phase 4/5 · respawn Path D children
[root] simreboot · phase 5/5 · replay-apply WAL
[root] simreboot complete · uptime continuation
sotos>
```

**Phase 1 · Checkpoint** (root requests sotfs to write a
`WAL_REC_CHECKPOINT` with `shutdown_reason=SIMREBOOT`, fsync the
virtio-blk, return new epoch_seq).

**Phase 2 · Suspend** (root walks its child table in order orch ·
sentinel · sotnet · net-phantom · procd · sotfs, calling
`seL4_TCB_Suspend(child_tcb)` on each. Hold 50 ms for IPC drainage).

**Phase 3 · Free** (per child: `vka_free_object`, free CSpace, free
VSpace. Revoke SHM frame caps · they will be reallocated on respawn).

**Phase 4 · Respawn** (re-run boot Path D Phase 1 + Phase 2 for each
child. Same init sequence as cold boot).

**Phase 5 · Replay-apply** (root sends `*_OP_WAL_REPLAY` to sotfs
first, then in parallel to procd / sentinel / sotnet. 200 ms timeout
each. Then BOOTSTRAP the rest).

### 7.3 What survives / what resets

| State | Survives simreboot |
|---|---|
| sotfs file contents | yes (via WAL replay) |
| `proc_t` slot/tier/functor/pledge | yes (via WAL replay) |
| sentinel historical events | yes (via WAL replay) |
| sotnet phantom redirect table | yes (via WAL replay) |
| epoch_seq counter | yes (incremented) |
| TCBs, CSpaces, frame caps | no · fresh seL4 objects |
| Live sotboxes (client Linux procs) | no · killed during Phase 2 |
| sotShell process | yes · respawned with fresh prompt |
| event ring contents | partial · tail cursors only |

### 7.4 Decision left to γ: slot recycling

After respawn, the old DEAD slot of a Tier-2 sotbox still exists in
SHM with tier=2 and functor_proc=PHANTOM_FORK. If γ-init respawns the
malware, γ decides whether to:
- Reuse the DEAD slot (malware stays Tier-2 post-reboot)
- Allocate a fresh slot at Tier-0 (malware "escapes" detection)

α provides the mechanism. γ provides the policy.

### 7.5 Failure modes

- **Phase 1 fail**: abort, return error to sotShell. No destructive
  action taken.
- **Phase 2 fail**: panic. Inconsistent state is worse than hard fail.
- **Phase 3 fail**: panic.
- **Phase 4 fail**: zombie state · root logs and yields forever.
  Operator must kill QEMU.
- **Phase 5 fail**: boot clean (no restore) · log warning. Demo
  continues without persistence narrative.

### 7.6 Latency budget

- Phase 1: ~50 ms (virtio-blk fsync)
- Phase 2: ~50 ms (suspend + drain)
- Phase 3: ~200 ms (cascade free)
- Phase 4: ~1.5 s (respawn 6 processes · dominated by sotfs WAL header
  read)
- Phase 5: ~500 ms (parallel replays)
- **Total target: ~2.3 s** end-to-end. Acceptable for interactive demo.

---

## 8 · Error model + audit events

### 8.1 New events (added to sotguard ABI)

```c
SOTGUARD_KIND_WAL_FULL_DROP    = 0x70,  /* WAL append fails · not committed */
SOTGUARD_KIND_WAL_TORN_RECORD  = 0x71,  /* replay skip torn CRC */
SOTGUARD_KIND_WAL_REPLAY_DONE  = 0x72,  /* per-subsystem replay completion */
SOTGUARD_KIND_SIMREBOOT_BEGIN  = 0x73,  /* phase 1 start */
SOTGUARD_KIND_SIMREBOOT_END    = 0x74,  /* phase 5 complete */
```

### 8.2 Failure taxonomy

| Source | Failure | Action | Audit |
|---|---|---|---|
| `wal_log_*` | append while WAL full | drop · publish event · continue | WAL_FULL_DROP |
| `wal_log_*` | virtio-blk write error | panic | none (kernel-level) |
| `wal_replay_apply` | record CRC mismatch | skip · continue | WAL_TORN_RECORD |
| `*_wal_replay` | subsystem apply fails | log · continue replay | per subsystem |
| Phase 1-5 cascade | virtio-blk fsync timeout | abort cascade · log · sotShell error | none |
| Phase 4 respawn | sel4utils_spawn_process_v fail | panic | none |

### 8.3 Operator-visible logs

Every phase prints `[root] simreboot · phase N/5 · ...` so the operator
sees progress. Failures print the phase + error code. The audit trail
preserves the full cascade history because the events are emitted to
sotguard which writes them to the (now-just-flushed) WAL.

---

## 9 · Testing strategy

### 9.1 Unit tests (`src/test/sotOs-procd-wal-unit/`)

- `test_wal_record_roundtrip` · write record · read back · CRC match.
- `test_wal_torn_write_detection` · corrupt 1 byte · replay discards.
- `test_wal_wrap_around` · fill past CHECKPOINT · replay starts at
  correct offset.
- `test_procd_replay_idempotent` · apply N records · state matches
  the last record's snapshot (last-write-wins).

### 9.2 Integration smoke checks (`scripts/smoke-procd.sh`)

```bash
"SIMREBOOT·files:simreboot file preserved · /tmp/foo content match"
"SIMREBOOT·procd:simreboot proc_t preserved · slot=1 tier=1"
"SIMREBOOT·sentinel:simreboot ledger preserved · 1+ events"
"SIMREBOOT·phantom:simreboot phantom table preserved"
```

The 4 checks are operator-driven (need inject-script). Boot smoke
verifies that WAL replay runs on cold boot with empty WAL (no crash,
no errors).

### 9.3 Stress test

`smoke_simreboot_stress` · 10 consecutive simreboots · system still
boots and remains consistent.

### 9.4 Operator-driven verification

```bash
just run
# at sotos> :
echo test > /tmp/persist-test
inject-script /agent_deception.py    # promotes sotbox to Tier-2
simreboot
# After respawn:
cat /tmp/persist-test                  # → "test" (WAL replay worked)
sotinfo                                # slot=1 tier=2 (procd replay worked)
sentinel-log | head                    # historical events present
```

---

## 10 · Implementation phasing (Approach A · bottom-up scaffold)

Mirror of the successful procd 15-PR pattern, scoped down to ~7-9 PRs:

| PR | Content | Smoke gate |
|---|---|---|
| 1 | WAL ABI v2 headers · record/payload structs · `_Static_assert` budgets · v2 magic | Headers compile, no usage yet |
| 2 | sotfs writes records in v2 format · CRC computation · reads still understand v1 (graceful) | Existing 33/47 baseline, sotfs writes still persist |
| 3 | WAL writer hooks in procd + per-mutation logging | Procd mutations show in WAL hex dump |
| 4 | WAL writer hooks in sentinel + sotnet | Sentinel events + phantom redirects show in WAL |
| 5 | `sotfs_wal_replay` (HORIZON v2) · file-only replay on boot | Cold boot, write file, kill QEMU, restart, file persists |
| 6 | `procd_wal_replay` + `sentinel_wal_replay` + `sotnet_wal_replay` | proc_t / events / phantom table persist across QEMU restart (kernel-level, not yet simreboot) |
| 7 | `simreboot` sotshell command + Phase 1-5 cascade in root | `simreboot` works end-to-end · all 4 SIMREBOOT smoke checks pass |
| 8 | CHECKPOINT writer · log truncation · stress test | 10 consecutive simreboots clean |
| 9 | Audit-trail events (WAL_FULL_DROP, SIMREBOOT_BEGIN/END) + perf baseline doc + tag `v0.26.0-persistence-substrate` | Tag pushed · HORIZON updated |

Each PR closes with: smoke ≥ 33/47, demo regression intact (`inject-script /agent_deception.py` 6 stages still pass), conventional commit + Co-Authored-By trailer.

---

## 11 · Open questions / future specs

### Follow-ups owned by Stage 7 (β, γ)

- **β · Init + Cron Scheduler**: `sotinit` ELF, unit file format, cron
  tick driver. Builds on α's persistence.
- **γ · Fake-Persistence Functor + Stage 7 Demo**: `F_persistence`
  functor for `/etc/cron.d/*` and similar paths · sentinel rules
  around persistence install · the Stage 7 demo narrative itself.
  Builds on α + β.

### Other deferred items

- **Cross-kind replay ordering** · α applies records per subsystem
  independently. If γ adds an invariant that needs cross-subsystem
  ordering (e.g. "sentinel event must reference an already-restored
  procd slot"), revisit.
- **WAL compaction beyond CHECKPOINT** · if sustained mutation rate
  fills the WAL faster than the demo expects.
- **True kernel restart** · graceful QEMU shutdown + restore. α leaves
  the substrate ready for this · just need a sotShell command that
  exits cleanly.
- **Crash recovery beyond CRC** · today α handles torn writes but not
  partial-cascade simreboot failures (a panic mid-Phase-3 leaves the
  WAL with a half-checkpoint).

---

## 12 · References

- `docs/superpowers/specs/2026-05-26-procd-process-server-design.md` ·
  procd spec · provides proc_t / functor / SHM seqlock foundations
  that α persists.
- `docs/HORIZON.md` · "sotFS persistence v2 (WAL replay)" line · α
  absorbs that work item.
- `include/sotfs/wal.h` · existing v1 WAL header · α extends.
- `include/sotfs/layout.h` · pins WAL region offset in sotfs.img · α
  reuses.
- `src/sotfs/wal.c` · existing writer · α extends.
- `src/sotfs/storage_virtio_blk.c` · the underlying virtio-blk
  driver · used by α unchanged.

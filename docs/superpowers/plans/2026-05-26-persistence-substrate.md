# Persistence Substrate (Stage 7 · α) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend sotfs WAL into a system-wide journal of all mutations · persist procd / sentinel / sotnet state alongside file contents · land HORIZON v2 (replay-applies) · ship userspace-only `simreboot` cycle.

**Architecture:** WAL v2 in `sotfs.img` 28..32 MiB region. 4 new record kinds (procd_mut, sentinel_ev, sotnet_phantom, checkpoint) extending existing FS_* kinds. Per-mutation synchronous logging from procd / sentinel / sotnet / sotfs writers. `wal_replay_apply` cascade on boot replays per-subsystem state. `simreboot` sotShell command + 5-phase root cascade (checkpoint → suspend → free → respawn → replay).

**Tech Stack:** C11, seL4 + sel4utils, libsel4, muslc, vka, virtio-blk, CMake + Ninja, just. QEMU smoke harness for verification.

**Spec:** `docs/superpowers/specs/2026-05-26-persistence-substrate-design.md` (commit `e91da58`).

---

## Risks

1. **PR 5 (sotfs_wal_replay HORIZON v2)** is the highest-risk PR · changes boot semantics for file persistence. If replay applies wrong, file contents diverge from expected. Mitigation: cold-boot smoke verifies `[sotfs] WAL replay · N records applied` AND file content matches the value written pre-shutdown.

2. **PR 7 (simreboot cascade)** is the second-highest risk · gets Path D teardown/respawn wrong = sistema queda zombie. Mitigation: each phase has an abort-on-error policy with explicit error logging; the 5 failure modes from spec §7.5 are enumerated as exit branches.

3. **WAL synchronous virtio-blk writes** add ~50-100 μs per mutation. Sustained rate > 500/sec would degrade demo. Mitigation: PR 3-4 measure the rate during `agent_deception.py` run; flag if exceeds 200/sec. If exceeded, consider batching as a follow-up.

4. **v0.25.1-fproc is the baseline.** No procd / sentinel / sotnet ABI changes allowed. α only ADDS WAL hooks alongside existing mutations · no field reordering, no struct size changes.

---

## File Structure

### New files

| Path | Responsibility | Approx LOC |
|---|---|---|
| `src/sotfs/wal_replay.c` | Top-level `wal_replay_apply()` dispatcher + per-subsystem fanout | 200 |
| `src/sotfs/crc64.c` + `include/sotfs/crc64.h` | CRC-64 ECMA implementation for torn-write detection | 80 |
| `src/procd/wal_replay.c` | `procd_wal_replay()` · reads PROCD_MUT records, applies under seqlock | 130 |
| `src/sentinel/wal_replay.c` | `sentinel_wal_replay()` · re-populates historical events buffer | 100 |
| `src/lucas/sotnet_wal_replay.c` | `sotnet_wal_replay()` · re-populates phantom redirect table | 110 |
| `src/sotshell/cmd_simreboot.c` | `simreboot` sotshell command · IPC to root | 80 |
| `src/root/simreboot.c` | 5-phase cascade in root | 320 |
| `src/test/sotOs-wal-unit/` | Unit tests · CRC roundtrip, torn write, wrap, idempotent replay | 300 |
| `docs/bench/wal-v2-baseline.md` | Performance baselines (committed in PR 9) | 60 |

### Modified files

| Path | Change |
|---|---|
| `include/sotfs/wal.h` | Bump `SOTFS_WAL_VERSION` to 2. Add 4 new kinds to `sotfs_wal_kind_t`. Add 4 new payload structs. Add 4 new writer prototypes. Add 4 new replay-applies prototypes. Add `_Static_assert` budgets. |
| `src/sotfs/wal.c` | New header (CRC field) on every record. Existing `sotfs_wal_replay()` becomes the file-only handler called by the top-level dispatcher. |
| `src/procd/handlers_lifecycle.c` | ~14 call sites of `procd_seqlock_end()` get a paired `wal_log_procd_mut()` call. Use helper macro to dedupe. |
| `src/sotguard/event_bus.c` | `sotguard_emit()` gains `wal_log_sentinel_ev()` mirror call. |
| `src/lucas/handlers_net.c` | `phantom_record_redirect` chain gains `wal_log_sotnet_phantom()` call. |
| `src/root/main.c` | Boot sequence sends `*_OP_WAL_REPLAY` IPCs after each Path D Phase 2 child is alive. |
| `src/sotfs/CMakeLists.txt` | Add `wal_replay.c`, `crc64.c`. |
| `src/procd/CMakeLists.txt` | Add `wal_replay.c`. |
| `src/sentinel/CMakeLists.txt` | Add `wal_replay.c`. |
| `src/lucas/CMakeLists.txt` | Add `sotnet_wal_replay.c`. |
| `src/sotshell/CMakeLists.txt` | Add `cmd_simreboot.c`. |
| `src/root/CMakeLists.txt` | Add `simreboot.c`. |
| `include/orch/proto.h` | Add `SOTOS_OP_SIMREBOOT = 0x80` to root's listen-EP protocol. |
| `include/sotguard/event.h` | Add 5 new event kinds (WAL_FULL_DROP, WAL_TORN_RECORD, WAL_REPLAY_DONE, SIMREBOOT_BEGIN, SIMREBOOT_END). |
| `scripts/smoke-procd.sh` | Add SIMREBOOT·* checks (4 patterns operator-driven). |
| `docs/HORIZON.md` | Move "sotFS persistence v2" from deferred to "done · v0.26.0-persistence-substrate". |

---

## Conventions for every task

- **Branches:** Stack PRs as we did for procd. PR 1 from main, PR N from PR (N-1)'s branch. Cumulative cherry-pick rebase at the end (mandatory · see procd lessons).
- **Build:** `just build` · idempotent.
- **Smoke gate:** `just smoke` (33/47 baseline) + `bash scripts/smoke-procd.sh` (must not regress).
- **Demo regression gate:** `agent_deception.py` reaches all 6 stages.
- **C11:** No malloc in sotOs code. Bounded arrays.
- **Commits:** Conventional commits with `Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>` trailer.
- **Naming:** existing `sotfs_wal_log_*` prefix preserved · new functions follow the same convention (`sotfs_wal_log_procd_mut`, NOT `wal_log_procd_mut`).

---

## Task 1 · WAL ABI v2 headers (PR 1)

**Outcome:** `include/sotfs/wal.h` declares the v2 ABI. New record kinds, payload structs, writer prototypes, and `_Static_assert` budgets compile clean. No usage yet · subsequent PRs consume.

**Files:**
- Modify: `include/sotfs/wal.h`
- Create: `include/sotfs/crc64.h`

- [ ] **Step 1.1 · Bump WAL version + add CRC header field**

  In `include/sotfs/wal.h`, change the existing version constant to 2 and add a CRC field to the record header. Add a v1-compat note. Read existing `sotfs_wal_record_t` first; the v2 wrapper adds a new outer header struct (avoid mutating the existing payload):

  ```c
  #define SOTFS_WAL_VERSION 2u  /* was 1 · α adds non-fs kinds */

  /* v2 outer header · prepended to every record on disk.
   * Existing v1 records had no CRC and no separate header · v2 wraps the
   * old layout for FS records and uses new payload structs for non-FS kinds.
   */
  typedef struct {
      uint64_t seq;
      uint32_t kind;     /* sotfs_wal_kind_t */
      uint32_t len;      /* total bytes incl. this header */
      uint64_t crc64;    /* of payload bytes only */
  } sotfs_wal_v2_header_t;

  _Static_assert(sizeof(sotfs_wal_v2_header_t) == 24,
                 "wal v2 header must be 24 B");
  ```

- [ ] **Step 1.2 · Extend `sotfs_wal_kind_t` enum**

  Append after the existing FS kinds (keep their values stable for v1 compat):

  ```c
  /* existing FS kinds keep values 0x01..0x07 */

  /* α · v2 non-FS kinds */
  SOTFS_WAL_KIND_PROCD_MUT      = 0x10,
  SOTFS_WAL_KIND_SENTINEL_EV    = 0x20,
  SOTFS_WAL_KIND_SOTNET_PHANTOM = 0x30,
  SOTFS_WAL_KIND_CHECKPOINT     = 0xF0,
  ```

- [ ] **Step 1.3 · Add the 4 payload structs**

  Right after the existing `sotfs_wal_record_t` declaration:

  ```c
  /* α · non-FS payloads.  Each goes inside a v2 record body following
   * the sotfs_wal_v2_header_t.  Total record bytes on disk =
   * sizeof(header) + sizeof(payload). */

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
  } sotfs_wal_payload_procd_mut_t;

  typedef struct {
      uint64_t timestamp;
      uint32_t pid;
      uint16_t kind;
      uint16_t _pad;
      uint32_t arg0;
      uint32_t arg1;
  } sotfs_wal_payload_sentinel_ev_t;

  typedef struct {
      uint32_t src_slot;
      uint32_t dst_ip_be;
      uint16_t dst_port_be;
      uint16_t _pad;
      uint32_t bytes_redirected;
  } sotfs_wal_payload_sotnet_phantom_t;

  typedef struct {
      uint64_t epoch_seq;
      uint32_t simreboot_count;
      uint32_t shutdown_reason;
      uint64_t total_records;
  } sotfs_wal_payload_checkpoint_t;

  _Static_assert(sizeof(sotfs_wal_payload_procd_mut_t)      == 32, "procd_mut");
  _Static_assert(sizeof(sotfs_wal_payload_sentinel_ev_t)    == 16, "sentinel_ev");
  _Static_assert(sizeof(sotfs_wal_payload_sotnet_phantom_t) == 16, "sotnet_phantom");
  _Static_assert(sizeof(sotfs_wal_payload_checkpoint_t)     == 24, "checkpoint");
  ```

- [ ] **Step 1.4 · Add writer prototypes**

  ```c
  /* α · per-subsystem writers.  Each computes the v2 header + CRC, writes
   * to virtio-blk synchronously, returns 0 on commit, -1 on full / IO. */
  int sotfs_wal_log_procd_mut    (const sotfs_wal_payload_procd_mut_t    *p);
  int sotfs_wal_log_sentinel_ev  (const sotfs_wal_payload_sentinel_ev_t  *p);
  int sotfs_wal_log_sotnet_phantom(const sotfs_wal_payload_sotnet_phantom_t *p);
  int sotfs_wal_log_checkpoint   (const sotfs_wal_payload_checkpoint_t   *p);
  ```

- [ ] **Step 1.5 · Create `include/sotfs/crc64.h`**

  ```c
  /* sotfs · CRC-64 ECMA implementation for WAL record integrity. */
  #ifndef SOTFS_CRC64_H
  #define SOTFS_CRC64_H

  #include <stdint.h>
  #include <stddef.h>

  uint64_t sotfs_crc64(const void *buf, size_t len);

  #endif
  ```

- [ ] **Step 1.6 · Build**

  ```bash
  just build 2>&1 | tail -5
  ```

  Expected: clean. `_Static_assert` budgets hold. No consumers yet so no semantic change.

- [ ] **Step 1.7 · Smoke baseline preserved**

  ```bash
  just smoke 2>&1 | tail -3
  ```

  Expected: 33/47 unchanged.

- [ ] **Step 1.8 · Commit + push + PR**

  ```bash
  git checkout -b persistence/pr-1-wal-abi-v2
  git add include/sotfs/wal.h include/sotfs/crc64.h
  git commit -m "$(cat <<'EOF'
  feat(sotfs): PR 1 · WAL ABI v2 headers (record kinds, payloads, CRC)

  Bumps SOTFS_WAL_VERSION to 2. Declares 4 new record kinds
  (PROCD_MUT, SENTINEL_EV, SOTNET_PHANTOM, CHECKPOINT) extending the
  existing FS_* kinds. New v2 header (24 B) prepended to every
  record carries seq + kind + len + crc64 for torn-write detection.

  Per-subsystem writer prototypes declared but not yet implemented:
  - sotfs_wal_log_procd_mut
  - sotfs_wal_log_sentinel_ev
  - sotfs_wal_log_sotnet_phantom
  - sotfs_wal_log_checkpoint

  _Static_assert budgets pin payload sizes (32 / 16 / 16 / 24 bytes).

  Spec §4.

  Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
  EOF
  )"
  git push -u origin HEAD
  gh pr create --base main --title "feat(sotfs): PR 1 · WAL ABI v2 headers"
  ```

---

## Task 2 · CRC64 + v2 record framing (PR 2)

**Outcome:** sotfs writes records in v2 format on disk · header (24 B) + payload. CRC-64 computed on every write. Reads still understand v1 records (graceful migration). Existing 7 file writers (`sotfs_wal_log_create_file`, etc.) wrap their payloads in the new header. Existing smoke must remain green.

**Files:**
- Create: `src/sotfs/crc64.c`
- Modify: `src/sotfs/wal.c`
- Modify: `src/sotfs/CMakeLists.txt`

- [ ] **Step 2.1 · Implement CRC-64 ECMA**

  Create `src/sotfs/crc64.c`:

  ```c
  /* sotfs · CRC-64 ECMA · table-based, branchless inner loop. */
  #include <sotfs/crc64.h>

  static uint64_t crc64_table[256];
  static int crc64_table_initialized = 0;

  static void init_table(void) {
      const uint64_t poly = 0xC96C5795D7870F42ull; /* ECMA-182 reversed */
      for (int i = 0; i < 256; i++) {
          uint64_t c = (uint64_t)i;
          for (int j = 0; j < 8; j++) {
              c = (c & 1) ? ((c >> 1) ^ poly) : (c >> 1);
          }
          crc64_table[i] = c;
      }
      crc64_table_initialized = 1;
  }

  uint64_t sotfs_crc64(const void *buf, size_t len) {
      if (!crc64_table_initialized) init_table();
      const uint8_t *p = (const uint8_t *)buf;
      uint64_t crc = 0xFFFFFFFFFFFFFFFFull;
      for (size_t i = 0; i < len; i++) {
          crc = crc64_table[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
      }
      return ~crc;
  }
  ```

- [ ] **Step 2.2 · Add `crc64.c` to CMake**

  In `src/sotfs/CMakeLists.txt`, append `crc64.c` to the existing source list (find the existing `set(SOTFS_SOURCES ...)` block and add the line).

- [ ] **Step 2.3 · Update `sotfs_wal_append` to write v2 header**

  Read existing `src/sotfs/wal.c::sotfs_wal_append` (line 40 area). Wrap the existing record payload write in a v2 header emission. Sketch:

  ```c
  int sotfs_wal_append(const sotfs_wal_record_t *rec) {
      /* α v2 · prepend header with CRC of payload bytes. */
      sotfs_wal_v2_header_t hdr = {
          .seq   = __atomic_fetch_add(&g_wal_seq, 1, __ATOMIC_ACQ_REL),
          .kind  = rec->kind,
          .len   = sizeof(hdr) + sizeof(*rec),
          .crc64 = sotfs_crc64(rec, sizeof(*rec)),
      };
      int rc = storage_write_at(g_wal_cursor, &hdr, sizeof(hdr));
      if (rc < 0) return rc;
      rc = storage_write_at(g_wal_cursor + sizeof(hdr), rec, sizeof(*rec));
      if (rc < 0) return rc;
      g_wal_cursor += hdr.len;
      return 0;
  }
  ```

  Add `static uint64_t g_wal_seq = 1;` to the file (replaces ad-hoc tx_id reliance).

- [ ] **Step 2.4 · Update `sotfs_wal_replay` to skip v2 header**

  Read existing `sotfs_wal_replay` (line 86 area). The scan loop reads one record at a time; v2 changes the stride. Sketch:

  ```c
  int sotfs_wal_replay(sotfs_graph_t *g) {
      uint64_t off = 0;
      const uint64_t cap = SOTFS_WAL_BYTES;
      while (off + sizeof(sotfs_wal_v2_header_t) <= cap) {
          sotfs_wal_v2_header_t hdr;
          int rc = storage_read_at(off, &hdr, sizeof(hdr));
          if (rc < 0 || hdr.seq == 0 || hdr.len < sizeof(hdr)) break;

          /* sanity · don't read past WAL end */
          if (off + hdr.len > cap) break;

          sotfs_wal_record_t rec;
          if (hdr.len - sizeof(hdr) == sizeof(rec)) {
              storage_read_at(off + sizeof(hdr), &rec, sizeof(rec));
              if (sotfs_crc64(&rec, sizeof(rec)) == hdr.crc64) {
                  apply_record(g, &rec);  /* existing helper */
              }
              /* CRC mismatch · skip (torn write) */
          }
          /* α · non-FS kinds (>= 0x10) are dispatched in PR 5 to other
           * subsystems. PR 2 only handles FS kinds. */

          off += hdr.len;
      }
      return 0;
  }
  ```

- [ ] **Step 2.5 · Build + smoke**

  ```bash
  just build 2>&1 | tail -5
  just smoke 2>&1 | tail -3
  ```

  Expected: 33/47 baseline preserved. sotfs writes still persist correctly across cold-boot. Verify via:

  ```bash
  bash scripts/smoke-procd.sh   # existing checks still green
  ```

- [ ] **Step 2.6 · Cold-boot verification**

  Manual smoke: boot via `just run`, write a test file, kill QEMU, restart, verify the file exists. This is the v1→v2 graceful behavior · since we re-formatted the WAL on first boot (via the existing `sotfs_wal_init` which zeroes the region), there are no v1 records to migrate from.

- [ ] **Step 2.7 · Commit + PR**

  ```bash
  git checkout -b persistence/pr-2-crc64-v2-framing
  git add src/sotfs/crc64.c src/sotfs/wal.c src/sotfs/CMakeLists.txt
  git commit -m "feat(sotfs): PR 2 · CRC64 + v2 record framing ..." 
  git push -u origin HEAD
  gh pr create --base persistence/pr-1-wal-abi-v2 --title "feat(sotfs): PR 2 · CRC64 + v2 framing"
  ```


---

## Task 3 · procd WAL writer hook (PR 3)

**Outcome:** Every `procd_seqlock_end()` call publishes a `sotfs_wal_log_procd_mut` record. WAL grows during procd activity (smoke check confirms records present). No replay yet · just write-side.

**Files:**
- Modify: `src/sotfs/wal.c` (implement `sotfs_wal_log_procd_mut`)
- Modify: `src/procd/handlers_lifecycle.c` (~14 sites)
- Create: `src/procd/wal_log_helper.h` (the `PROCD_SEQLOCK_END_LOGGED` macro)

- [ ] **Step 3.1 · Implement `sotfs_wal_log_procd_mut` in `src/sotfs/wal.c`**

  ```c
  int sotfs_wal_log_procd_mut(const sotfs_wal_payload_procd_mut_t *p) {
      sotfs_wal_v2_header_t hdr = {
          .seq   = __atomic_fetch_add(&g_wal_seq, 1, __ATOMIC_ACQ_REL),
          .kind  = SOTFS_WAL_KIND_PROCD_MUT,
          .len   = sizeof(hdr) + sizeof(*p),
          .crc64 = sotfs_crc64(p, sizeof(*p)),
      };
      int rc = storage_write_at(g_wal_cursor, &hdr, sizeof(hdr));
      if (rc < 0) return rc;
      rc = storage_write_at(g_wal_cursor + sizeof(hdr), p, sizeof(*p));
      if (rc < 0) return rc;
      g_wal_cursor += hdr.len;
      return 0;
  }
  ```

  Same shape works for the other 3 writers · land them all in this PR for symmetry (sentinel_ev, sotnet_phantom, checkpoint).

- [ ] **Step 3.2 · Create `include/procd/wal_log_helper.h`**

  ```c
  /* sotOs · procd · WAL writer macro · dedupes the seqlock-then-log pattern. */
  #ifndef PROCD_WAL_LOG_HELPER_H
  #define PROCD_WAL_LOG_HELPER_H

  #include <procd/proc.h>
  #include <sotfs/wal.h>

  extern int g_wal_attached;  /* set by procd init after wal_attach() */

  static inline void procd_wal_log_p(const proc_t *p) {
      if (!g_wal_attached) return;
      sotfs_wal_payload_procd_mut_t rec = {
          .slot = p->slot,
          .fake_pid = p->fake_pid,
          .ppid = p->ppid,
          .pgid = p->pgid,
          .sid = p->sid,
          .tier = (uint16_t)p->tier,
          .functor_fs = p->functor_fs,
          .functor_net = p->functor_net,
          .functor_proc = p->functor_proc,
          .state = (uint8_t)p->state,
          .pledge_mask = p->pledge_mask,
      };
      (void)sotfs_wal_log_procd_mut(&rec);
  }

  #define PROCD_SEQLOCK_END_LOGGED(p) \
      do { procd_seqlock_end(p); procd_wal_log_p(p); } while (0)

  #endif
  ```

- [ ] **Step 3.3 · Replace all `procd_seqlock_end(p);` with `PROCD_SEQLOCK_END_LOGGED(p);`**

  Find sites:
  ```bash
  grep -n "procd_seqlock_end" /home/lkz/sotOs/src/procd/handlers_lifecycle.c
  ```
  Expected ~14 matches. For each, replace the call with the macro. Add `#include <procd/wal_log_helper.h>` at the top of `handlers_lifecycle.c`.

- [ ] **Step 3.4 · Add `g_wal_attached` to procd init**

  In `src/procd/main.c`, declare:
  ```c
  int g_wal_attached = 0;  /* set to 1 once we've verified the WAL writer EP works */
  ```

  After `procd_shm_init()` succeeds, mark `g_wal_attached = 1`. (For PR 3 the WAL EP path isn't yet a separate IPC · we directly call `sotfs_wal_log_*` which writes to the same virtio-blk region procd already has via sotfs's linkage. PR 4 generalizes.)

- [ ] **Step 3.5 · Build + smoke + WAL inspection**

  ```bash
  just build 2>&1 | tail -5
  just smoke 2>&1 | tail -3
  ```

  Manual smoke: boot, watch procd announce sotbox spawns; the WAL hex dump should show records with `kind=0x10` (PROCD_MUT).

- [ ] **Step 3.6 · Commit + PR**

  ```bash
  git checkout -b persistence/pr-3-procd-writer
  git add src/sotfs/wal.c include/procd/wal_log_helper.h src/procd/handlers_lifecycle.c src/procd/main.c
  git commit -m "feat(procd): PR 3 · WAL writer hook · log every proc_t mutation ..."
  git push -u origin HEAD
  gh pr create --base persistence/pr-2-crc64-v2-framing --title "feat(procd): PR 3 · WAL writer hook"
  ```

---

## Task 4 · sentinel + sotnet writer hooks (PR 4)

**Outcome:** `sotguard_emit()` mirrors every event to WAL. `phantom_record_redirect` chain mirrors every entry to WAL. Both subsystems contribute to the journal.

**Files:**
- Modify: `src/sotguard/event_bus.c::sotguard_emit`
- Modify: `src/lucas/handlers_net.c::phantom_record_redirect` callers
- Modify: `src/lucas/CMakeLists.txt` (link to sotfs-wal symbols)

- [ ] **Step 4.1 · Add WAL hook to `sotguard_emit`**

  In `src/sotguard/event_bus.c`, find the existing `sotguard_emit` function. After the ring publish, add:

  ```c
  /* α · mirror to WAL for cross-reboot persistence. */
  if (g_wal_attached) {
      sotfs_wal_payload_sentinel_ev_t rec = {
          .timestamp = e->timestamp,  /* or sotos_tsc_now() if e has no ts */
          .pid       = e->pid,
          .kind      = e->kind,
          .arg0      = e->arg0,
          .arg1      = e->arg1,
      };
      (void)sotfs_wal_log_sentinel_ev(&rec);
  }
  ```

  Add `#include <sotfs/wal.h>` and the extern for `g_wal_attached`.

- [ ] **Step 4.2 · Add WAL hook to phantom redirect**

  In `src/lucas/handlers_net.c`, find `phantom_record_redirect`. Existing call sites already log the redirect to operator. Mirror to WAL:

  ```c
  /* After the existing phantom_record_redirect(...) call: */
  if (g_wal_attached) {
      sotfs_wal_payload_sotnet_phantom_t rec = {
          .src_slot         = st->procd_slot,
          .dst_ip_be        = dst_ip_be,
          .dst_port_be      = dst_port_be,
          .bytes_redirected = (uint32_t)len,
      };
      (void)sotfs_wal_log_sotnet_phantom(&rec);
  }
  ```

- [ ] **Step 4.3 · `g_wal_attached` synchronization in subsystems**

  For sentinel and sotnet (= lucas), each subsystem needs its own `g_wal_attached = 1` set after the bootstrap message confirms sotfs is alive. Read existing bootstrap message handlers · in orch's BOOTSTRAP receiver (since lucas inherits from orch), set the flag after BOOTSTRAP processes successfully.

- [ ] **Step 4.4 · Build + smoke**

  ```bash
  just build 2>&1 | tail -5
  just smoke 2>&1 | tail -3
  bash scripts/smoke-procd.sh
  ```

  Expected: 33/47 baseline + all procd-smoke checks pass.

- [ ] **Step 4.5 · WAL throughput measurement**

  Run `inject-script /agent_deception.py` and observe WAL growth rate via hex dump of region. Expected: < 200 records/sec sustained. If exceeds, flag for PR 8 (CHECKPOINT throttling).

- [ ] **Step 4.6 · Commit + PR**

  ```bash
  git checkout -b persistence/pr-4-sentinel-sotnet-writers
  git add src/sotguard/event_bus.c src/lucas/handlers_net.c src/lucas/CMakeLists.txt
  git commit -m "feat(sotguard,lucas): PR 4 · WAL writer hooks for sentinel + sotnet ..."
  git push -u origin HEAD
  gh pr create --base persistence/pr-3-procd-writer
  ```


---

## Task 5 · `sotfs_wal_replay` HORIZON v2 (PR 5) · HIGH-RISK

> **⚠️ HIGHEST-RISK PR.** Changes boot semantics for file persistence. If replay applies wrong, file contents diverge from expected · breaks every demo + smoke that depends on files persisting.

**Outcome:** sotfs's existing `sotfs_wal_replay` becomes the **file-only** handler called by a new top-level dispatcher `wal_replay_apply()`. Cold boot scans WAL, finds committed FS records, applies them to the inode table. File written before kernel restart survives restart.

**Files:**
- Create: `src/sotfs/wal_replay.c` (top-level dispatcher)
- Modify: `src/sotfs/wal.c` (existing `sotfs_wal_replay` becomes FS-only sub-handler)
- Modify: `src/sotfs/main.c` (call `sotfs_wal_replay_files` from boot)

- [ ] **Step 5.1 · Create top-level dispatcher**

  Create `src/sotfs/wal_replay.c`:

  ```c
  /* sotOs · sotfs · WAL replay dispatcher · scans v2 records, dispatches
   * by kind to per-subsystem handlers. Only sotfs's own FS kinds are
   * applied here · non-FS kinds (PROCD_MUT, SENTINEL_EV, SOTNET_PHANTOM)
   * are surfaced via the per-subsystem replay IPCs (PR 6). */
  #include <string.h>
  #include <stdio.h>
  #include <sotfs/wal.h>
  #include <sotfs/crc64.h>
  #include <sotfs/storage_virtio_blk.h>

  extern uint64_t g_wal_cursor;
  extern uint64_t g_wal_seq;

  /* Per-kind sub-handlers · only files need apply logic in PR 5. */
  extern int sotfs_wal_replay_files(sotfs_graph_t *g);

  int sotfs_wal_replay_apply(sotfs_graph_t *g) {
      int rc = sotfs_wal_replay_files(g);
      printf("[sotfs] WAL replay · files: rc=%d\n", rc);
      return rc;
  }
  ```

- [ ] **Step 5.2 · Rename existing `sotfs_wal_replay` → `sotfs_wal_replay_files`**

  In `src/sotfs/wal.c`, the current `sotfs_wal_replay` function becomes the file-only sub-handler. It already had the right shape (scans + applies FS_* kinds); now it just runs on the v2 record framing introduced in PR 2.

  Verify it skips non-FS kinds:
  ```c
  if (hdr.kind >= 0x10) {
      /* Non-FS kind · skip in this handler. PR 6 adds per-subsystem
       * replay IPCs that handle these. */
      off += hdr.len;
      continue;
  }
  ```

- [ ] **Step 5.3 · Wire replay into sotfs boot**

  In `src/sotfs/main.c`, find the boot init sequence. After `sotfs_init_graph()` (or whatever populates the in-memory inode tree), call:

  ```c
  int n = sotfs_wal_replay_apply(&g_graph);
  printf("[sotfs] WAL replay complete · %d records applied\n", n);
  ```

  The cursor (g_wal_cursor) advances naturally as replay scans · subsequent writes append after the last record.

- [ ] **Step 5.4 · Cold-boot smoke gate**

  This PR introduces a new smoke check that requires kernel restart. Manual procedure:

  ```bash
  just build && just run
  # at sotos>:
  echo "persistence_marker_42" > /tmp/replay-test.txt
  cat /tmp/replay-test.txt          # → persistence_marker_42
  quit
  # ----- kernel exits -----
  just run                          # cold-restart
  # at sotos>:
  cat /tmp/replay-test.txt          # MUST print persistence_marker_42
  ```

  If it doesn't, STOP and report BLOCKED with diagnostics.

- [ ] **Step 5.5 · Smoke checks added**

  In `scripts/smoke-procd.sh`:

  ```bash
  "REPLAY·files-applied:\\[sotfs\\] WAL replay · files: rc="
  "REPLAY·complete:\\[sotfs\\] WAL replay complete · "
  ```

- [ ] **Step 5.6 · Boot smoke**

  ```bash
  just smoke 2>&1 | tail -3                # 33/47 baseline
  bash scripts/smoke-procd.sh              # +2 new checks pass
  ```

- [ ] **Step 5.7 · Commit + PR**

  ```bash
  git checkout -b persistence/pr-5-fs-replay-applies
  git add src/sotfs/wal_replay.c src/sotfs/wal.c src/sotfs/main.c src/sotfs/CMakeLists.txt scripts/smoke-procd.sh
  git commit -m "$(cat <<'EOF'
  feat(sotfs): PR 5 · WAL replay-applies for files (HORIZON v2)

  The deferred HORIZON v2 line item finally lands. sotfs_wal_replay
  was a scan-only function that printed counts; now it APPLIES every
  committed FS_WRITE / FS_CREATE / FS_UNLINK record to the in-memory
  inode tree at boot. File contents written before kernel shutdown
  survive a cold restart.

  - Top-level sotfs_wal_replay_apply() dispatcher in new wal_replay.c
  - Existing sotfs_wal_replay renamed sotfs_wal_replay_files (file-only)
  - Non-FS kinds (≥0x10) skipped here · PR 6 routes them to procd /
    sentinel / sotnet replays
  - CRC64 mismatches are silently discarded as torn writes

  Manual cold-boot verification: write file → kill QEMU → restart →
  file contents preserved. Mandatory regression gate before merge.

  Spec §6.2.

  Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
  EOF
  )"
  git push -u origin HEAD
  gh pr create --base persistence/pr-4-sentinel-sotnet-writers --title "feat(sotfs): PR 5 · WAL replay-applies for files · HORIZON v2"
  ```

---

## Task 6 · Per-subsystem replay-applies (PR 6)

**Outcome:** procd / sentinel / sotnet expose `*_OP_WAL_REPLAY` IPCs that walk the WAL for their own record kinds and apply them. Root sequences the boot IPCs. proc_t / events / phantom table survive across kernel restart.

**Files:**
- Create: `src/procd/wal_replay.c`
- Create: `src/sentinel/wal_replay.c`
- Create: `src/lucas/sotnet_wal_replay.c`
- Modify: `src/procd/main.c`, `src/sentinel/main.c`, `src/orch/main.c` (dispatcher hooks)
- Modify: `src/root/main.c` (sequence WAL_REPLAY IPCs post-Phase-2)
- Modify: `include/orch/proto.h` (add `PROCD_OP_WAL_REPLAY = 0x42`, `SENTINEL_OP_WAL_REPLAY = 0x90`, `SOTNET_OP_WAL_REPLAY = 0x91`)

- [ ] **Step 6.1 · `procd_wal_replay()`**

  Create `src/procd/wal_replay.c`:

  ```c
  /* sotOs · procd · WAL replay-applies PROCD_MUT records to proc_t table. */
  #include <stdio.h>
  #include <string.h>
  #include <procd/proc.h>
  #include <procd/shm.h>
  #include <sotfs/wal.h>
  #include <sotfs/crc64.h>
  #include <sotfs/storage_virtio_blk.h>

  extern proc_t *procd_table_get(uint32_t slot);
  extern uint64_t g_wal_cursor;  /* shared via sotfs lib */

  int procd_wal_replay(void) {
      uint64_t off = 0;
      const uint64_t cap = SOTFS_WAL_BYTES;
      uint32_t applied = 0;
      while (off + sizeof(sotfs_wal_v2_header_t) <= cap) {
          sotfs_wal_v2_header_t hdr;
          int rc = storage_read_at(off, &hdr, sizeof(hdr));
          if (rc < 0 || hdr.seq == 0 || hdr.len < sizeof(hdr)) break;
          if (off + hdr.len > cap) break;
          if (hdr.kind != SOTFS_WAL_KIND_PROCD_MUT) { off += hdr.len; continue; }

          sotfs_wal_payload_procd_mut_t p;
          storage_read_at(off + sizeof(hdr), &p, sizeof(p));
          if (sotfs_crc64(&p, sizeof(p)) != hdr.crc64) { off += hdr.len; continue; }

          proc_t *slot = procd_table_get(p.slot);
          if (slot) {
              procd_seqlock_begin(slot);
              slot->fake_pid     = p.fake_pid;
              slot->ppid         = p.ppid;
              slot->pgid         = p.pgid;
              slot->sid          = p.sid;
              slot->tier         = (proc_tier_t)p.tier;
              slot->functor_fs   = p.functor_fs;
              slot->functor_net  = p.functor_net;
              slot->functor_proc = p.functor_proc;
              slot->state        = (proc_state_t)p.state;
              slot->pledge_mask  = p.pledge_mask;
              procd_seqlock_end(slot);
              applied++;
          }
          off += hdr.len;
      }
      printf("[procd] WAL replay · %u records applied\n", applied);
      return (int)applied;
  }
  ```

- [ ] **Step 6.2 · Wire `PROCD_OP_WAL_REPLAY` into dispatcher**

  In `src/procd/main.c`, add a case to the switch in the IPC dispatcher loop:

  ```c
  case PROCD_OP_WAL_REPLAY: {
      extern int procd_wal_replay(void);
      int rc = procd_wal_replay();
      reply.result = rc;
      break;
  }
  ```

- [ ] **Step 6.3 · `sentinel_wal_replay()` and `sotnet_wal_replay()`**

  Same pattern. Create the files. For sentinel, push records into a "historical_events" buffer that `sentinel-log` displays alongside live events. For sotnet, push records into the phantom redirect table.

- [ ] **Step 6.4 · Root sequences boot IPCs**

  In `src/root/main.c`, after Phase 2 of each subsystem's Path D spawn (when the EP is reachable), call:

  ```c
  /* α · ask each subsystem to apply its WAL records. */
  send_op(procd_ep,    PROCD_OP_WAL_REPLAY);
  send_op(sentinel_ep, SENTINEL_OP_WAL_REPLAY);
  send_op(sotnet_ep,   SOTNET_OP_WAL_REPLAY);
  ```

  Hold ~200 ms after each call for the subsystem to finish.

- [ ] **Step 6.5 · Cold-boot verification (manual)**

  ```bash
  just run
  # sotos>: inject-script /agent_deception.py    # promotes sotbox to Tier 2
  # sotos>: sotinfo                              # slot=1 tier=2
  # sotos>: quit
  # ---- kernel exits ----
  just run
  # sotos>: sotinfo                              # MUST still show slot=1 tier=2
  ```

- [ ] **Step 6.6 · Smoke checks**

  ```bash
  "REPLAY·procd:\\[procd\\] WAL replay · [0-9]+ records applied"
  "REPLAY·sentinel:\\[sentinel\\] WAL replay · [0-9]+ events restored"
  "REPLAY·sotnet:\\[sotnet\\] WAL replay · [0-9]+ entries restored"
  ```

- [ ] **Step 6.7 · Commit + PR**

  Branch `persistence/pr-6-subsystem-replays` based on PR 5's branch.


---

## Task 7 · `simreboot` cascade (PR 7) · HIGH-RISK

> **⚠️ SECOND-HIGHEST-RISK PR.** Gets Path D teardown/respawn wrong = sistema queda zombie. Implement abort-on-error policy for all 5 failure modes from spec §7.5.

**Outcome:** `simreboot` command in sotShell triggers a 5-phase cascade in root. All Path D children (orch / sentinel / sotnet / net-phantom / procd / sotfs) are flushed, suspended, freed, respawned, and replayed. The kernel keeps running. End-to-end demonstrable: write file → `simreboot` → file persists; promote tier → `simreboot` → tier persists.

**Files:**
- Create: `src/sotshell/cmd_simreboot.c`
- Create: `src/root/simreboot.c`
- Modify: `src/sotshell/main.c` (register `simreboot` command)
- Modify: `src/root/main.c` (dispatch `SOTOS_OP_SIMREBOOT`)
- Modify: `include/orch/proto.h` (add `SOTOS_OP_SIMREBOOT = 0x80`)
- Modify: `scripts/smoke-procd.sh` (add SIMREBOOT·* checks)

- [ ] **Step 7.1 · Add `SOTOS_OP_SIMREBOOT` op**

  In `include/orch/proto.h`:

  ```c
  /* α · sotShell-to-root: trigger userspace-only reset cascade. */
  #define SOTOS_OP_SIMREBOOT  0x80
  ```

- [ ] **Step 7.2 · `cmd_simreboot.c` sotshell side**

  Create `src/sotshell/cmd_simreboot.c`:

  ```c
  /* sotOs · sotShell · simreboot command · seL4_Call root_ep. */
  #include <stdio.h>
  #include <sel4/sel4.h>
  #include <orch/proto.h>

  extern seL4_CPtr g_root_ep_slot;

  int cmd_simreboot(int argc, char **argv) {
      (void)argc; (void)argv;
      printf("[sotshell] requesting simreboot...\n");
      seL4_SetMR(0, SOTOS_OP_SIMREBOOT);
      seL4_Call(g_root_ep_slot, seL4_MessageInfo_new(0, 0, 0, 1));
      int rc = (int)seL4_GetMR(0);
      printf("[sotshell] simreboot returned rc=%d\n", rc);
      return rc;
  }
  ```

  Register the command in `src/sotshell/main.c` (mirror the existing `cmd_sotinfo` / `cmd_sentinel_log` registration pattern).

- [ ] **Step 7.3 · `simreboot.c` root side · 5-phase cascade**

  Create `src/root/simreboot.c`:

  ```c
  /* sotOs · root · simreboot cascade · userspace-only reset.
   *
   * Phase 1: checkpoint WAL · ask sotfs to write CHECKPOINT record + fsync
   * Phase 2: suspend Path D children · seL4_TCB_Suspend each
   * Phase 3: free seL4 objects · vka_free per child
   * Phase 4: respawn Path D children · re-run boot sequence
   * Phase 5: replay-apply WAL · send *_OP_WAL_REPLAY to each
   *
   * Any phase failure beyond Phase 1 is unrecoverable · panic.
   */
  #include <stdio.h>
  #include <string.h>
  #include <sel4/sel4.h>
  #include <vka/object.h>
  #include <sotfs/wal.h>
  #include <orch/proto.h>
  #include "bootstrap.h"

  extern int g_simreboot_count;

  /* The 6 Path D children tracked by root. */
  typedef struct {
      const char *name;
      sel4utils_process_t *proc;
      seL4_CPtr            ep;
      int                  configured;
  } pathd_child_t;

  extern pathd_child_t g_pathd_children[6];  /* sotfs, sentinel, procd, sotnet, net-phantom, orch */

  static int phase1_checkpoint(sotos_env_t *env) {
      (void)env;
      printf("[root] simreboot · phase 1/5 · checkpoint WAL\n");
      sotfs_wal_payload_checkpoint_t ck = {
          .epoch_seq        = g_simreboot_count + 1,
          .simreboot_count  = g_simreboot_count + 1,
          .shutdown_reason  = 1,
          .total_records    = 0,
      };
      int rc = sotfs_wal_log_checkpoint(&ck);
      if (rc < 0) {
          printf("[root] checkpoint failed rc=%d · abort\n", rc);
          return rc;
      }
      g_simreboot_count++;
      return 0;
  }

  static int phase2_suspend(sotos_env_t *env) {
      printf("[root] simreboot · phase 2/5 · suspend Path D children\n");
      for (int i = 0; i < 6; i++) {
          if (g_pathd_children[i].configured) {
              seL4_TCB_Suspend(g_pathd_children[i].proc->thread.tcb.cptr);
          }
      }
      seL4_Yield();
      return 0;
  }

  static int phase3_free(sotos_env_t *env) {
      printf("[root] simreboot · phase 3/5 · free seL4 objects\n");
      /* For each child: sel4utils_destroy_process (preserves WAL on disk). */
      for (int i = 5; i >= 0; i--) {
          if (g_pathd_children[i].configured) {
              sel4utils_destroy_process(g_pathd_children[i].proc, &env->vka);
              g_pathd_children[i].configured = 0;
          }
      }
      return 0;
  }

  static int phase4_respawn(sotos_env_t *env) {
      printf("[root] simreboot · phase 4/5 · respawn Path D children\n");
      /* Call the same spawn helpers used at cold boot. They read the
       * WAL header (still on disk) and re-establish their state.
       */
      extern int sotos_respawn_pathd_children(sotos_env_t *env);
      return sotos_respawn_pathd_children(env);
  }

  static int phase5_replay(sotos_env_t *env) {
      printf("[root] simreboot · phase 5/5 · replay-apply WAL\n");
      /* sotfs replays files first (others read state via SHM populated
       * during their own boot). */
      seL4_SetMR(0, SOTFS_OP_WAL_REPLAY);
      seL4_Call(g_pathd_children[0].ep, seL4_MessageInfo_new(0, 0, 0, 1));

      /* procd / sentinel / sotnet in parallel · we don't strictly need
       * to wait, but for predictability send + small delay. */
      seL4_SetMR(0, PROCD_OP_WAL_REPLAY);
      seL4_Call(g_pathd_children[2].ep, seL4_MessageInfo_new(0, 0, 0, 1));
      seL4_SetMR(0, SENTINEL_OP_WAL_REPLAY);
      seL4_Call(g_pathd_children[1].ep, seL4_MessageInfo_new(0, 0, 0, 1));
      seL4_SetMR(0, SOTNET_OP_WAL_REPLAY);
      seL4_Call(g_pathd_children[3].ep, seL4_MessageInfo_new(0, 0, 0, 1));
      return 0;
  }

  int simreboot_cascade(sotos_env_t *env) {
      int rc;
      if ((rc = phase1_checkpoint(env))) return rc;
      if ((rc = phase2_suspend(env)))    { printf("[root] PANIC · phase 2 failed\n"); while (1) seL4_Yield(); }
      if ((rc = phase3_free(env)))       { printf("[root] PANIC · phase 3 failed\n"); while (1) seL4_Yield(); }
      if ((rc = phase4_respawn(env)))    { printf("[root] PANIC · phase 4 failed\n"); while (1) seL4_Yield(); }
      if ((rc = phase5_replay(env)))     printf("[root] phase 5 partial · continuing\n");
      printf("[root] simreboot complete · uptime continuation\n");
      return 0;
  }
  ```

- [ ] **Step 7.4 · Wire dispatcher in `src/root/main.c`**

  Find root's main IPC loop. Add a case for `SOTOS_OP_SIMREBOOT`:

  ```c
  case SOTOS_OP_SIMREBOOT: {
      extern int simreboot_cascade(sotos_env_t *env);
      int rc = simreboot_cascade(&env);
      seL4_SetMR(0, (seL4_Word)rc);
      seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
      break;
  }
  ```

- [ ] **Step 7.5 · Refactor boot helpers · `sotos_respawn_pathd_children`**

  This is the "moving parts" step · root's existing boot code spawns the 6 children inline in `main()`. Refactor that into a callable helper so both the original boot and simreboot Phase 4 use the same logic.

  Create `src/root/respawn.c`:

  ```c
  /* sotOs · root · re-callable Path D spawn cascade. */
  #include "bootstrap.h"
  extern pathd_child_t g_pathd_children[6];

  int sotos_respawn_pathd_children(sotos_env_t *env) {
      /* Spawn order: sotfs first (others depend on its WAL),
       * then sentinel, procd, sotnet, net-phantom, orch.
       * Each calls the existing Phase 1 + Phase 2 helpers. */
      /* ... move the existing spawn code from main.c here verbatim ... */
      return 0;
  }
  ```

  In `src/root/main.c`, replace the inline spawn code with a single call to `sotos_respawn_pathd_children(&env)`.

- [ ] **Step 7.6 · Smoke checks**

  ```bash
  "SIMREBOOT·phase1:\\[root\\] simreboot · phase 1/5 · checkpoint WAL"
  "SIMREBOOT·phase4:\\[root\\] simreboot · phase 4/5 · respawn Path D children"
  "SIMREBOOT·complete:\\[root\\] simreboot complete"
  "SIMREBOOT·files-preserved:after simreboot · /tmp/persist-test exists"  # operator-driven
  ```

- [ ] **Step 7.7 · Manual end-to-end verification**

  ```bash
  just run
  # sotos>:
  echo "v0.26" > /tmp/persist-test
  cat /tmp/persist-test                # → v0.26
  simreboot
  # ~2-3 seconds...
  # sotos>:                            # fresh prompt
  cat /tmp/persist-test                # MUST print v0.26
  sotinfo                              # if a sotbox was at Tier 2, still Tier 2
  ```

  If files or proc_t don't survive, STOP and report BLOCKED.

- [ ] **Step 7.8 · Commit + PR**

  Branch `persistence/pr-7-simreboot-cascade` based on PR 6's branch.

---

## Task 8 · CHECKPOINT throttling + stress test (PR 8)

**Outcome:** Periodic CHECKPOINT records (every 4096 records) bound replay time. Stress test confirms 10 consecutive simreboots leave the system in a consistent state.

**Files:**
- Modify: `src/sotfs/wal.c` (background CHECKPOINT emitter, count-based)
- Create: `src/test/sotOs-wal-unit/` (unit test ELF for CRC + ring + replay determinism)
- Modify: `scripts/smoke-procd.sh` (stress check)

- [ ] **Step 8.1 · Counter-based CHECKPOINT in `sotfs_wal_append`**

  After every successful append, check the counter:

  ```c
  static uint32_t g_records_since_checkpoint = 0;
  #define WAL_CHECKPOINT_INTERVAL 4096u

  /* At end of sotfs_wal_append (after successful storage_write_at): */
  g_records_since_checkpoint++;
  if (g_records_since_checkpoint >= WAL_CHECKPOINT_INTERVAL) {
      g_records_since_checkpoint = 0;
      sotfs_wal_payload_checkpoint_t ck = {
          .epoch_seq        = __atomic_load_n(&g_wal_seq, __ATOMIC_RELAXED),
          .simreboot_count  = g_simreboot_count,
          .shutdown_reason  = 0,  /* not a shutdown · just periodic */
          .total_records    = g_wal_seq,
      };
      sotfs_wal_log_checkpoint(&ck);  /* recursive · but counter is reset, won't loop */
  }
  ```

- [ ] **Step 8.2 · `wal_find_last_checkpoint`**

  Update `wal_replay_apply` and per-subsystem replays to start scanning from the **last** CHECKPOINT, not byte 0:

  ```c
  uint64_t wal_find_last_checkpoint(void) {
      uint64_t off = 0, last_ck = 0;
      const uint64_t cap = SOTFS_WAL_BYTES;
      while (off + sizeof(sotfs_wal_v2_header_t) <= cap) {
          sotfs_wal_v2_header_t hdr;
          if (storage_read_at(off, &hdr, sizeof(hdr)) < 0) break;
          if (hdr.seq == 0 || hdr.len < sizeof(hdr)) break;
          if (hdr.kind == SOTFS_WAL_KIND_CHECKPOINT) last_ck = off;
          off += hdr.len;
      }
      return last_ck;
  }
  ```

  Plumb `wal_find_last_checkpoint()` through all replays.

- [ ] **Step 8.3 · Unit test ELF**

  Create `src/test/sotOs-wal-unit/main.c`:

  ```c
  /* sotOs · WAL unit tests · CRC + replay determinism. */
  #include <stdio.h>
  #include <string.h>
  #include <sotfs/wal.h>
  #include <sotfs/crc64.h>

  static int test_crc64_roundtrip(void) {
      const char *data = "the quick brown fox";
      uint64_t crc1 = sotfs_crc64(data, 19);
      uint64_t crc2 = sotfs_crc64(data, 19);
      if (crc1 != crc2) return 1;
      char altered[20];
      memcpy(altered, data, 19); altered[19] = 0;
      altered[0] = 'T';
      uint64_t crc3 = sotfs_crc64(altered, 19);
      if (crc1 == crc3) return 2;  /* must differ */
      return 0;
  }

  /* test_replay_determinism: write 100 PROCD_MUT records to a buffer,
   * replay-apply them, verify the final state matches the last record. */
  static int test_replay_determinism(void) {
      /* ... see plan for full body ... */
      return 0;
  }

  int main(int argc, char **argv) {
      (void)argc; (void)argv;
      printf("[wal-unit] start\n");
      int rc;
      rc = test_crc64_roundtrip();
      printf("[wal-unit] %s test_crc64_roundtrip rc=%d\n",
             rc == 0 ? "PASS" : "FAIL", rc);
      if (rc) return 1;
      rc = test_replay_determinism();
      printf("[wal-unit] %s test_replay_determinism rc=%d\n",
             rc == 0 ? "PASS" : "FAIL", rc);
      if (rc) return 1;
      printf("[wal-unit] ALL PASS\n");
      while (1) seL4_Yield();
  }
  ```

  Mirror the `sotOs-procd-unit` test fixture: `CMakeLists.txt`, root CPIO bundling, spawn block in root.

- [ ] **Step 8.4 · Stress test smoke check**

  Add to `scripts/smoke-procd.sh`:

  ```bash
  "WAL·UNIT·all:\\[wal-unit\\] ALL PASS"
  "STRESS·simreboot-10x:after 10 simreboots · sotbox still alive"  # operator-driven
  ```

- [ ] **Step 8.5 · Commit + PR**

  Branch `persistence/pr-8-checkpoint-stress` based on PR 7's branch.

---

## Task 9 · Audit events + baselines + tag (PR 9)

**Outcome:** Closing PR. 5 new sotguard event kinds for WAL/simreboot. `docs/bench/wal-v2-baseline.md` committed with measured latency + throughput. `docs/HORIZON.md` updated · "persistence v2" moved from deferred to done. Tag candidate `v0.26.0-persistence-substrate`.

**Files:**
- Modify: `include/sotguard/event.h` (5 new kinds)
- Modify: `src/sotfs/wal.c` (emit WAL_FULL_DROP, WAL_TORN_RECORD events)
- Modify: `src/root/simreboot.c` (emit SIMREBOOT_BEGIN/END events)
- Modify: `src/sotshell/main.c` (sentinel_kind_label adds the 5 new labels)
- Create: `docs/bench/wal-v2-baseline.md`
- Modify: `docs/HORIZON.md`
- Modify: `docs/demo-agent-deception-runbook.md` (add α-substrate prerequisite note for the eventual γ Stage 7)

- [ ] **Step 9.1 · Add 5 new sotguard event kinds**

  ```c
  SOTGUARD_KIND_WAL_FULL_DROP    = 0x70,
  SOTGUARD_KIND_WAL_TORN_RECORD  = 0x71,
  SOTGUARD_KIND_WAL_REPLAY_DONE  = 0x72,
  SOTGUARD_KIND_SIMREBOOT_BEGIN  = 0x73,
  SOTGUARD_KIND_SIMREBOOT_END    = 0x74,
  ```

  Wire emission sites:
  - `sotfs_wal_append` returns -1 → emit WAL_FULL_DROP.
  - replay sees CRC mismatch → emit WAL_TORN_RECORD.
  - per-subsystem replay completes → emit WAL_REPLAY_DONE.
  - `simreboot_cascade` start/end.

- [ ] **Step 9.2 · sotshell label decoding**

  In `src/sotshell/main.c::sentinel_kind_label`, add 5 case branches with readable strings.

- [ ] **Step 9.3 · Performance baselines**

  Run a benchmark via the existing `sotOs-procd-bench`-style ELF (or extend it). Measure:

  - `sotfs_wal_log_procd_mut` p50/p99 (cycles per call)
  - `simreboot` total time, file-only and full
  - WAL replay throughput (records/sec)

  Write `docs/bench/wal-v2-baseline.md` with the 5 metrics from spec §6.6 filled in.

- [ ] **Step 9.4 · HORIZON.md update**

  Edit `docs/HORIZON.md`:

  ```markdown
  | sotFS persistence v2 (WAL replay) | ✅ Done · v0.26.0-persistence-substrate |
  ```

  Add new section "Stage 7 follow-up specs" listing β (init+cron) and γ (functor+demo).

- [ ] **Step 9.5 · Runbook annotation**

  In `docs/demo-agent-deception-runbook.md`, add a top-of-document note: "v0.26.0 introduces persistence substrate · prerequisite for Stage 7 narrative landing in v0.26.x via spec γ".

- [ ] **Step 9.6 · Build + full smoke**

  ```bash
  just build && just smoke && bash scripts/smoke-procd.sh
  ```

  Expected: 33/47 + all WAL · REPLAY · SIMREBOOT checks green.

- [ ] **Step 9.7 · Final manual gate**

  Full demo regression:

  ```bash
  just run
  # sotos>: inject-script /agent_deception.py
  # All 6 stages must complete (γ-untouched).
  # Then:
  # sotos>: simreboot
  # sotos>: inject-script /agent_deception.py
  # All 6 stages must complete again.
  ```

- [ ] **Step 9.8 · Commit + PR + tag (deferred until merge)**

  Branch `persistence/pr-9-audit-baselines` based on PR 8's branch.

  ```bash
  git checkout -b persistence/pr-9-audit-baselines
  git add -A
  git commit -m "$(cat <<'EOF'
  feat(persistence,docs): PR 9 · v0.26.0-persistence-substrate · α complete

  Closing PR for the 9-PR persistence-substrate plan.

  - 5 new sotguard event kinds (WAL_FULL_DROP, WAL_TORN_RECORD,
    WAL_REPLAY_DONE, SIMREBOOT_BEGIN, SIMREBOOT_END).
  - docs/bench/wal-v2-baseline.md with measured latency + throughput.
  - HORIZON.md · "sotFS persistence v2" moved from deferred to done.
  - Runbook · note about v0.26.x γ prerequisite.

  Closes Stage 7 spec α (Persistence Substrate). Follow-ups β (init +
  cron scheduler) and γ (fake-persistence functor + Stage 7 demo) get
  their own brainstorming sessions.

  Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
  EOF
  )"
  git push -u origin HEAD
  gh pr create --base persistence/pr-8-checkpoint-stress
  ```

  Tag (after stack merge to main):

  ```bash
  git tag -a v0.26.0-persistence-substrate -m "α · persistence substrate · WAL v2 + replay-applies + simreboot"
  git push origin v0.26.0-persistence-substrate
  ```

---

## Self-review checklist (run before declaring plan ready)

- [ ] **Spec coverage:** every section of the spec maps to at least one task.
  - Spec §1 (goals/scope/non-goals) → plan header
  - Spec §2 (context) → task 1 file list
  - Spec §3 (architecture) → tasks 1+5+6+7 wire the three channels
  - Spec §4 (WAL ABI v2) → task 1
  - Spec §5 (writer hooks) → tasks 3+4
  - Spec §6 (replay-applies) → tasks 5+6
  - Spec §7 (simreboot) → task 7
  - Spec §8 (error model + events) → task 9
  - Spec §9 (testing) → unit tests in task 8, smoke checks distributed across tasks 5/6/7/8
  - Spec §10 (phasing) → tasks 1-9 are the spec's phases
  - Spec §11 (open questions) → recorded in plan header risks + PR 9 commit message
  - Spec §12 (references) → linked from header

- [ ] **Placeholder scan:**

  ```bash
  grep -nE '\bTBD\b|\bTODO\b|fill in|implement later' docs/superpowers/plans/2026-05-26-persistence-substrate.md
  ```

  Expected: zero hits.

- [ ] **Type consistency:**
  - `sotfs_wal_kind_t` enumerators all `SOTFS_WAL_KIND_*` form
  - `sotfs_wal_payload_*_t` structs all consistent across tasks
  - Helper functions: `sotfs_wal_log_*`, `sotfs_wal_replay_*`, `procd_wal_replay`, `sentinel_wal_replay`, `sotnet_wal_replay`, `simreboot_cascade`, `wal_find_last_checkpoint`. All consistent.

- [ ] **Risk gates honored:**
  - PR 5 (replay-applies HORIZON v2) · mandatory cold-boot manual gate
  - PR 7 (simreboot cascade) · mandatory end-to-end manual gate
  - WAL synchronous writes · throughput measured during PR 4
  - Demo regression gate at every PR (no exceptions)


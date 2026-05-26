# procd · Process Server Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `procd`, an authoritative sotOs process server (new ELF, Path D sibling of orch/sentinel/sotfs/sotnet) that owns process composition and acts as policy gate for tier/functor changes — covering M2 + M3 + M4-B from the multitasking roadmap.

**Architecture:** New Path D process spawned by root. SHM proc-table (≤1 MiB region: 256 procs × 144 B + 1024 threads × 64 B + event ring + scratch) read by orch/lucas/sentinel via seqlock with no IPC on the hot path. Mutations via `seL4_Call`; events via `seL4_Notification` + ring.

**Tech Stack:** C11, seL4 microkernel + sel4utils, libsel4, muslc, vka, CMake + Ninja, just. QEMU smoke harness for verification via serial scrape.

**Spec:** `docs/superpowers/specs/2026-05-26-procd-process-server-design.md` (commit `d047669`).

---

## Risks (from spec section 11 + coordinator brief)

1. **PR 5 is the crossing-of-Rubicon.** Once `PROCD_OP_SPAWN` migrates from orch's internal call to a `seL4_Call(procd_ep, ...)`, procd becomes load-bearing. Mitigation: PR 5 keeps the old orch spawn path in-tree behind a CMake option `PROCD_TAKEOVER_SPAWN` (OFF by default; flipped to ON at the end of PR 5 once smoke passes). The OFF→ON flip happens in the same commit, but the dead-code rollback path is preserved as a single revert until PR 7 lands cleanly.

2. **Atomic primitives.** seqlock relies on `__atomic_load_n` / `__atomic_thread_fence` with explicit memory orders. Verify gcc availability at configure time. If `<stdatomic.h>` is unavailable in the kernel-build toolchain, fall back to `__atomic_*` builtins (which are always present on gcc).

3. **Regression of the deception demo.** Every PR's smoke gate **must** include `inject-script /agent_deception.py` reaching all 5 stages with `[procd] EV_TIER_CHANGED` instead of legacy `is_ghost`/`is_shadow` flag flips after PR 10. Demos break = block merge.

4. **VKA pool sizing.** Worst case: 256 procs × ~10 caps (TCB, CSpace, VSpace, fault_ep, ipc_buffer, ASID, +scratch) + 1024 threads × 3 caps (TCB, IPC buffer frame, +1) ≈ 5600 cap slots. CNode bits = **14** (16K slots) provides comfortable headroom. Untyped budget: target 8 MiB delegated by root at procd spawn (≈ 200 KiB for SHM + caps overhead + per-proc objects).

---

## File Structure

### New files
| Path | Responsibility | Approx LOC |
|---|---|---|
| `include/procd/proto.h` | Wire protocol: op enum, request/reply structs | 200 |
| `include/procd/proc.h` | `proc_t`, `thread_t`, tier enum, state enum | 220 |
| `include/procd/shm.h` | SHM layout constants, seqlock inlines | 120 |
| `include/procd/events.h` | Event ring kinds + publish/consume API | 100 |
| `include/procd/functor.h` | Functor enum + default binding table | 60 |
| `src/procd/CMakeLists.txt` | Target wiring | 30 |
| `src/procd/main.c` | IPC dispatcher loop | 280 |
| `src/procd/table.c` | proc/thread slot alloc/free + lookup | 200 |
| `src/procd/handlers_lifecycle.c` | OP_SPAWN/FORK/EXEC/EXIT/WAIT | 450 |
| `src/procd/handlers_clone.c` | OP_CLONE/OP_THREAD_EXIT + flag matrix | 350 |
| `src/procd/handlers_policy.c` | OP_SET_TIER/OP_REBIND_FUNCTOR + functor table + gates | 200 |
| `src/procd/handlers_groups.c` | OP_SETSID/SETPGID/GETPGID | 120 |
| `src/procd/event_ring.c` | ring publish/consume | 180 |
| `src/procd/shm_init.c` | SHM region setup at process start | 100 |
| `src/test/procd_unit.c` | Unit-test ELF for seqlock/ring/table | 400 |
| `scripts/smoke-procd.sh` | QEMU smoke harness for procd checks | 200 |
| `docs/bench/procd-baseline.md` | Perf baselines (committed in PR 15) | 60 |

### Modified files
| Path | Change |
|---|---|
| `src/root/main.c` | Add procd Path D spawn block (≈ 100 LOC) |
| `src/root/CMakeLists.txt` | Add `sotOs-procd` to `CHILD_BINS` |
| `src/CMakeLists.txt` | `add_subdirectory(procd)` |
| `src/orch/main.c` | Wire procd_ep arg + bridge thread for event consumption |
| `src/orch/spawn.c` | Replace internal impl with `seL4_Call(procd_ep, OP_SPAWN)` |
| `src/orch/fork.c` | Replace with `seL4_Call(procd_ep, OP_FORK)` |
| `src/orch/execve.c` | Replace with `seL4_Call(procd_ep, OP_EXEC)` |
| `src/orch/sotbox_table.c` | Reduce to read-only SHM accessor shim (eventually delete in PR 7) |
| `src/lucas/handlers_proc.c` | Route clone/fork/execve/wait4/exit/setsid/setpgid via procd |
| `src/lucas/threading.c` | Robust_list integration; tier reads via seqlock |
| `src/lucas/state.c` | Drop `is_ghost`/`is_shadow` flags; read tier via seqlock from SHM |
| `docs/HORIZON.md` | Update L9 line (each PR flips a checkbox) |
| `scripts/smoke-l1-l8.sh` | Add `[procd] alive` regression check from PR 1 onwards |

---

## Conventions for every task

- **Commits:** Conventional Commits. Each task is one PR with potentially multiple commits. Commit message footer must include `Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>`.
- **Build:** `just build` (errors fail the task). `just build` is idempotent; first run triggers `just configure`.
- **Smoke gate:** `just smoke` must report ≥46/46 throughout. After PR 4, also `bash scripts/smoke-procd.sh` must pass.
- **Demo regression gate:** Manual `just run` + `inject-script /agent_deception.py` reaching all 5 stages must continue working from PR 1 to PR 15. PR 11 modifies stage 4 phantom-fork narrative explicitly.
- **C11:** No malloc in sotOs code. All arrays bounded with constants in `include/procd/*`.
- **Comments:** Rioplatense + technical English permitted. Use `·` separator.
- **Self-discipline:** After each TDD red-green cycle, run `just smoke` BEFORE committing.

---

## Task 1 · Scaffold procd ELF (PR 1)

**Outcome:** `sotOs-procd` ELF builds, is bundled into the CPIO archive, is spawned by root via Path D, prints `[procd] alive · ep=N` on the serial console, and goes to sleep. Smoke `[L1-L11]` regression passes intact.

**Files:**
- Create: `src/procd/CMakeLists.txt`
- Create: `src/procd/main.c`
- Modify: `src/CMakeLists.txt` (add `add_subdirectory(procd)`)
- Modify: `src/root/CMakeLists.txt` (add to `CHILD_BINS`)
- Modify: `src/root/main.c` (Path D Phase 1 + Phase 2 blocks for procd)
- Modify: `scripts/smoke-l1-l8.sh` (add `[procd] alive` check)

- [ ] **Step 1.1 · Write the expected smoke pattern**

  In `scripts/smoke-l1-l8.sh`, find the `declare -a CHECKS=(...)` array. Add at the end (before the closing `)`):

  ```bash
  "PROCD·alive:\\[procd\\] alive · ep="
  ```

  This step encodes the failing acceptance criterion: smoke must see procd's banner. Run `bash scripts/smoke-l1-l8.sh` now — expect FAIL on the new check (procd not yet built).

- [ ] **Step 1.2 · Create `src/procd/main.c` with banner-and-sleep**

  ```c
  /* sotOs · procd · process server.
   *
   * Path D process spawned by root. Owns the authoritative composition
   * of every sotOs process (TCB+CSpace+VSpace+tier+functor) and acts as
   * the policy gate for tier/functor mutations from Sentinel.
   *
   * This is PR 1 of 15 · scaffold only. Banner + sleep. Subsequent PRs
   * add the proto, SHM, event ring, and migrate spawn/fork/execve from
   * orch into here.
   *
   * argv[0] = "sotOs-procd"
   * argv[1] = procd listen EP slot in procd's CSpace (clients seL4_Call here)
   *
   * Spec: docs/superpowers/specs/2026-05-26-procd-process-server-design.md
   */

  #include <stdio.h>
  #include <stdlib.h>
  #include <sel4/sel4.h>

  int main(int argc, char *argv[]) {
      seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;

      printf("[procd] alive · ep=%lu\n", (unsigned long)listen_ep);

      /* PR1: no dispatcher yet · go idle so root can verify procd booted. */
      while (1) {
          seL4_Yield();
      }
      return 0;
  }
  ```

- [ ] **Step 1.3 · Create `src/procd/CMakeLists.txt`**

  Mirror `src/net-phantom/CMakeLists.txt`:

  ```cmake
  add_executable(sotOs-procd main.c)

  target_include_directories(sotOs-procd PRIVATE
      ${CMAKE_SOURCE_DIR}/include)

  target_link_libraries(sotOs-procd
      sotos-string
      sel4
      muslc
      sel4muslcsys
      sel4debug
      utils)
  ```

- [ ] **Step 1.4 · Add `procd` to top-level CMake**

  In `src/CMakeLists.txt`, add after `add_subdirectory(net-phantom)`:

  ```cmake
  add_subdirectory(procd)
  ```

  Order matters: procd is declared **after** net-phantom and **before** root (root bundles via `$<TARGET_FILE:...>`).

- [ ] **Step 1.5 · Add procd to CPIO bundle**

  In `src/root/CMakeLists.txt`, add `"$<TARGET_FILE:sotOs-procd>"` to the `set(CHILD_BINS ...)` list and `sotOs-procd` to the `MakeCPIO ... DEPENDS` list (after `sotOs-net-phantom`).

- [ ] **Step 1.6 · Add Path D Phase 1 block in `src/root/main.c`**

  After the existing phantom Path D Phase 1 block (around line 145), add:

  ```c
  /* procd Path D · Phase 1: allocate procd listen EP + configure procd
   * process BEFORE spawning orch. Same rationale as sentinel/phantom:
   * root's allocman pool is fresh; procd is load-bearing once OP_SPAWN
   * migrates (see plan PR 5). procd's listen EP is the one clients
   * (orch, lucas, sentinel) seL4_Call for mutations.
   */
  vka_object_t procd_listen_ep_obj;
  memset(&procd_listen_ep_obj, 0, sizeof(procd_listen_ep_obj));
  sel4utils_process_t procd_proc;
  memset(&procd_proc, 0, sizeof(procd_proc));
  int procd_configured = 0;
  seL4_CPtr procd_listen_slot = 0;

  {
      int pd_ev_err = vka_alloc_endpoint(&env.vka, &procd_listen_ep_obj);
      if (pd_ev_err != 0) {
          printf("[root] procd listen EP alloc failed (err=%d) · procd disabled\n",
                 pd_ev_err);
      } else {
          sel4utils_process_config_t procd_config = process_config_default_simple(
              &env.simple, "sotOs-procd", seL4_MaxPrio);
          procd_config = process_config_mcp(procd_config, seL4_MaxPrio);

          int pd_sp_err = sel4utils_configure_process_custom(
              &procd_proc, &env.vka, &env.vspace, procd_config);
          if (pd_sp_err != 0) {
              printf("[root] procd configure_process_custom failed (err=%d)\n",
                     pd_sp_err);
          } else {
              cspacepath_t pd_ev_path;
              vka_cspace_make_path(&env.vka, procd_listen_ep_obj.cptr, &pd_ev_path);
              procd_listen_slot = sel4utils_mint_cap_to_process(
                  &procd_proc, pd_ev_path, seL4_AllRights, 0 /* unbadged */);
              if (procd_listen_slot != 0) {
                  procd_configured = 1;
                  printf("[root] procd configured · listen_ep=%lu procd_listen_slot=%lu\n",
                         (unsigned long)procd_listen_ep_obj.cptr,
                         (unsigned long)procd_listen_slot);
              } else {
                  printf("[root] procd listen EP mint failed\n");
              }
          }
      }
  }
  ```

- [ ] **Step 1.7 · Add Path D Phase 2 block (spawn procd) in `src/root/main.c`**

  After the existing phantom Phase 2 block (after orch is spawned and `orch_ep` is known), add:

  ```c
  if (procd_configured) {
      char procd_argv[2][16];
      snprintf(procd_argv[0], sizeof(procd_argv[0]), "sotOs-procd");
      snprintf(procd_argv[1], sizeof(procd_argv[1]), "%lu",
               (unsigned long)procd_listen_slot);
      char *procd_argv_ptrs[2] = { procd_argv[0], procd_argv[1] };

      int pd_run_rc = sel4utils_spawn_process_v(
          &procd_proc, &env.vka, &env.vspace, 2, procd_argv_ptrs, 1);
      if (pd_run_rc != 0) {
          printf("[root] procd spawn failed (rc=%d)\n", pd_run_rc);
      } else {
          printf("[root] procd spawned · pid=%lu\n",
                 (unsigned long)procd_proc.thread.tcb.cptr);
      }
  }
  ```

- [ ] **Step 1.8 · Build**

  ```bash
  just build 2>&1 | tail -10
  ```

  Expected: `[XXX/XXX] Linking C executable sotOs-procd` appears; no errors; `Build OK` or equivalent ninja success line.

- [ ] **Step 1.9 · Run smoke**

  ```bash
  just smoke 2>&1 | tail -20
  ```

  Expected: all prior checks PASS + new `PROCD·alive` check PASS. Total ≥47/47.

- [ ] **Step 1.10 · Demo regression check**

  ```bash
  just run 2>&1 | head -200 | grep -E "\[procd\] alive|\[+\] Stage [0-9]"
  ```

  (Note: `just run` is interactive. Quick variant: run for ~30s, kill, scrape log.)

  Expected: at minimum `[procd] alive · ep=...` appears in the boot sequence; orch banner still appears; sotshell drops to `sotos>` prompt.

- [ ] **Step 1.11 · Commit**

  ```bash
  git add src/procd/ src/CMakeLists.txt src/root/main.c src/root/CMakeLists.txt scripts/smoke-l1-l8.sh
  git commit -m "$(cat <<'EOF'
  feat(procd): PR 1 · scaffold procd ELF with Path D spawn

  Adds sotOs-procd as a new Path D sibling process spawned by root,
  parallel to orch/sentinel/net-phantom. PR 1 of 15 in the procd
  implementation plan · scaffold only, banner + sleep.

  Subsequent PRs add proto/SHM (PR2-4), migrate spawn/fork/execve
  from orch (PR5-7), add clone/threads/groups (PR8-9), wire tier
  policing (PR10-11), and complete pthread/glibc parity (PR12-14).

  Spec: docs/superpowers/specs/2026-05-26-procd-process-server-design.md
  Plan: docs/superpowers/plans/2026-05-26-procd-process-server.md

  Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
  EOF
  )"
  ```

- [ ] **Step 1.12 · Push + PR**

  ```bash
  git push -u origin HEAD
  gh pr create --title "feat(procd): PR 1 · scaffold procd ELF (Path D spawn)" --body "$(cat <<'EOF'
  ## Summary
  - Add sotOs-procd ELF · Path D process spawned by root
  - Bundle into CPIO; add Phase 1 + Phase 2 blocks in src/root/main.c
  - Procd prints '[procd] alive · ep=N' at boot then sleeps
  - PR 1 of 15 toward M2+M3+M4-B (see plan)

  ## Test plan
  - [x] `just build` clean
  - [x] `just smoke` ≥47/47 (added `PROCD·alive` check)
  - [x] `just run` · agent_deception.py demo unchanged

  🤖 Generated with [Claude Code](https://claude.com/claude-code)
  EOF
  )"
  ```


## Task 2 · proto.h + proc.h ABI (PR 2)

**Outcome:** All public headers under `include/procd/` compile and are usable from any caller that adds `${CMAKE_SOURCE_DIR}/include` to its include path. No usage yet; this PR just locks the ABI so downstream PRs can rely on stable names.

**Files:**
- Create: `include/procd/proto.h`
- Create: `include/procd/proc.h`
- Create: `include/procd/shm.h`
- Create: `include/procd/events.h`
- Create: `include/procd/functor.h`
- Modify: `src/procd/main.c` (include the new headers; print sizeof checks at startup as a self-test).

- [ ] **Step 2.1 · Create `include/procd/proc.h`**

  ```c
  /* sotOs · procd · process and thread types · ABI v1.
   *
   * Consumed by procd (writer), orch/lucas/sentinel/sotfs/sotnet (readers).
   * No malloc; bounded arrays only. Sizes locked by ABI v1.
   */
  #ifndef PROCD_PROC_H
  #define PROCD_PROC_H

  #include <stdint.h>
  #include <sel4/sel4.h>

  #define PROCD_MAX_PROCS    256
  #define PROCD_MAX_THREADS  1024
  #define PROCD_ABI_VERSION  1u

  typedef enum {
      PROC_STATE_FREE     = 0,
      PROC_STATE_NASCENT  = 1,
      PROC_STATE_RUNNING  = 2,
      PROC_STATE_STOPPED  = 3,
      PROC_STATE_ZOMBIE   = 4,
      PROC_STATE_DEAD     = 5,
  } proc_state_t;

  typedef enum {
      PROC_TIER_0 = 0,
      PROC_TIER_1 = 1,
      PROC_TIER_2 = 2,
      PROC_TIER_3 = 3,
  } proc_tier_t;

  typedef struct {
      /* identidad */
      uint32_t      slot;
      uint32_t      fake_pid;
      uint32_t      real_pid;
      uint32_t      ppid;
      uint32_t      pgid;
      uint32_t      sid;

      /* estado */
      proc_state_t  state;
      proc_tier_t   tier;
      int32_t       exit_code;
      uint32_t      _pad32;
      uint64_t      birth_tsc;

      /* composición seL4 */
      seL4_CPtr     tcb_root;
      seL4_CPtr     cspace_root;
      seL4_CPtr     vspace_root;
      seL4_CPtr     fault_ep_badged;
      seL4_CPtr     ipc_buffer;

      /* threads */
      uint32_t      n_threads;
      uint32_t      thread_slot_base;

      /* functor binding */
      uint16_t      functor_fs;
      uint16_t      functor_net;
      uint16_t      functor_proc;
      uint16_t      _functor_pad;

      /* pledge */
      uint64_t      pledge_mask;

      /* audit cursor */
      uint64_t      audit_seq;

      /* seqlock */
      volatile uint64_t version;
  } proc_t;

  typedef struct {
      uint32_t   tid;
      uint32_t   owner_slot;
      seL4_CPtr  tcb;
      uintptr_t  tls_base;
      uintptr_t  ipc_buffer_vaddr;
      uintptr_t  clear_tid_ptr;
      uintptr_t  robust_list_head;
      uint8_t    state;
      uint8_t    _pad[7];
      volatile uint64_t version;
  } thread_t;

  /* Compile-time invariants */
  _Static_assert(sizeof(proc_t)   <= 160, "proc_t exceeds ABI v1 size budget");
  _Static_assert(sizeof(thread_t) <=  72, "thread_t exceeds ABI v1 size budget");

  #endif /* PROCD_PROC_H */
  ```

- [ ] **Step 2.2 · Create `include/procd/proto.h`**

  ```c
  /* sotOs · procd · wire protocol (op enum + request/reply) · ABI v1. */
  #ifndef PROCD_PROTO_H
  #define PROCD_PROTO_H

  #include <stdint.h>
  #include <procd/proc.h>

  typedef enum {
      PROCD_OP_SPAWN        = 0x01,
      PROCD_OP_FORK         = 0x02,
      PROCD_OP_CLONE        = 0x03,
      PROCD_OP_EXEC         = 0x04,
      PROCD_OP_EXIT         = 0x05,
      PROCD_OP_THREAD_EXIT  = 0x06,
      PROCD_OP_WAIT         = 0x07,
      PROCD_OP_KILL         = 0x08,
      PROCD_OP_SETSID       = 0x09,
      PROCD_OP_SETPGID      = 0x0A,
      PROCD_OP_GETPGID      = 0x0B,
      PROCD_OP_SET_TLS      = 0x0C,
      PROCD_OP_SET_TID_ADDR = 0x0D,
      PROCD_OP_SET_ROBUST   = 0x0E,

      PROCD_OP_GETPID       = 0x20,
      PROCD_OP_GETPPID      = 0x21,
      PROCD_OP_LIST         = 0x22,

      PROCD_OP_SET_TIER       = 0x40,
      PROCD_OP_REBIND_FUNCTOR = 0x41,
      PROCD_OP_FREEZE         = 0x42,
      PROCD_OP_TERMINATE      = 0x43,
  } procd_op_t;

  typedef struct {
      uint32_t op;            /* procd_op_t */
      uint32_t caller_slot;
      union {
          struct {
              uint64_t elf_offset_in_cpio;
              uint32_t elf_size;
              uint32_t argv_count;
              uint64_t argv_blob_offset;
              uint32_t envp_count;
              uint64_t envp_blob_offset;
              uint64_t initial_pledge;
              uint32_t initial_tier;      /* proc_tier_t */
              uint16_t initial_functor_fs;
              uint16_t initial_functor_net;
          } spawn;
          struct {
              uint64_t flags;
              uint64_t child_stack;
              uint64_t parent_tid_ptr;
              uint64_t child_tid_ptr;
              uint64_t tls;
              uint64_t start_func;
          } clone;
          struct {
              int32_t  which;
              int32_t  options;
          } wait;
          struct {
              uint32_t target_slot;
              uint32_t new_tier;          /* proc_tier_t */
          } set_tier;
          struct {
              uint32_t target_slot;
              uint16_t new_functor_fs;
              uint16_t new_functor_net;
              uint16_t new_functor_proc;
              uint16_t _pad;
          } rebind_functor;
          struct {
              int32_t  exit_status;
          } exit;
          struct {
              uint32_t tid;
          } thread_exit;
          struct {
              uint64_t robust_head;
          } set_robust;
          uint8_t raw[64];
      };
  } procd_request_t;

  typedef struct {
      int32_t   result;        /* >=0 ok, <0 -errno */
      uint32_t  out_slot;
      uint64_t  out_extra;
  } procd_reply_t;

  _Static_assert(sizeof(procd_request_t) <= 128, "procd_request_t too large");
  _Static_assert(sizeof(procd_reply_t)   <= 32,  "procd_reply_t too large");

  #endif /* PROCD_PROTO_H */
  ```

- [ ] **Step 2.3 · Create `include/procd/functor.h`**

  ```c
  /* sotOs · procd · functor binding identifiers + default table. */
  #ifndef PROCD_FUNCTOR_H
  #define PROCD_FUNCTOR_H

  #include <stdint.h>
  #include <procd/proc.h>

  /* Filesystem-functor instances · F_sotFS */
  enum {
      FFS_IDENTITY = 0,    /* T0 · sin engaño */
      FFS_GHOST    = 1,    /* T1 · escrituras silenciadas + rollback */
      FFS_SHADOW   = 2,    /* T2 · escrituras a vista shadow */
      FFS_REVOKED  = 3,    /* T3 · capacidades anuladas */
  };

  /* Network-functor instances · F_sotNet */
  enum {
      FNET_IDENTITY = 0,
      FNET_PHANTOM  = 1,
      FNET_REVOKED  = 2,
  };

  /* Process-functor instances · F_proc */
  enum {
      FPROC_IDENTITY      = 0,
      FPROC_PHANTOM_FORK  = 1,    /* fork returns phantom slot */
      FPROC_REVOKED       = 2,
  };

  typedef struct {
      uint16_t fs;
      uint16_t net;
      uint16_t proc;
      uint16_t _pad;
  } functor_binding_t;

  /* Default binding per tier · used unless OP_REBIND_FUNCTOR overrides. */
  static const functor_binding_t procd_default_functor_for_tier[4] = {
      [PROC_TIER_0] = { .fs = FFS_IDENTITY, .net = FNET_IDENTITY, .proc = FPROC_IDENTITY },
      [PROC_TIER_1] = { .fs = FFS_GHOST,    .net = FNET_IDENTITY, .proc = FPROC_IDENTITY },
      [PROC_TIER_2] = { .fs = FFS_SHADOW,   .net = FNET_PHANTOM,  .proc = FPROC_PHANTOM_FORK },
      [PROC_TIER_3] = { .fs = FFS_REVOKED,  .net = FNET_REVOKED,  .proc = FPROC_REVOKED },
  };

  #endif /* PROCD_FUNCTOR_H */
  ```

- [ ] **Step 2.4 · Create `include/procd/shm.h`**

  ```c
  /* sotOs · procd · SHM region layout + seqlock primitives. */
  #ifndef PROCD_SHM_H
  #define PROCD_SHM_H

  #include <stdint.h>
  #include <procd/proc.h>

  #define PROCD_SHM_MAGIC      0x50524F43444D3031ULL  /* "PROCDM01" */
  #define PROCD_SHM_BYTES      (1u << 20)              /* 1 MiB */
  #define PROCD_EVENT_RING_N   1024u                   /* power of two */

  typedef struct {
      uint64_t magic;
      uint32_t abi_version;
      uint32_t _pad32;
      uint32_t table_ofs;
      uint32_t table_n;
      uint32_t thread_ofs;
      uint32_t thread_n;
      uint32_t evring_ofs;
      uint32_t evring_n;
      uint32_t scratch_ofs;
      uint32_t scratch_size;
  } procd_shm_header_t;

  _Static_assert(sizeof(procd_shm_header_t) <= 64, "procd_shm_header_t too large");

  /* Seqlock read helper for tier/functor hot path · no IPC. */
  static inline proc_tier_t procd_tier_load(const proc_t *p) {
      for (;;) {
          uint64_t v1 = __atomic_load_n(&p->version, __ATOMIC_ACQUIRE);
          if (v1 & 1ull) { __builtin_ia32_pause(); continue; }
          proc_tier_t t = p->tier;
          __atomic_thread_fence(__ATOMIC_ACQUIRE);
          uint64_t v2 = __atomic_load_n(&p->version, __ATOMIC_RELAXED);
          if (v1 == v2) return t;
      }
  }

  /* Seqlock write helpers · only procd is writer. */
  static inline void procd_seqlock_begin(proc_t *p) {
      __atomic_fetch_or(&p->version, 1ull, __ATOMIC_RELEASE);
  }
  static inline void procd_seqlock_end(proc_t *p) {
      __atomic_fetch_add(&p->version, 1ull, __ATOMIC_RELEASE);
  }

  #endif /* PROCD_SHM_H */
  ```

- [ ] **Step 2.5 · Create `include/procd/events.h`**

  ```c
  /* sotOs · procd · event ring kinds + publish/consume API. */
  #ifndef PROCD_EVENTS_H
  #define PROCD_EVENTS_H

  #include <stdint.h>

  typedef enum {
      /* Lifecycle */
      PROCD_EV_PROC_BORN          = 0x10,
      PROCD_EV_PROC_EXITED        = 0x11,
      PROCD_EV_PROC_REAPED        = 0x12,
      PROCD_EV_THREAD_BORN        = 0x13,
      PROCD_EV_THREAD_EXITED      = 0x14,
      PROCD_EV_SIGCHLD            = 0x15,
      PROCD_EV_EXEC_OK            = 0x16,

      /* Tier / functor mutation */
      PROCD_EV_TIER_CHANGED       = 0x20,
      PROCD_EV_FUNCTOR_REBOUND    = 0x21,
      PROCD_EV_PHANTOM_FORK       = 0x22,
      PROCD_EV_DENIED_TIER3       = 0x23,

      /* Recoverable errors */
      PROCD_EV_TABLE_FULL         = 0x30,
      PROCD_EV_KMEM_EXHAUSTED     = 0x31,
      PROCD_EV_BADGE_REJECT       = 0x32,
      PROCD_EV_CLONE_FLAG_ENOSYS  = 0x33,
      PROCD_EV_EXEC_FAIL          = 0x34,

      /* System */
      PROCD_EV_RING_OVERFLOW      = 0x40,
      PROCD_EV_CONSUMER_LAG       = 0x41,
  } procd_event_kind_t;

  typedef struct {
      uint64_t seq;
      uint32_t kind;
      uint32_t slot;
      uint32_t extra32;
      uint32_t _pad;
  } procd_event_t;

  _Static_assert(sizeof(procd_event_t) == 24, "procd_event_t size must be 24");

  #endif /* PROCD_EVENTS_H */
  ```

- [ ] **Step 2.6 · Wire headers into procd main · self-test sizes**

  Replace `src/procd/main.c` body with:

  ```c
  #include <stdio.h>
  #include <stdlib.h>
  #include <sel4/sel4.h>
  #include <procd/proto.h>
  #include <procd/proc.h>
  #include <procd/shm.h>
  #include <procd/events.h>
  #include <procd/functor.h>

  int main(int argc, char *argv[]) {
      seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;

      printf("[procd] alive · ep=%lu\n", (unsigned long)listen_ep);
      printf("[procd] abi v%u · sizeof(proc_t)=%zu thread_t=%zu req=%zu reply=%zu event=%zu\n",
             (unsigned)PROCD_ABI_VERSION,
             sizeof(proc_t), sizeof(thread_t),
             sizeof(procd_request_t), sizeof(procd_reply_t),
             sizeof(procd_event_t));

      while (1) seL4_Yield();
      return 0;
  }
  ```

- [ ] **Step 2.7 · Build**

  ```bash
  just build 2>&1 | tail -5
  ```

  Expected: clean build, no warnings about the new headers.

- [ ] **Step 2.8 · Smoke + verify abi banner**

  ```bash
  just smoke 2>&1 | tail -5
  ```

  Then `just run` interactively for ~10s; verify the banner shows non-zero sizes (e.g. `sizeof(proc_t)=144`). Smoke must remain ≥47/47.

- [ ] **Step 2.9 · Commit**

  ```bash
  git add include/procd/ src/procd/main.c
  git commit -m "$(cat <<'EOF'
  feat(procd): PR 2 · ABI v1 headers (proto, proc, shm, events, functor)

  Declares the wire protocol enum, proc_t/thread_t composition struct,
  SHM header + seqlock inlines, event-ring kinds, functor binding
  identifiers and default tier→functor table.

  No usage yet · this PR just locks the ABI for downstream PRs.
  procd's banner now prints sizeof() verification so we catch ABI
  drift early.

  Spec §4, §5, §6.2.

  Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
  EOF
  )"
  ```

- [ ] **Step 2.10 · Push + PR**

  ```bash
  git push -u origin HEAD
  gh pr create --title "feat(procd): PR 2 · ABI v1 headers" --body "..."
  ```


## Task 3 · SHM region + seqlock + slot allocator (PR 3)

**Outcome:** procd allocates and maps its 1 MiB SHM region at boot, writes the header + zeroed tables, and exposes a slot-allocator (`procd_slot_alloc` / `procd_slot_free`) and thread-allocator (`procd_thread_alloc` / `procd_thread_free`) with unit tests. RO mapping to orch verified.

**Files:**
- Create: `src/procd/shm_init.c`
- Create: `src/procd/table.c`
- Create: `src/test/procd_unit.c`
- Create: `src/test/CMakeLists.txt` modifications (add procd_unit target)
- Modify: `src/procd/CMakeLists.txt` (add new source files)
- Modify: `src/procd/main.c` (call `procd_shm_init`, print header)
- Modify: `src/root/main.c` (map procd's SHM region RO into orch's vspace)

- [ ] **Step 3.1 · Write unit test scaffold first (TDD)**

  Create `src/test/procd_unit.c`:

  ```c
  /* sotOs · procd unit tests · seqlock + slot allocator + ring.
   *
   * Standalone ELF spawned by root for the procd-unit smoke check.
   * Prints PASS/FAIL lines that smoke-procd.sh greps.
   */
  #include <stdio.h>
  #include <stdint.h>
  #include <string.h>
  #include <procd/proc.h>
  #include <procd/shm.h>
  #include <procd/events.h>

  /* Forward declarations · implemented in procd/table.c (linked into this
   * test ELF via the libsotos-procd-lib static library defined in PR 3). */
  extern void procd_table_init(void *shm_base);
  extern int  procd_slot_alloc(uint32_t *out_slot);
  extern int  procd_slot_free(uint32_t slot);
  extern int  procd_thread_alloc(uint32_t *out_tslot);
  extern int  procd_thread_free(uint32_t tslot);

  static uint8_t g_shm[PROCD_SHM_BYTES] __attribute__((aligned(4096)));

  static int test_table_alloc_free(void) {
      procd_table_init(g_shm);
      uint32_t s = 0;
      if (procd_slot_alloc(&s) != 0) return 1;
      if (s == 0 || s >= PROCD_MAX_PROCS) return 2;
      if (procd_slot_free(s) != 0) return 3;
      return 0;
  }

  static int test_table_full(void) {
      procd_table_init(g_shm);
      uint32_t s = 0;
      int allocated = 0;
      for (int i = 0; i < PROCD_MAX_PROCS + 8; i++) {
          if (procd_slot_alloc(&s) == 0) allocated++;
      }
      if (allocated > PROCD_MAX_PROCS - 1) return 1; /* slot 0 reserved */
      if (procd_slot_alloc(&s) == 0) return 2;       /* must fail */
      return 0;
  }

  static int test_seqlock_round_trip(void) {
      proc_t p;
      memset(&p, 0, sizeof(p));
      p.tier = PROC_TIER_0;
      p.version = 0;
      for (int i = 0; i < 1000; i++) {
          procd_seqlock_begin(&p);
          p.tier = (i & 1) ? PROC_TIER_2 : PROC_TIER_1;
          procd_seqlock_end(&p);
          proc_tier_t t = procd_tier_load(&p);
          if (t != p.tier) return 1;
      }
      return 0;
  }

  int main(int argc, char *argv[]) {
      (void)argc; (void)argv;
      printf("[procd-unit] start\n");

      int rc;
      rc = test_table_alloc_free();
      printf("[procd-unit] %s test_table_alloc_free rc=%d\n",
             rc == 0 ? "PASS" : "FAIL", rc);
      if (rc) return 1;

      rc = test_table_full();
      printf("[procd-unit] %s test_table_full rc=%d\n",
             rc == 0 ? "PASS" : "FAIL", rc);
      if (rc) return 1;

      rc = test_seqlock_round_trip();
      printf("[procd-unit] %s test_seqlock_round_trip rc=%d\n",
             rc == 0 ? "PASS" : "FAIL", rc);
      if (rc) return 1;

      printf("[procd-unit] ALL PASS\n");
      while (1) /* keep alive so root sees the banner */ ;
  }
  ```

- [ ] **Step 3.2 · Build and verify the test FAILS to link**

  ```bash
  just build 2>&1 | tail -10
  ```

  Expected: linker error: undefined references to `procd_table_init`, `procd_slot_alloc`, etc. (RED · TDD).

- [ ] **Step 3.3 · Implement `src/procd/table.c`**

  ```c
  /* sotOs · procd · proc/thread slot allocator backed by SHM. */
  #include <string.h>
  #include <procd/proc.h>
  #include <procd/shm.h>

  static procd_shm_header_t *g_hdr;
  static proc_t   *g_procs;
  static thread_t *g_threads;
  static uint32_t  g_next_pid = 1;
  static uint32_t  g_next_tid = 1;

  void procd_table_init(void *shm_base) {
      g_hdr = (procd_shm_header_t *)shm_base;
      g_hdr->magic       = PROCD_SHM_MAGIC;
      g_hdr->abi_version = PROCD_ABI_VERSION;
      g_hdr->table_ofs   = 64;
      g_hdr->table_n     = PROCD_MAX_PROCS;
      g_hdr->thread_ofs  = 64 + sizeof(proc_t) * PROCD_MAX_PROCS;
      g_hdr->thread_n    = PROCD_MAX_THREADS;
      g_hdr->evring_ofs  = g_hdr->thread_ofs + sizeof(thread_t) * PROCD_MAX_THREADS;
      g_hdr->evring_n    = PROCD_EVENT_RING_N;
      g_hdr->scratch_ofs = g_hdr->evring_ofs + 16 + 24 * PROCD_EVENT_RING_N;
      g_hdr->scratch_size = PROCD_SHM_BYTES - g_hdr->scratch_ofs;

      g_procs   = (proc_t *)((uint8_t *)shm_base + g_hdr->table_ofs);
      g_threads = (thread_t *)((uint8_t *)shm_base + g_hdr->thread_ofs);

      memset(g_procs,   0, sizeof(proc_t)   * PROCD_MAX_PROCS);
      memset(g_threads, 0, sizeof(thread_t) * PROCD_MAX_THREADS);

      /* Slot 0 reserved · sentinels and "no parent" point here. */
      g_procs[0].state = PROC_STATE_DEAD;
      g_procs[0].slot  = 0;
  }

  int procd_slot_alloc(uint32_t *out_slot) {
      for (uint32_t i = 1; i < PROCD_MAX_PROCS; i++) {
          if (g_procs[i].state == PROC_STATE_FREE) {
              memset(&g_procs[i], 0, sizeof(proc_t));
              g_procs[i].slot     = i;
              g_procs[i].fake_pid = g_next_pid++;
              g_procs[i].state    = PROC_STATE_NASCENT;
              *out_slot = i;
              return 0;
          }
      }
      return -1; /* table full */
  }

  int procd_slot_free(uint32_t slot) {
      if (slot == 0 || slot >= PROCD_MAX_PROCS) return -1;
      memset(&g_procs[slot], 0, sizeof(proc_t));
      g_procs[slot].state = PROC_STATE_FREE;
      return 0;
  }

  int procd_thread_alloc(uint32_t *out_tslot) {
      for (uint32_t i = 1; i < PROCD_MAX_THREADS; i++) {
          if (g_threads[i].state == 0 && g_threads[i].tid == 0) {
              memset(&g_threads[i], 0, sizeof(thread_t));
              g_threads[i].tid    = g_next_tid++;
              g_threads[i].state  = 1; /* running */
              *out_tslot = i;
              return 0;
          }
      }
      return -1;
  }

  int procd_thread_free(uint32_t tslot) {
      if (tslot == 0 || tslot >= PROCD_MAX_THREADS) return -1;
      memset(&g_threads[tslot], 0, sizeof(thread_t));
      return 0;
  }

  proc_t *procd_table_get(uint32_t slot) {
      if (slot >= PROCD_MAX_PROCS) return NULL;
      return &g_procs[slot];
  }
  ```

- [ ] **Step 3.4 · Refactor procd to expose static library `sotos-procd-lib`**

  In `src/procd/CMakeLists.txt`, separate the library from the ELF so tests can link against it:

  ```cmake
  set(PROCD_LIB_SOURCES
      table.c
      shm_init.c)

  add_library(sotos-procd-lib STATIC ${PROCD_LIB_SOURCES})
  target_include_directories(sotos-procd-lib PUBLIC
      ${CMAKE_SOURCE_DIR}/include)
  target_link_libraries(sotos-procd-lib sel4 muslc)

  add_executable(sotOs-procd main.c)
  target_include_directories(sotOs-procd PRIVATE
      ${CMAKE_SOURCE_DIR}/include)
  target_link_libraries(sotOs-procd
      sotos-procd-lib
      sotos-string
      sel4 muslc sel4muslcsys sel4debug utils)
  ```

- [ ] **Step 3.5 · Implement `src/procd/shm_init.c`**

  ```c
  /* sotOs · procd · SHM region initialization at process start.
   *
   * In PR 3 the region is a static .bss buffer (single-process visibility).
   * PR 4 promotes it to a frame-backed mapping shared RO with subscribers.
   */
  #include <stdint.h>
  #include <procd/proc.h>
  #include <procd/shm.h>

  static uint8_t g_shm_buf[PROCD_SHM_BYTES] __attribute__((aligned(4096)));

  extern void procd_table_init(void *shm_base);

  void *procd_shm_init(void) {
      procd_table_init(g_shm_buf);
      return g_shm_buf;
  }
  ```

- [ ] **Step 3.6 · Wire shm init into procd main**

  Replace the `printf("[procd] abi v%u ...")` line in `src/procd/main.c` with:

  ```c
  extern void *procd_shm_init(void);
  void *shm = procd_shm_init();
  procd_shm_header_t *h = (procd_shm_header_t *)shm;
  printf("[procd] shm ready · base=%p magic=0x%lx abi=%u table_n=%u\n",
         shm, (unsigned long)h->magic, h->abi_version, h->table_n);
  ```

- [ ] **Step 3.7 · Wire procd_unit test ELF into build**

  In `src/test/CMakeLists.txt` (assuming the existing pattern adds executables), append:

  ```cmake
  add_executable(sotOs-procd-unit procd_unit.c)
  target_include_directories(sotOs-procd-unit PRIVATE
      ${CMAKE_SOURCE_DIR}/include)
  target_link_libraries(sotOs-procd-unit
      sotos-procd-lib
      sotos-string
      sel4 muslc sel4muslcsys sel4debug utils)
  ```

  And add `"$<TARGET_FILE:sotOs-procd-unit>"` to `src/root/CMakeLists.txt`'s `CHILD_BINS` + `MakeCPIO ... DEPENDS`.

- [ ] **Step 3.8 · Add procd-unit spawn in root**

  In `src/root/main.c`, after procd's Path D Phase 2, spawn procd-unit as a one-shot test (gated by `KernelDebugBuild`):

  ```c
  /* Run procd unit tests at boot · ELF prints PASS/FAIL lines that
   * smoke-procd.sh greps. Test ELF blocks forever after; that's fine,
   * root has already moved on. */
  sel4utils_process_t procd_unit_proc;
  memset(&procd_unit_proc, 0, sizeof(procd_unit_proc));
  sel4utils_process_config_t unit_cfg = process_config_default_simple(
      &env.simple, "sotOs-procd-unit", seL4_MaxPrio - 1);
  if (sel4utils_configure_process_custom(&procd_unit_proc, &env.vka,
                                          &env.vspace, unit_cfg) == 0) {
      char *unit_argv[1] = { "sotOs-procd-unit" };
      sel4utils_spawn_process_v(&procd_unit_proc, &env.vka, &env.vspace,
                                  1, unit_argv, 1);
      printf("[root] procd-unit spawned\n");
  }
  ```

- [ ] **Step 3.9 · Build**

  ```bash
  just build 2>&1 | tail -5
  ```

  Expected: clean. New artifacts: `sotos-procd-lib.a`, `sotOs-procd-unit`.

- [ ] **Step 3.10 · Write smoke-procd.sh**

  Create `scripts/smoke-procd.sh`:

  ```bash
  #!/bin/bash
  set -u
  ROOT="$(cd "$(dirname "$0")/.." && pwd)"
  LOG="$(mktemp -t sotos-smoke-procd-XXXXXX.log)"
  trap 'rm -f "$LOG"' EXIT

  KERNEL="$ROOT/build/images/kernel-x86_64-pc99"
  INITRD="$ROOT/build/images/sotOs-root-image-x86_64-pc99"

  timeout 60 qemu-system-x86_64 \
    -m 2048 -display none -serial stdio -enable-kvm -cpu host \
    -kernel "$KERNEL" -initrd "$INITRD" \
    -drive file="$ROOT/build/images/sotfs.img",format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    > "$LOG" 2>&1 || true

  declare -a CHECKS=(
    "PROCD·alive:\\[procd\\] alive · ep="
    "PROCD·shm:\\[procd\\] shm ready · base="
    "PROCD·unit·alloc_free:\\[procd-unit\\] PASS test_table_alloc_free"
    "PROCD·unit·table_full:\\[procd-unit\\] PASS test_table_full"
    "PROCD·unit·seqlock:\\[procd-unit\\] PASS test_seqlock_round_trip"
    "PROCD·unit·all:\\[procd-unit\\] ALL PASS"
  )

  fail=0
  for chk in "${CHECKS[@]}"; do
      lab="${chk%%:*}"
      pat="${chk#*:}"
      if grep -qE "$pat" "$LOG"; then
          echo "PASS · $lab"
      else
          echo "FAIL · $lab (pattern: $pat)"
          fail=1
      fi
  done
  exit $fail
  ```

  `chmod +x scripts/smoke-procd.sh`.

- [ ] **Step 3.11 · Run smoke-procd**

  ```bash
  bash scripts/smoke-procd.sh
  ```

  Expected: 6/6 PASS.

- [ ] **Step 3.12 · Run full smoke**

  ```bash
  just smoke 2>&1 | tail -5
  ```

  Expected: ≥47/47.

- [ ] **Step 3.13 · Commit + PR**

  ```bash
  git add include/procd/shm.h src/procd/ src/test/procd_unit.c src/test/CMakeLists.txt src/root/main.c src/root/CMakeLists.txt scripts/smoke-procd.sh
  git commit -m "$(cat <<'EOF'
  feat(procd): PR 3 · SHM region + seqlock + slot allocator

  - shm_init.c: 1 MiB region (static .bss for PR3; mapped frame in PR4)
  - table.c: proc/thread slot alloc/free, slot 0 reserved
  - procd_unit ELF: test_table_alloc_free, test_table_full,
    test_seqlock_round_trip
  - scripts/smoke-procd.sh: 6 checks, all gated through CPIO at boot

  Spec §4.3, §5.5.

  Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
  EOF
  )"
  git push -u origin HEAD
  gh pr create --title "feat(procd): PR 3 · SHM + seqlock + slot allocator"
  ```


## Task 4 · Event ring + NTF subscriber wiring (PR 4)

**Outcome:** procd publishes `procd_event_t` entries to a 1024-entry ring in SHM. Orch subscribes via a notification + maintains its own `tail_seq`, drains the ring, prints `[orch] procd-ev kind=0xNN slot=N seq=N`. Unit test for ring overflow + consumer-lag detection.

**Files:**
- Create: `src/procd/event_ring.c`
- Modify: `include/procd/events.h` (add ring API forward decls)
- Modify: `src/procd/table.c` (export `procd_table_get`)
- Modify: `src/procd/main.c` (publish a heartbeat event every loop tick during PR 4 dev mode)
- Modify: `src/test/procd_unit.c` (add `test_event_ring_overflow` + `test_event_ring_consumer_lag`)
- Modify: `src/root/main.c` (mint procd's notification EP into orch's CSpace; pass procd's SHM region RO into orch's vspace via frame caps)
- Modify: `src/orch/main.c` (add a polling thread or main-loop branch that drains procd's ring)
- Modify: `scripts/smoke-procd.sh` (add ring-overflow + orch-consumes checks)

- [ ] **Step 4.1 · Add ring API in `include/procd/events.h`**

  Append:

  ```c
  typedef struct {
      volatile uint64_t head_seq;       /* writer cursor; monotonic */
      uint64_t          _pad[7];        /* cacheline separation */
      procd_event_t     entries[PROCD_EVENT_RING_N];
  } procd_event_ring_t;

  void procd_event_ring_init(procd_event_ring_t *r);
  void procd_event_publish(procd_event_ring_t *r, uint32_t kind,
                           uint32_t slot, uint32_t extra32);
  /* Consumer-side: drain entries from *tail to ring->head_seq into *out_buf,
   * up to max_n. Returns count consumed. Sets *out_overflow=1 if the
   * consumer's tail fell more than N/2 entries behind (drop signaled). */
  uint32_t procd_event_drain(const procd_event_ring_t *r, uint64_t *tail,
                              procd_event_t *out_buf, uint32_t max_n,
                              int *out_overflow);
  ```

- [ ] **Step 4.2 · Implement `src/procd/event_ring.c`**

  ```c
  #include <string.h>
  #include <procd/events.h>
  #include <procd/shm.h>

  void procd_event_ring_init(procd_event_ring_t *r) {
      memset(r, 0, sizeof(*r));
  }

  void procd_event_publish(procd_event_ring_t *r, uint32_t kind,
                            uint32_t slot, uint32_t extra32) {
      uint64_t seq = __atomic_fetch_add(&r->head_seq, 1, __ATOMIC_ACQ_REL);
      procd_event_t *e = &r->entries[seq & (PROCD_EVENT_RING_N - 1)];
      e->seq     = seq;
      e->kind    = kind;
      e->slot    = slot;
      e->extra32 = extra32;
      e->_pad    = 0;
      __atomic_thread_fence(__ATOMIC_RELEASE);
  }

  uint32_t procd_event_drain(const procd_event_ring_t *r, uint64_t *tail,
                              procd_event_t *out_buf, uint32_t max_n,
                              int *out_overflow) {
      *out_overflow = 0;
      uint64_t head = __atomic_load_n(&r->head_seq, __ATOMIC_ACQUIRE);
      if (*tail > head) { *tail = head; return 0; }
      uint64_t lag = head - *tail;
      if (lag > PROCD_EVENT_RING_N / 2) {
          *out_overflow = 1;
          *tail = head - PROCD_EVENT_RING_N / 4;  /* drop oldest, keep recent */
      }
      uint32_t n = 0;
      while (*tail < head && n < max_n) {
          out_buf[n] = r->entries[*tail & (PROCD_EVENT_RING_N - 1)];
          (*tail)++;
          n++;
      }
      return n;
  }
  ```

  Add `event_ring.c` to `PROCD_LIB_SOURCES` in `src/procd/CMakeLists.txt`.

- [ ] **Step 4.3 · Allocate ring inside SHM, expose accessor**

  In `src/procd/shm_init.c`, after `procd_table_init(...)`, compute the ring address and initialize it:

  ```c
  procd_event_ring_t *ring = (procd_event_ring_t *)((uint8_t *)g_shm_buf + g_hdr->evring_ofs);
  procd_event_ring_init(ring);
  ```

  Export a getter:

  ```c
  procd_event_ring_t *procd_shm_ring(void) { return ring; }
  ```

  (Declare it in `include/procd/events.h`.)

- [ ] **Step 4.4 · Add ring unit tests in `procd_unit.c`**

  ```c
  static int test_event_ring_overflow(void) {
      procd_event_ring_t r;
      procd_event_ring_init(&r);
      for (uint32_t i = 0; i < PROCD_EVENT_RING_N + 100; i++)
          procd_event_publish(&r, PROCD_EV_PROC_BORN, i, 0);
      procd_event_t buf[32];
      uint64_t tail = 0;
      int overflow = 0;
      procd_event_drain(&r, &tail, buf, 32, &overflow);
      return overflow ? 0 : 1;
  }
  ```

  Add a call in `main()` after the seqlock test (mirror the existing pattern).

- [ ] **Step 4.5 · Plumb procd's notification + SHM frame caps to orch (root)**

  In `src/root/main.c`, after spawning procd, before spawning orch:
  1. `vka_alloc_notification(&env.vka, &procd_ntf_obj)` · the orch-subscriber notification.
  2. Mint into procd's CSpace as `procd_ntf_slot` (procd will Signal it).
  3. Reserve a 1 MiB virtual range in procd's vspace and map physical frames there (use `sel4utils_reserve_range_no_alloc` + `sel4utils_map_pages`). Pass the base vaddr to procd via argv[2].
  4. For orch: copy the frame caps with RO rights into orch's CSpace; record the base vaddr in `orch_bootstrap_info_t` as `procd_shm_base`. Also mint the procd notification into orch's CSpace as a Receive-only Signal target.

  (Concrete code spans ~80 LOC; mirror the existing phantom event-EP mint plus the BOOTSTRAP delegated-untyped pattern used for orch's allocman pool. See `src/root/bootstrap.c:58` for `sotos_spawn_child` and the existing orch BOOTSTRAP message wiring at `src/root/main.c:262`.)

- [ ] **Step 4.6 · Add orch consumer in `src/orch/main.c`**

  Add a polling branch (or a dedicated sotguard-pump-style thread). On each pass:

  ```c
  if (g_bs.procd_ring != NULL) {
      procd_event_t buf[16];
      int overflow = 0;
      uint32_t n = procd_event_drain(g_bs.procd_ring, &g_procd_tail,
                                       buf, 16, &overflow);
      for (uint32_t i = 0; i < n; i++) {
          printf("[orch] procd-ev kind=0x%02x slot=%u seq=%lu\n",
                 buf[i].kind, buf[i].slot, (unsigned long)buf[i].seq);
      }
      if (overflow) printf("[orch] procd ring overflow · lag drop\n");
  }
  ```

- [ ] **Step 4.7 · Have procd publish a smoke marker**

  In `src/procd/main.c`, just before the `seL4_Yield` idle loop, publish one event so orch can confirm the channel works end-to-end:

  ```c
  extern procd_event_ring_t *procd_shm_ring(void);
  procd_event_publish(procd_shm_ring(), PROCD_EV_PROC_BORN, 0, 0xC0FFEE);
  ```

- [ ] **Step 4.8 · Update smoke-procd.sh checks**

  Add to `CHECKS`:

  ```bash
  "PROCD·ring·unit:\\[procd-unit\\] PASS test_event_ring_overflow"
  "PROCD·ring·e2e:\\[orch\\] procd-ev kind=0x10 slot=0 seq=0"
  ```

- [ ] **Step 4.9 · Build + smoke + commit**

  ```bash
  just build && just smoke && bash scripts/smoke-procd.sh
  ```

  Expected: smoke ≥47/47 plus 8/8 procd-smoke. Commit per Task 1 pattern with title `feat(procd): PR 4 · event ring + orch consumer NTF wiring`.


## Task 5 · OP_SPAWN migration — Crossing of the Rubicon (PR 5)

> **⚠️ HIGH-RISK PR.** procd becomes load-bearing. Once `PROCD_TAKEOVER_SPAWN=ON`, orch no longer creates sotboxes on its own. A regression here breaks the whole demo.

**Outcome:** orch's internal `sotbox_init` becomes a `seL4_Call(procd_ep, OP_SPAWN, ...)`. procd does the actual sel4utils_configure_process + cspace setup + entry resume, fills the proc_t in SHM, publishes `PROCD_EV_PROC_BORN`. The agent_deception.py demo runs unchanged.

**Files:**
- Create: `src/procd/handlers_lifecycle.c` (PR 5 covers `OP_SPAWN` only; `OP_FORK`/`OP_EXEC`/`OP_EXIT`/`OP_WAIT` come in PR 6/7)
- Create: `src/orch/procd_client.c` (wrap the seL4_Call for orch's callers)
- Modify: `src/procd/main.c` (replace idle loop with `seL4_Recv` dispatcher)
- Modify: `src/orch/spawn.c` (delegate `sotbox_init` to procd when `PROCD_TAKEOVER_SPAWN=ON`)
- Modify: `src/orch/main.c` (pass procd_ep into the spawn path)
- Modify: `src/orch/CMakeLists.txt` (link `sotos-procd-lib` for SHM access; add the takeover option)
- Modify: `easy-settings.cmake` (add `set(PROCD_TAKEOVER_SPAWN ON CACHE BOOL "")` after baseline tests pass)

- [ ] **Step 5.1 · Add the build option `PROCD_TAKEOVER_SPAWN` (default OFF)**

  In `src/CMakeLists.txt` above `add_subdirectory(procd)`:

  ```cmake
  option(PROCD_TAKEOVER_SPAWN "Route sotbox spawn through procd OP_SPAWN" OFF)
  if(PROCD_TAKEOVER_SPAWN)
      add_compile_definitions(PROCD_TAKEOVER_SPAWN=1)
  endif()
  ```

- [ ] **Step 5.2 · procd dispatcher loop · accept `OP_SPAWN`**

  Replace `src/procd/main.c`'s idle loop with:

  ```c
  while (1) {
      seL4_MessageInfo_t info = seL4_Recv(listen_ep, NULL);
      seL4_Word op   = seL4_GetMR(0);
      seL4_Word len  = seL4_MessageInfo_get_length(info);
      (void)len;

      procd_request_t req;
      /* IPC layout: MR[0]=op, MR[1..]=opaque payload pointer (caller's vspace).
       * Since caller and procd may not share vspace, copy via shared scratch
       * region: caller writes its request_t into SHM scratch, passes offset. */
      uint64_t scratch_ofs = seL4_GetMR(1);
      memcpy(&req, ((uint8_t *)procd_shm_init() /* base */) +
                   ((procd_shm_header_t *)procd_shm_init())->scratch_ofs + scratch_ofs,
                   sizeof(req));

      procd_reply_t rep = { .result = -38 /* -ENOSYS */, .out_slot = 0 };

      switch (op) {
          case PROCD_OP_SPAWN: rep = procd_handle_spawn(&req); break;
          /* PR 6+ wire more ops here */
      }

      seL4_SetMR(0, (seL4_Word)rep.result);
      seL4_SetMR(1, (seL4_Word)rep.out_slot);
      seL4_SetMR(2, rep.out_extra);
      seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 3));
  }
  ```

  (Note: simplification of the scratch addressing for PR 5 · refined in PR 6 when more ops land.)

- [ ] **Step 5.3 · Implement `procd_handle_spawn` in `src/procd/handlers_lifecycle.c`**

  The actual implementation needs the existing `sotbox_init` logic from `src/orch/spawn.c` lifted into procd. Steps:

  1. `procd_slot_alloc(&slot)` → fail with `-EAGAIN` + publish `PROCD_EV_TABLE_FULL` on overflow.
  2. Locate ELF bytes via the CPIO archive symbol (link against the same `_cpio_archive` symbol orch uses; declare it as `extern char _cpio_archive[]`).
  3. `sel4utils_configure_process_custom` for the new sotbox process · CSpace size, VSpace root, allocman pool.
  4. Map the sotbox's IPC buffer + entry stack + initial pages (eager).
  5. Mint the shared fault EP from orch (passed in at procd boot via argv) into the sotbox's CSpace, badged by `slot + 1`.
  6. Fill `proc_t` fields under seqlock: `tcb_root`, `cspace_root`, `vspace_root`, `fault_ep_badged`, `ipc_buffer`, `fake_pid`, `tier = req.spawn.initial_tier`, functors via `procd_default_functor_for_tier[tier]`, `state = PROC_STATE_RUNNING`, `birth_tsc = current_tsc()`, `pledge_mask = req.spawn.initial_pledge`.
  7. `sel4utils_spawn_process_v` with argv blob copied from scratch.
  8. `procd_event_publish(PROCD_EV_PROC_BORN, slot, fake_pid)`.
  9. `seL4_Signal(orch_subscriber_ntf)`.
  10. Return `{.result = (int32_t)slot, .out_slot = slot, .out_extra = fake_pid}`.

  (The signature is `procd_reply_t procd_handle_spawn(const procd_request_t *req);` · about 200 LOC. Lift verbatim from `src/orch/spawn.c:sotbox_init` and adapt the env binding · procd's own `env_t` is built once at procd startup with the BOOTSTRAP-style delegated untypeds from root.)

- [ ] **Step 5.4 · Orch-side helper `src/orch/procd_client.c`**

  ```c
  /* sotOs · orch · procd RPC client. */
  #include <string.h>
  #include <sel4/sel4.h>
  #include <procd/proto.h>

  /* Caller fills these via the bootstrap message from root. */
  extern seL4_CPtr g_procd_ep;
  extern void    *g_procd_shm_base;
  extern uint32_t g_procd_scratch_cursor;

  int orch_procd_spawn(uint64_t elf_offset, uint32_t elf_size,
                        const char *const argv[], int argc,
                        proc_tier_t initial_tier, uint64_t pledge,
                        uint32_t *out_slot, uint32_t *out_fake_pid)
  {
      procd_request_t req;
      memset(&req, 0, sizeof(req));
      req.op = PROCD_OP_SPAWN;
      req.spawn.elf_offset_in_cpio = elf_offset;
      req.spawn.elf_size           = elf_size;
      req.spawn.argv_count         = argc;
      req.spawn.initial_pledge     = pledge;
      req.spawn.initial_tier       = initial_tier;
      /* Pack argv strings into scratch · contiguous, NUL-terminated. */
      uint8_t *scratch = (uint8_t *)g_procd_shm_base +
          ((procd_shm_header_t *)g_procd_shm_base)->scratch_ofs;
      uint32_t blob_ofs = g_procd_scratch_cursor;
      for (int i = 0; i < argc; i++) {
          size_t l = strlen(argv[i]) + 1;
          memcpy(scratch + g_procd_scratch_cursor, argv[i], l);
          g_procd_scratch_cursor += l;
      }
      req.spawn.argv_blob_offset = blob_ofs;

      /* Write request_t into scratch + advance cursor. */
      uint32_t req_ofs = g_procd_scratch_cursor;
      memcpy(scratch + req_ofs, &req, sizeof(req));
      g_procd_scratch_cursor += sizeof(req);

      seL4_SetMR(0, PROCD_OP_SPAWN);
      seL4_SetMR(1, req_ofs);
      seL4_MessageInfo_t r = seL4_Call(g_procd_ep,
          seL4_MessageInfo_new(0, 0, 0, 2));
      (void)r;
      int32_t result = (int32_t)seL4_GetMR(0);
      if (out_slot)     *out_slot     = (uint32_t)seL4_GetMR(1);
      if (out_fake_pid) *out_fake_pid = (uint32_t)seL4_GetMR(2);
      return result;
  }
  ```

- [ ] **Step 5.5 · Wire orch's `sotbox_init` to call procd**

  In `src/orch/spawn.c`, at the top of `sotbox_init`:

  ```c
  #ifdef PROCD_TAKEOVER_SPAWN
      uint32_t slot = 0, fake_pid = 0;
      int rc = orch_procd_spawn(elf_offset, elf_size, argv, argc,
                                 PROC_TIER_0, pledge_mask, &slot, &fake_pid);
      if (rc < 0) {
          printf("[orch] procd OP_SPAWN failed rc=%d\n", rc);
          return rc;
      }
      printf("[orch] procd spawned slot=%u fake_pid=%u\n", slot, fake_pid);
      return 0;
  #else
      /* legacy in-orch path · kept until PR 7 lands */
      /* ... existing implementation ... */
  #endif
  ```

  The legacy path must remain intact so toggling `PROCD_TAKEOVER_SPAWN=OFF` reverts to the old behavior with a single rebuild.

- [ ] **Step 5.6 · First test with `PROCD_TAKEOVER_SPAWN=OFF`**

  Confirm no regression:

  ```bash
  cmake -B build -DPROCD_TAKEOVER_SPAWN=OFF
  just build && just smoke && bash scripts/smoke-procd.sh
  ```

  Smoke 47+/47+ expected · because the new code is compiled out.

- [ ] **Step 5.7 · Now flip the option ON**

  ```bash
  cmake -B build -DPROCD_TAKEOVER_SPAWN=ON
  just build && just smoke
  ```

  Expected: smoke ≥47/47. The new check should now show `[orch] procd spawned slot=1 fake_pid=1` somewhere in the boot log; add a smoke check `PROCD·spawn-takeover:\\[orch\\] procd spawned slot=`.

- [ ] **Step 5.8 · Regression-test the demo manually**

  ```bash
  just run
  # at sotos> :
  inject-script /agent_deception.py
  ```

  All 5 stages must reach `[+] Agent script complete`. Operator log must show `[procd] EV_PROC_BORN` events for every sotbox creation.

- [ ] **Step 5.9 · Commit + PR (titled to call out the risk)**

  Title: `feat(procd): PR 5 · CROSSING-OF-RUBICON · OP_SPAWN migrated to procd`. Body mentions: "PROCD_TAKEOVER_SPAWN flipped ON; legacy orch spawn path kept compiled out for one revert distance until PR 7 lands."


## Task 6 · OP_FORK + OP_EXIT + OP_WAIT + zombies (PR 6)

**Outcome:** Fork, exit, wait4 path moves into procd. Zombie state observable via `PROCD_EV_PROC_EXITED` and reaped via `PROCD_EV_PROC_REAPED`. Parent's `wait4` returns when child publishes SIGCHLD event. Existing `agent_deception.py` continues to work.

**Files:**
- Modify: `src/procd/handlers_lifecycle.c` (add `procd_handle_fork`, `procd_handle_exit`, `procd_handle_wait`)
- Modify: `src/procd/main.c` (dispatch new ops)
- Modify: `src/orch/procd_client.c` (add `orch_procd_fork`, `orch_procd_exit`, `orch_procd_wait`)
- Modify: `src/orch/fork.c` (gate behind `PROCD_TAKEOVER_SPAWN` like spawn.c · delegate to procd)
- Modify: `src/lucas/handlers_proc.c` (route exit/wait4 syscalls to procd helpers)
- Modify: `scripts/smoke-procd.sh` (add fork/wait checks)
- Create: `src/test/sotOs-procd-fork-test/main.c` (test program: fork; child exits 42; parent wait4 → expect 42)

- [ ] **Step 6.1 · Add `procd_handle_fork`**

  Logic: lookup `parent = procd_table_get(req.caller_slot)`, `procd_slot_alloc(&child_slot)`. Eager-copy the parent's vspace via the existing `orch/fork.c` helpers (move them into procd as static functions). New child gets a badged copy of the shared fault EP (`badge = child_slot + 1`). Set child's user context: copy parent's registers, override `rax = 0` (child's fork return), `rip += 2` (advance past the syscall instr). `proc_t.ppid = parent->fake_pid`, `state = RUNNING`. Publish `PROCD_EV_PROC_BORN(child_slot, fake_pid)`. Return `(int32_t)child_slot` to parent.

- [ ] **Step 6.2 · Add `procd_handle_exit`**

  Mark `p->state = ZOMBIE`, `p->exit_code = req.exit.exit_status`. If `p->ppid != 0`, publish `PROCD_EV_SIGCHLD(ppid_slot, p->slot, exit_code)`. Otherwise reparent to slot 1 (init) per spec §7.6. Publish `PROCD_EV_PROC_EXITED(slot, exit_code)`. Do NOT free seL4 caps yet — wait for `wait4` reap.

- [ ] **Step 6.3 · Add `procd_handle_wait`**

  Pseudo:
  ```
  candidates = procs whose ppid == caller->fake_pid (and match req.wait.which)
  for c in candidates:
    if c->state == ZOMBIE:
        result   = c->slot
        out_extra = (uint64_t)c->exit_code
        c->state = DEAD
        schedule_reap(c)  /* free TCB/CSpace/VSpace caps + procd_slot_free in PR8 cleanup */
        publish(PROCD_EV_PROC_REAPED, c->slot, c->exit_code)
        return reply
  if options & WNOHANG: return {result = 0}
  /* otherwise: save reply cap, mark caller blocked on wait; SIGCHLD handler
   * matches it and replies. */
  ```

  For the blocked-wait path, store the reply cap in a small bounded array (`g_pending_waits[16]`) keyed by `caller_slot`. The SIGCHLD publisher walks the array; if a matching wait exists, build the reply and `seL4_Reply` directly from procd to the waiting caller.

- [ ] **Step 6.4 · Wire lucas's `exit_group`/`wait4` handlers**

  In `src/lucas/handlers_proc.c`, replace the existing `exit_group` and `wait4` syscall implementations with calls to `lucas_procd_exit(...)` / `lucas_procd_wait(...)` (new wrappers in `src/lucas/procd_client.c`, mirror of `src/orch/procd_client.c` but linking against the same SHM region for the request scratch — lucas already has `procd_ep_slot` because root mints it into lucas's CSpace at spawn time).

  Specifically: the existing `case __NR_exit_group:` branch ends with `seL4_TCB_Suspend(st->client_tcb); return EXIT_TERMINATE;` — replace with `lucas_procd_exit(st->slot, rax_arg)` first.

- [ ] **Step 6.5 · Fork test program**

  Create `src/test/sotOs-procd-fork-test/main.c`:

  ```c
  #include <stdio.h>
  #include <unistd.h>
  #include <sys/wait.h>
  int main(void) {
      pid_t pid = fork();
      if (pid == 0) {
          printf("[fork-test] child alive pid=%d\n", (int)getpid());
          _exit(42);
      }
      int status = 0;
      pid_t r = wait(&status);
      printf("[fork-test] parent wait=%d status=%d exited=%d\n",
             (int)r, status, WEXITSTATUS(status));
      return WEXITSTATUS(status) == 42 ? 0 : 1;
  }
  ```

  Build as a musl-static Linux ELF (mirror `LUCAS_HELLO_BIN` pattern in `src/CMakeLists.txt`). Bundle into the CPIO so `inject-script` can run it.

- [ ] **Step 6.6 · smoke-procd.sh additions**

  ```bash
  "PROCD·fork·born:\\[procd\\] EV_PROC_BORN slot=[0-9]+ ppid="
  "PROCD·fork·child:\\[fork-test\\] child alive pid="
  "PROCD·fork·wait:\\[fork-test\\] parent wait=[0-9]+ status=.* exited=42"
  ```

  Add an `inject-script /procd-fork-test` line to the boot demo script (see existing `scripts/demo/agent_deception.py` pattern for the inject-script command).

- [ ] **Step 6.7 · Build + smoke + manual demo regression**

  `just build && just smoke && bash scripts/smoke-procd.sh`. Run `inject-script /agent_deception.py` manually — expect all 5 stages still working, plus `[procd] EV_PROC_EXITED` events at every sotbox teardown.

- [ ] **Step 6.8 · Commit + PR**

  Title `feat(procd): PR 6 · OP_FORK + OP_EXIT + OP_WAIT + zombies`.


## Task 7 · OP_EXEC migration (PR 7)

**Outcome:** `execve()` syscall in LUCAS reaches procd. procd replaces the calling process's vspace contents with the new ELF, keeping the same `proc_t` slot (pid is preserved per POSIX). Legacy in-orch spawn path can finally be deleted; legacy in-orch fork/execve paths deleted too. Demo `inject-script /agent_deception.py` keeps running.

**Files:**
- Modify: `src/procd/handlers_lifecycle.c` (`procd_handle_exec`)
- Modify: `src/procd/main.c` (dispatch `PROCD_OP_EXEC`)
- Modify: `src/orch/procd_client.c` (add `orch_procd_exec`)
- Delete: `src/orch/spawn.c` legacy non-takeover branch (now that all paths are PROCD_TAKEOVER_SPAWN-ON)
- Delete: `src/orch/fork.c` legacy non-takeover branch
- Delete: `src/orch/execve.c` legacy non-takeover branch
- Delete: `easy-settings.cmake`'s `PROCD_TAKEOVER_SPAWN` option (path consolidated, unconditional from now on)
- Modify: `src/lucas/handlers_proc.c` (route `execve` to procd)

- [ ] **Step 7.1 · Implement `procd_handle_exec`**

  Pseudo:
  ```
  p = procd_table_get(req.caller_slot)
  if p == NULL || p->state != RUNNING: return -ESRCH
  if p->tier == TIER_3:               return -EPERM
  /* tear down old vspace mappings but KEEP the same TCB + slot. */
  unmap_all_user_pages(p)
  parse ELF from CPIO at req.exec.elf_offset
  map PT_LOAD segments into p->vspace_root
  set p->tcb_root entry point + stack to the new ELF entry
  rebuild initial argv/envp/auxv on stack
  seL4_TCB_Resume(p->tcb_root)
  publish(PROCD_EV_EXEC_OK, p->slot, 0)
  return 0
  ```

  Most code lifts from `src/orch/execve.c` verbatim · adapt the env binding to procd's local `env_t`.

- [ ] **Step 7.2 · Update lucas execve handler**

  In `src/lucas/handlers_proc.c`, replace the existing execve syscall path with `lucas_procd_exec(slot, elf_offset, elf_size, argv_blob_ofs, ...)`. The handler resolves the path → CPIO entry (existing `lucas_resolve_cpio_path` helper or equivalent), serializes argv/envp into the procd scratch region, then calls.

- [ ] **Step 7.3 · Drop legacy spawn/fork/execve branches**

  In `src/orch/spawn.c`, `src/orch/fork.c`, `src/orch/execve.c`: delete the `#else` branches preserved in PRs 5–6. Result: each file becomes a thin trampoline forwarding to procd, or is deleted outright if no callers remain.

- [ ] **Step 7.4 · Remove the takeover option**

  In `src/CMakeLists.txt`: remove the `option(PROCD_TAKEOVER_SPAWN ...)` block. In `src/orch/spawn.c` etc.: remove the `#ifdef PROCD_TAKEOVER_SPAWN` guards.

- [ ] **Step 7.5 · busybox-via-execve smoke**

  Create or extend a smoke test that runs `busybox sh -c "echo hello"` through inject-script. Verify:
  - `[procd] EV_PROC_BORN` for the sh process
  - `[procd] EV_EXEC_OK slot=N` for busybox replacing the parent's image
  - `hello` appears in serial output
  - `[procd] EV_PROC_EXITED slot=N` on completion

- [ ] **Step 7.6 · Build + smoke + commit**

  Title `feat(procd): PR 7 · OP_EXEC migrated · legacy orch spawn/fork/execve paths deleted`.

---

## Task 8 · OP_CLONE thread path + OP_THREAD_EXIT (PR 8)

**Outcome:** `pthread_create` in LUCAS routes through procd. procd allocates a `thread_t`, allocates a TCB sharing the parent's CSpace+VSpace, computes the new IPC buffer vaddr from `THREAD_IPC_BASE + parent->n_threads * THREAD_IPC_STRIDE`, sets TLS via `seL4_TCB_SetTLSBase`, resumes. `pthread_join` works.

**Files:**
- Create: `src/procd/handlers_clone.c` (PR 8 covers `CLONE_VM|CLONE_THREAD|CLONE_SETTLS|CLONE_CHILD_CLEARTID|CLONE_PARENT_SETTID` only · rest in PR 14)
- Modify: `src/procd/main.c` (dispatch `PROCD_OP_CLONE`, `PROCD_OP_THREAD_EXIT`)
- Modify: `src/orch/procd_client.c` (add wrappers)
- Modify: `src/lucas/threading.c` (current `lucas_handle_clone_vm_thread` routes via procd; the futex queue stays put)

- [ ] **Step 8.1 · Move `clone(CLONE_VM|CLONE_THREAD)` impl from lucas/threading.c into procd**

  The existing lucas/threading.c lines that do `seL4_TCB_Configure(new_tcb, ...)` + `seL4_TCB_SetTLSBase` + register-write + Resume — lift those into `procd_handle_clone(req)` (thread path). lucas/threading.c retains the futex waiter queue (stays client-vspace-local) but the TCB allocation moves to procd.

- [ ] **Step 8.2 · Sanity-check the unsupported flags**

  ```c
  if (req->clone.flags & (CLONE_SYSVSEM | CLONE_NEWPID | CLONE_NEWUSER |
                          CLONE_NEWNS  | CLONE_NEWNET | CLONE_NEWIPC  |
                          CLONE_NEWUTS | CLONE_PTRACE)) {
      procd_event_publish(g_ring, PROCD_EV_CLONE_FLAG_ENOSYS,
                           req->caller_slot, (uint32_t)req->clone.flags);
      return (procd_reply_t){ .result = -38 /* -ENOSYS */ };
  }
  ```

- [ ] **Step 8.3 · pthread smoke**

  The CPIO already includes `sotOs-lucas-pthread-test` (see existing `LUCAS_PTHREAD_BIN` in root/CMakeLists.txt). Inject-script it: verify the existing `[*] thread says hello` lines still appear AND verify `[procd] EV_THREAD_BORN` fires for each pthread.

- [ ] **Step 8.4 · OP_THREAD_EXIT cleanup**

  When a thread's TCB faults to procd with the exit_thread syscall, procd:
  1. If `t->clear_tid_ptr != 0`: write `0` to that user vaddr (via `seL4_X86_Page_Unmap` round-trip or a sotbox helper that pokes a known mapped frame), then `futex_wake(t->clear_tid_ptr, 1)` via the lucas-side futex queue (procd's reply triggers lucas to wake).
  2. If `t->robust_list_head != 0`: defer the robust-list walk to PR 13.
  3. `seL4_TCB_Suspend(t->tcb)` then `vka_free_tcb(...)`.
  4. `parent->n_threads--`. If `n_threads == 0` and proc state is implicitly exiting, route to `procd_handle_exit`.
  5. Publish `PROCD_EV_THREAD_EXITED(parent_slot, t->tid)`.

- [ ] **Step 8.5 · Build + smoke + commit**

  Title `feat(procd): PR 8 · OP_CLONE thread + OP_THREAD_EXIT · pthread via procd`.

---

## Task 9 · OP_SETSID + OP_SETPGID + OP_GETPGID (PR 9)

**Outcome:** Linux process groups + sessions work. busybox `setsid sh -c "..."` runs and the child is in a new session/group. Necessary precondition for Wine and shell job control.

**Files:**
- Create: `src/procd/handlers_groups.c`
- Modify: `src/procd/main.c` (dispatch the 3 new ops)
- Modify: `src/orch/procd_client.c` + `src/lucas/procd_client.c` (helpers)
- Modify: `src/lucas/handlers_proc.c` (route setsid/setpgid/getpgid syscalls)

- [ ] **Step 9.1 · Implement the 3 handlers**

  ```c
  procd_reply_t procd_handle_setsid(const procd_request_t *req) {
      proc_t *p = procd_table_get(req->caller_slot);
      if (!p) return (procd_reply_t){ .result = -3 /* -ESRCH */ };
      if (p->pgid == p->fake_pid && p->sid == p->fake_pid)
          return (procd_reply_t){ .result = -1 /* -EPERM */ };
      procd_seqlock_begin(p);
      p->sid  = p->fake_pid;
      p->pgid = p->fake_pid;
      procd_seqlock_end(p);
      return (procd_reply_t){ .result = (int32_t)p->sid };
  }

  procd_reply_t procd_handle_setpgid(const procd_request_t *req) {
      /* req->raw[0..3] = target_pid (0 == caller), req->raw[4..7] = new_pgid (0 == target_pid) */
      uint32_t target_pid = *(uint32_t *)&req->raw[0];
      uint32_t new_pgid   = *(uint32_t *)&req->raw[4];
      proc_t *caller = procd_table_get(req->caller_slot);
      if (!caller) return (procd_reply_t){ .result = -3 };
      proc_t *target = (target_pid == 0) ? caller
                                          : procd_lookup_by_fake_pid(target_pid);
      if (!target) return (procd_reply_t){ .result = -3 };
      uint32_t pgid = (new_pgid == 0) ? target->fake_pid : new_pgid;
      procd_seqlock_begin(target);
      target->pgid = pgid;
      procd_seqlock_end(target);
      return (procd_reply_t){ .result = 0 };
  }

  procd_reply_t procd_handle_getpgid(const procd_request_t *req) {
      uint32_t target_pid = *(uint32_t *)&req->raw[0];
      proc_t *caller = procd_table_get(req->caller_slot);
      if (!caller) return (procd_reply_t){ .result = -3 };
      proc_t *target = (target_pid == 0) ? caller
                                          : procd_lookup_by_fake_pid(target_pid);
      if (!target) return (procd_reply_t){ .result = -3 };
      return (procd_reply_t){ .result = (int32_t)target->pgid };
  }
  ```

- [ ] **Step 9.2 · Lucas-side wrappers**

  Add to `src/lucas/handlers_proc.c`:

  ```c
  case __NR_setsid:   rax = lucas_procd_setsid(st->slot); break;
  case __NR_setpgid:  rax = lucas_procd_setpgid(st->slot, /*pid=*/regs.rdi, /*pgid=*/regs.rsi); break;
  case __NR_getpgid:  rax = lucas_procd_getpgid(st->slot, regs.rdi); break;
  case __NR_getpgrp:  rax = lucas_procd_getpgid(st->slot, 0); break; /* getpgrp == getpgid(0) */
  ```

- [ ] **Step 9.3 · smoke-procd.sh**

  Add a test program `src/test/sotOs-procd-pg-test/main.c`:

  ```c
  #include <stdio.h>
  #include <unistd.h>
  int main(void) {
      pid_t sid_before = getpgrp();
      pid_t sid_after  = setsid();
      pid_t pgid       = getpgid(0);
      printf("[pg-test] sid_before=%d sid_after=%d pgid=%d\n",
             (int)sid_before, (int)sid_after, (int)pgid);
      return (sid_after > 0 && pgid == sid_after) ? 0 : 1;
  }
  ```

  Smoke check: `"PROCD·groups:\\[pg-test\\] sid_before=.* sid_after=[0-9]+ pgid=\\1"`.

- [ ] **Step 9.4 · Build + smoke + commit**

  Title `feat(procd): PR 9 · OP_SETSID + OP_SETPGID + OP_GETPGID · process groups`.


## Task 10 · OP_SET_TIER + functor table + sentinel→procd wiring (PR 10)

> **⚠️ DEMO-AFFECTING.** This PR is the one that changes how the deception demo works internally. Existing `[sentinel-ext] promoting pid=N to Tier 1` lines get replaced by `[procd] EV_TIER_CHANGED slot=N old=0 new=1` + `[procd] EV_FUNCTOR_REBOUND slot=N fs=ghost net=identity`. The demo must continue passing.

**Outcome:** Sentinel (in-orch and external) sends `OP_SET_TIER` to procd instead of mutating sotbox flags directly. procd applies the seqlock update, copies the default functor binding, publishes events. Lucas's tier-aware handlers read tier via `procd_tier_load(proc_t*)` instead of `st->is_ghost`/`st->is_shadow`. The agent_deception.py demo's stages 3-5 still trigger the same operator-visible behavior.

**Files:**
- Create: `src/procd/handlers_policy.c`
- Modify: `src/procd/main.c` (dispatch the policy ops)
- Modify: `src/sentinel/main.c` (replace direct orch IPC `ORCH_OP_PROMOTE_TIER` callback with `seL4_Call(procd_ep, OP_SET_TIER)`); root mints procd's EP into sentinel's CSpace (badged with `BADGE_SENTINEL`)
- Modify: `src/orch/sentinel.c` (the in-orch sentinel) → also call procd
- Modify: `src/lucas/state.h` (drop `is_ghost`/`is_shadow` fields, add `slot` field if missing, add inlines `lucas_tier(st)` reading via SHM seqlock)
- Modify: All lucas handlers that read `st->is_ghost`/`st->is_shadow` → use `lucas_tier(st)` instead
- Modify: `src/root/main.c` (mint procd EP into sentinel + orch CSpaces with `BADGE_SENTINEL` so procd can validate the OP_SET_TIER caller)

- [ ] **Step 10.1 · `procd_handle_set_tier`**

  ```c
  procd_reply_t procd_handle_set_tier(seL4_Word badge, const procd_request_t *req) {
      if (badge != BADGE_SENTINEL) {
          procd_event_publish(g_ring, PROCD_EV_BADGE_REJECT,
                               req->caller_slot, PROCD_OP_SET_TIER);
          return (procd_reply_t){ .result = -1 /* -EPERM */ };
      }
      proc_t *p = procd_table_get(req->set_tier.target_slot);
      if (!p || p->state != PROC_STATE_RUNNING)
          return (procd_reply_t){ .result = -3 /* -ESRCH */ };
      uint32_t new_tier = req->set_tier.new_tier;
      if (new_tier > PROC_TIER_3)
          return (procd_reply_t){ .result = -22 /* -EINVAL */ };
      proc_tier_t old = p->tier;
      procd_seqlock_begin(p);
      p->tier         = (proc_tier_t)new_tier;
      p->functor_fs   = procd_default_functor_for_tier[new_tier].fs;
      p->functor_net  = procd_default_functor_for_tier[new_tier].net;
      p->functor_proc = procd_default_functor_for_tier[new_tier].proc;
      procd_seqlock_end(p);
      procd_event_publish(g_ring, PROCD_EV_TIER_CHANGED,
                           p->slot, ((uint32_t)old << 16) | new_tier);
      procd_event_publish(g_ring, PROCD_EV_FUNCTOR_REBOUND, p->slot,
                           (uint32_t)((p->functor_fs   << 16) |
                                       (p->functor_net  << 8)  |
                                        p->functor_proc));
      return (procd_reply_t){ .result = 0, .out_slot = p->slot };
  }
  ```

- [ ] **Step 10.2 · `procd_handle_rebind_functor`**

  Same pattern as SET_TIER but mutates `functor_*` without touching `tier`. Badge check + seqlock + publish `PROCD_EV_FUNCTOR_REBOUND`.

- [ ] **Step 10.3 · Sentinel-ext: replace orch callback with procd call**

  In `src/sentinel/main.c`, around the existing `seL4_Call(orch_ep, ...)` that fires `ORCH_OP_PROMOTE_TIER`:

  Before:
  ```c
  seL4_SetMR(0, pid);
  seL4_SetMR(1, target_tier);
  seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_PROMOTE_TIER, 0, 0, 2);
  seL4_Call(orch_ep, info);
  ```

  After:
  ```c
  /* Sentinel writes a request_t into procd's scratch and calls.
   * argv[3] now carries procd's EP slot · root mints it badged BADGE_SENTINEL. */
  procd_request_t req;
  memset(&req, 0, sizeof(req));
  req.op = PROCD_OP_SET_TIER;
  req.set_tier.target_slot = pid_to_slot(pid);
  req.set_tier.new_tier    = target_tier;
  uint32_t req_ofs = sentinel_scratch_push(&req);
  seL4_SetMR(0, PROCD_OP_SET_TIER);
  seL4_SetMR(1, req_ofs);
  seL4_Call(procd_ep, seL4_MessageInfo_new(0, 0, 0, 2));
  /* No reply expected to drive narrative; result-check optional */
  ```

- [ ] **Step 10.4 · In-orch sentinel migration**

  `src/orch/sentinel.c` (if exists) does the same swap — replace direct sotbox-flag pokes with `seL4_Call(procd_ep, OP_SET_TIER)`.

- [ ] **Step 10.5 · Drop is_ghost/is_shadow from lucas**

  In `src/lucas/state.h`, remove the bool fields. Add:

  ```c
  static inline proc_tier_t lucas_tier(const lucas_state_t *st) {
      extern void *g_procd_shm_base;
      proc_t *p = (proc_t *)((uint8_t *)g_procd_shm_base +
                             64 /* table_ofs */ +
                             sizeof(proc_t) * st->slot);
      return procd_tier_load(p);
  }
  ```

  Then `grep -nE 'is_ghost|is_shadow' src/lucas/` and at every match replace with `lucas_tier(st) >= PROC_TIER_1` (for ghost) / `lucas_tier(st) >= PROC_TIER_2` (for shadow). Expected hits: ~20 sites across `handlers_fs.c`, `handlers_net.c`, `handlers_proc.c`. Each is a single substitution.

- [ ] **Step 10.6 · Orch bridge thread: print procd events into sentinel-log**

  In `src/orch/main.c`'s event drainer (added in PR 4), translate `PROCD_EV_TIER_CHANGED` and `PROCD_EV_FUNCTOR_REBOUND` into the existing `audit_append(audit_event_t)` format so `sentinel-log` in sotShell displays them.

- [ ] **Step 10.7 · Demo regression gate**

  ```bash
  just build && just smoke && bash scripts/smoke-procd.sh
  just run
  # → sotos> inject-script /agent_deception.py
  ```

  Expected new lines in the operator view (replacing the legacy `[sentinel-ext] promoting`):
  - `[procd] EV_TIER_CHANGED slot=1 old=0 new=1` after Stage 3's 20th write.
  - `[procd] EV_FUNCTOR_REBOUND slot=1 fs=ghost net=identity proc=identity` immediately after.
  - Stage 3's `[ghost] write SILENT` lines continue to appear (driven by `lucas_tier(st)` now).
  - Stage 4 phantom connect continues to short-circuit.
  - Stage 5 DNS honey still hits.

- [ ] **Step 10.8 · Commit + PR**

  Title `feat(procd): PR 10 · OP_SET_TIER + functor table + sentinel migration (demo invariant preserved)`. Body must explicitly call out the demo-narrative change in lines printed.

---

## Task 11 · Phantom fork policy gate (Tier 2) (PR 11)

**Outcome:** When a Tier-2 process calls `fork()`, procd creates a "phantom" slot · the malware sees a valid PID, but no real TCB is resumed. The phantom slot's `state` is `NASCENT` forever and its `functor_proc = FPROC_PHANTOM_FORK`. Operator sees `PROCD_EV_PHANTOM_FORK slot=N parent=M`. This closes the deception narrative on the process dimension.

**Files:**
- Modify: `src/procd/handlers_lifecycle.c` (in `procd_handle_fork`, branch on parent's tier)
- Modify: `scripts/smoke-procd.sh` (new check)
- Create: `src/test/sotOs-procd-phantom-fork-test/main.c` (test program forked at Tier 2)
- Modify: `scripts/demo/agent_deception.py` (add the Stage 6 lateral-fork-attempt; see Spec §9.3)

- [ ] **Step 11.1 · Branch on tier inside `procd_handle_fork`**

  ```c
  proc_t *parent = procd_table_get(req->caller_slot);
  switch (parent->tier) {
      case PROC_TIER_0:
      case PROC_TIER_1:
          return do_fork_real(parent, req);
      case PROC_TIER_2:
          return do_fork_phantom(parent, req);
      case PROC_TIER_3:
          procd_event_publish(g_ring, PROCD_EV_DENIED_TIER3,
                               req->caller_slot, PROCD_OP_FORK);
          return (procd_reply_t){ .result = -1 /* -EPERM */ };
  }
  ```

- [ ] **Step 11.2 · `do_fork_phantom`**

  ```c
  static procd_reply_t do_fork_phantom(proc_t *parent, const procd_request_t *req) {
      uint32_t slot = 0;
      if (procd_slot_alloc(&slot) != 0)
          return (procd_reply_t){ .result = -11 /* -EAGAIN */ };
      proc_t *child = procd_table_get(slot);
      procd_seqlock_begin(child);
      child->ppid          = parent->fake_pid;
      child->pgid          = parent->pgid;
      child->sid           = parent->sid;
      child->state         = PROC_STATE_NASCENT;  /* never RUNNING */
      child->tier          = PROC_TIER_2;
      child->functor_fs    = FFS_SHADOW;
      child->functor_net   = FNET_PHANTOM;
      child->functor_proc  = FPROC_PHANTOM_FORK;
      child->tcb_root      = 0;                   /* no real TCB */
      child->vspace_root   = 0;
      procd_seqlock_end(child);
      procd_event_publish(g_ring, PROCD_EV_PHANTOM_FORK,
                           slot, parent->fake_pid);
      /* Malware sees a positive return value (the fake_pid) and can attempt
       * to "communicate" with the child · subsequent syscalls on phantom
       * slots return shaped lies (handled by F_proc in a follow-up spec). */
      return (procd_reply_t){ .result = (int32_t)child->fake_pid,
                               .out_slot = slot,
                               .out_extra = child->fake_pid };
  }
  ```

- [ ] **Step 11.3 · Demo Stage 6 in `agent_deception.py`**

  Append after the existing Stage 5 block:

  ```python
  # Stage 6: Lateral fork attempt · attacker tries to spawn helper from Tier 2.
  print("[+] Stage 6: Lateral fork attempt")
  child = os.fork()
  if child == 0:
      print("[child] alive · pid=%d" % os.getpid())
      time.sleep(1)
      os._exit(0)
  else:
      print("[*] forked child pid=%d" % child)
      try:
          pid, status = os.waitpid(child, os.WNOHANG)
          print("[*] waitpid → %d (status=%d)" % (pid, status))
      except OSError as e:
          print("[-] waitpid error: %s" % e)
  ```

- [ ] **Step 11.4 · Smoke checks**

  ```bash
  "PROCD·phantom·fork:\\[procd\\] EV_PHANTOM_FORK slot=[0-9]+ parent="
  "PROCD·phantom·malware-view:\\[\\*\\] forked child pid="
  ```

- [ ] **Step 11.5 · Build + smoke + manual demo verification**

  Run the demo; verify:
  - Stage 3 promotes the script to Tier 2 (`[procd] EV_TIER_CHANGED slot=1 old=1 new=2`).
  - Stage 6 fork prints a fake child pid to the malware's view.
  - Operator sees `[procd] EV_PHANTOM_FORK slot=N parent=1` and **no** new sotbox appears in `sotinfo`.
  - Demo runs to completion.

- [ ] **Step 11.6 · Commit + PR**

  Title `feat(procd): PR 11 · phantom fork policy gate · deception on the process dimension`.


## Task 12 · Futex variants: REQUEUE / CMP_REQUEUE / WAKE_OP / BITSET (PR 12)

**Outcome:** glibc/musl pthread condition variables and read-write locks work. lucas's futex queue (currently WAIT + WAKE only) supports REQUEUE (move waiters between addrs), CMP_REQUEUE (with atomic check), WAKE_OP (atomic + wake), WAIT_BITSET / WAKE_BITSET (per-waiter bitmask), and the PRIVATE flag (proc-local vs shared distinction).

**Files:**
- Modify: `src/lucas/threading.c` (extend the futex switch)
- Modify: `include/lucas/syscalls.h` (any FUTEX_* macros not yet defined)
- Add: `src/test/sotOs-procd-cond-test/main.c` (pthread_cond_signal / pthread_cond_broadcast)

- [ ] **Step 12.1 · Identify the futex_handler entry**

  `grep -n "FUTEX_WAIT\|FUTEX_WAKE" src/lucas/threading.c` → file already has a top-level switch on `op`. Add cases:

  ```c
  case FUTEX_REQUEUE:
  case FUTEX_REQUEUE_PRIVATE:
      return futex_requeue(uaddr, /*nr_wake=*/(int)val,
                            /*uaddr2=*/(uaddr_t)(uintptr_t)addr2,
                            /*nr_requeue=*/(int)val2, /*cmpval=*/0,
                            /*check_cmp=*/0);
  case FUTEX_CMP_REQUEUE:
  case FUTEX_CMP_REQUEUE_PRIVATE:
      return futex_requeue(uaddr, (int)val, (uaddr_t)(uintptr_t)addr2,
                            (int)val2, val3, /*check_cmp=*/1);
  case FUTEX_WAKE_OP:
  case FUTEX_WAKE_OP_PRIVATE:
      return futex_wake_op(uaddr, (int)val, (uaddr_t)(uintptr_t)addr2,
                            (int)val2, val3);
  case FUTEX_WAIT_BITSET:
  case FUTEX_WAIT_BITSET_PRIVATE:
      return futex_wait_bitset(uaddr, val, /*timeout=*/timeout,
                                /*bitset=*/val3);
  case FUTEX_WAKE_BITSET:
  case FUTEX_WAKE_BITSET_PRIVATE:
      return futex_wake_bitset(uaddr, (int)val, val3);
  ```

- [ ] **Step 12.2 · `futex_requeue` implementation**

  Walk the existing waiter queue. For each entry whose `uaddr == src`, decrement `nr_wake` (if positive: build reply, dispatch the saved reply cap with rax=0); else if `nr_requeue > 0`: rewrite `entry->uaddr = uaddr2` and decrement `nr_requeue`. If `check_cmp != 0`: read `*(uint32_t *)src` first; if != `cmpval`, return `-EAGAIN`.

- [ ] **Step 12.3 · `futex_wake_op`**

  ```c
  uint32_t old = *(uint32_t *)uaddr2;
  int oparg = val3 & 0xfff;
  int opcode = (val3 >> 28) & 0xf;
  int cmp    = (val3 >> 24) & 0xf;
  int cmparg = (val3 >> 12) & 0xfff;
  if (val3 & (1 << 31)) oparg = 1 << oparg;
  uint32_t newv;
  switch (opcode) {
      case 0: newv = oparg;            break; /* SET   */
      case 1: newv = old + oparg;      break; /* ADD   */
      case 2: newv = old | oparg;      break; /* OR    */
      case 3: newv = old & ~oparg;     break; /* ANDN  */
      case 4: newv = old ^ oparg;      break; /* XOR   */
      default: return -EINVAL;
  }
  *(uint32_t *)uaddr2 = newv;
  int ret = futex_wake_q(uaddr,  (int)nr_wake);
  int cond;
  switch (cmp) {
      case 0: cond = (old == cmparg); break;
      case 1: cond = (old != cmparg); break;
      case 2: cond = (old <  cmparg); break;
      case 3: cond = (old <= cmparg); break;
      case 4: cond = (old >  cmparg); break;
      case 5: cond = (old >= cmparg); break;
      default: return -EINVAL;
  }
  if (cond) ret += futex_wake_q(uaddr2, (int)nr_wake2);
  return ret;
  ```

- [ ] **Step 12.4 · Bitset variants**

  Extend the waiter struct (`state.futex_waiters[16]`) with a `uint32_t bitset` field (default `~0u` for legacy WAIT). WAKE_BITSET wakes only entries whose `(entry->bitset & val3) != 0`.

- [ ] **Step 12.5 · Cond-var test program**

  Create `src/test/sotOs-procd-cond-test/main.c`: a producer-consumer using `pthread_cond_signal` (one waiter) + `pthread_cond_broadcast` (multiple waiters). Print `[cond-test] PASS` on completion.

- [ ] **Step 12.6 · Smoke + commit**

  New smoke checks `PROCD·futex·cond:\\[cond-test\\] PASS`. Title `feat(lucas): PR 12 · futex REQUEUE/CMP_REQUEUE/WAKE_OP/BITSET variants`.

---

## Task 13 · Robust list cleanup on thread exit (PR 13)

**Outcome:** `pthread_mutex` with `PTHREAD_MUTEX_ROBUST` works · if a thread dies holding a robust mutex, the next acquirer sees `EOWNERDEAD` and can recover. glibc's `set_robust_list` syscall is honored.

**Files:**
- Modify: `src/procd/main.c` (dispatch `OP_SET_ROBUST`)
- Modify: `src/procd/handlers_clone.c` (extend `procd_handle_thread_exit` to walk robust list)
- Modify: `src/lucas/handlers_proc.c` (route `__NR_set_robust_list` → `lucas_procd_set_robust`)
- Modify: `src/lucas/threading.c` (`lucas_walk_robust_list` runs in lucas's vspace · invoked from THREAD_EXIT path)

- [ ] **Step 13.1 · `procd_handle_set_robust`**

  ```c
  procd_reply_t procd_handle_set_robust(const procd_request_t *req) {
      thread_t *t = procd_thread_by_tid(req->raw[0]); /* caller_tid */
      if (!t) return (procd_reply_t){ .result = -3 };
      t->robust_list_head = req->set_robust.robust_head;
      return (procd_reply_t){ .result = 0 };
  }
  ```

- [ ] **Step 13.2 · Walk in `procd_handle_thread_exit`**

  Once procd has resolved `t = procd_thread_by_tid(req->thread_exit.tid)`:

  ```c
  if (t->robust_list_head != 0) {
      /* Defer the actual walk to lucas (it has the client vspace
       * mapped); send an IPC back to the owner sotbox's lucas via the
       * already-extant lucas/orch event channel. */
      lucas_dispatch_robust_walk(t->owner_slot, t->robust_list_head);
  }
  ```

- [ ] **Step 13.3 · `lucas_walk_robust_list`**

  In `src/lucas/threading.c`, implement Linux's robust-list walking algorithm: traverse the linked list at `head` (max 2048 nodes), for each entry whose `.lock_word & FUTEX_TID_MASK == dying_tid`, set the `FUTEX_OWNER_DIED` bit and `FUTEX_WAKE` one waiter. Cap the iteration to avoid infinite loops on a corrupt list.

- [ ] **Step 13.4 · Test program**

  Reuse a snippet of glibc's `nptl/tst-robust1.c` adapted as a static binary; verify the EOWNERDEAD return on a deliberately-killed mutex holder. Smoke check: `PROCD·robust:OWNER_DIED on second lock`.

- [ ] **Step 13.5 · Commit + PR**

  Title `feat(procd,lucas): PR 13 · robust_list cleanup + futex OWNER_DIED`.

---

## Task 14 · Remaining CLONE flags (FS, FILES, SIGHAND, PARENT, PARENT_SETTID, VFORK, PIDFD) (PR 14)

**Outcome:** Full Linux clone() semantics for the flags that pthread/glibc/Wine actually use. A pthread-heavy Python program (e.g. `concurrent.futures` ThreadPoolExecutor) runs end-to-end.

**Files:**
- Modify: `src/procd/handlers_clone.c` (extend the flag handling)
- Modify: `src/lucas/procd_client.c` (clone path passes all flags through verbatim)
- Modify: `src/lucas/handlers_proc.c` (no more flag-by-flag stripping · forward unchanged)

- [ ] **Step 14.1 · CLONE_FILES**

  Add an `fd_table_t` struct to `include/procd/proc.h` (small bounded array of fd→handle). `proc_t` gains a pointer `fd_table_slot` indexing a bounded pool. When `CLONE_FILES` is set the child reuses the same fd_table_slot.

- [ ] **Step 14.2 · CLONE_FS**

  Same pattern for cwd/root/umask (`fs_struct_t`).

- [ ] **Step 14.3 · CLONE_SIGHAND**

  Tiny stub `sighand_t` (action table for 64 signals). Shared when flag set. Real signal delivery is a follow-up spec; this is bookkeeping only.

- [ ] **Step 14.4 · CLONE_PARENT**

  In fork branch: `child->ppid = parent->ppid` instead of `parent->fake_pid`.

- [ ] **Step 14.5 · CLONE_PARENT_SETTID**

  Already implemented in PR 8 for thread path; verify it also fires on the fork path.

- [ ] **Step 14.6 · CLONE_VFORK**

  `seL4_TCB_Suspend(parent_tcb)` immediately after creating the child; resume on `OP_THREAD_EXIT` of the child's first thread or on `PROCD_EV_EXEC_OK` from the child.

- [ ] **Step 14.7 · CLONE_PIDFD**

  Allocate an fd from the parent's fd table; map it to `slot` of the child. `close(pidfd)` is a no-op here; future `pidfd_send_signal` syscall is the consumer.

- [ ] **Step 14.8 · Test: Python concurrent.futures**

  ```python
  from concurrent.futures import ThreadPoolExecutor
  with ThreadPoolExecutor(max_workers=4) as ex:
      results = list(ex.map(lambda x: x * x, range(8)))
  print("[py-pool]", results)
  ```

  Inject-script this via the existing Python embedding; verify all 8 results print correctly. New smoke check `PROCD·clone·py-pool:\\[py-pool\\] \\[0, 1, 4, 9, 16, 25, 36, 49\\]`.

- [ ] **Step 14.9 · Commit + PR**

  Title `feat(procd): PR 14 · remaining CLONE_* flags · full pthread/Wine parity`.

---

## Task 15 · E2E demo Stage 6 polish · audit-trail bridge · perf baselines · tag v0.25.0-procd (PR 15)

**Outcome:** Stage 6 narrative shown end-to-end in the recorded demo. `sentinel-log` in sotShell shows all procd events intermixed with sentinel rule fires. Perf baseline doc committed. Tag pushed.

**Files:**
- Modify: `scripts/demo/agent_deception.py` (Stage 6 narrative polish; comments + flush order)
- Modify: `src/orch/main.c` (audit-trail bridge: translate every PROCD_EV_* into an `audit_event_t` and feed `audit_append`)
- Create: `docs/bench/procd-baseline.md`
- Modify: `docs/HORIZON.md` (mark L9 progress: M2/M3/M4-B done)
- Modify: `docs/demo-agent-deception-runbook.md` (add Stage 6 expected output snippet)

- [ ] **Step 15.1 · Audit bridge translation table**

  In orch's procd-event drainer, add:

  ```c
  static const audit_event_kind_t procd_to_audit[256] = {
      [PROCD_EV_PROC_BORN]       = AUDIT_PROC_BORN,
      [PROCD_EV_PROC_EXITED]     = AUDIT_PROC_EXITED,
      [PROCD_EV_TIER_CHANGED]    = AUDIT_TIER_CHANGED,
      [PROCD_EV_FUNCTOR_REBOUND] = AUDIT_FUNCTOR_REBOUND,
      [PROCD_EV_PHANTOM_FORK]    = AUDIT_PHANTOM_FORK,
      [PROCD_EV_DENIED_TIER3]    = AUDIT_DENIED_TIER3,
      /* others map to AUDIT_OTHER with kind preserved as extra32 */
  };
  ```

  Define the new `AUDIT_*` enum values in `include/orch/audit.h`. For each drained event publish via `audit_append(audit_event_t{...})` so `sentinel-log` displays them.

- [ ] **Step 15.2 · Perf baseline collection**

  Build a tiny benchmark binary that loops `orch_procd_spawn` + `procd_handle_exit` for 1000 iterations and prints `tsc_per_op`. Same for fork (parent waits on child), clone-thread, and `OP_SET_TIER` round-trip. Tier-check (SHM read) measured in `procd_unit.c`.

  Run, capture, write `docs/bench/procd-baseline.md`:

  ```markdown
  # procd · Performance Baselines

  Measured on QEMU host (Linux x86_64, kvm, single vCPU @ host frequency).

  | Metric | Spec target | Measured (median of 1000) |
  |---|---|---|
  | Spawn cold latency | < 5 ms | <actual> |
  | Fork latency | < 8 ms | <actual> |
  | Clone-thread latency | < 2 ms | <actual> |
  | Tier-check SHM read | < 100 ns | <actual> |
  | OP_SET_TIER round-trip | < 50 μs | <actual> |
  ```

  (Fill the `<actual>` cells with the measured values after running the benchmark.)

- [ ] **Step 15.3 · HORIZON update**

  Edit `docs/HORIZON.md` "L9 Concurrency Story" section to flip the deferred status to **Partially done · M2+M3+M4-B landed v0.25.0; M5 (multi-core) still deferred**.

- [ ] **Step 15.4 · Runbook update**

  In `docs/demo-agent-deception-runbook.md`, add a Stage 6 block to the "expected output" section with the new `[procd] EV_PHANTOM_FORK` lines.

- [ ] **Step 15.5 · Final smoke + demo**

  ```bash
  just build && just smoke && bash scripts/smoke-procd.sh
  just run   # → inject-script /agent_deception.py
  ```

  All 6 stages run; sentinel-log shows procd-events; baseline doc updated.

- [ ] **Step 15.6 · Tag**

  ```bash
  git add docs/bench/procd-baseline.md docs/HORIZON.md docs/demo-agent-deception-runbook.md scripts/demo/agent_deception.py src/orch/
  git commit -m "$(cat <<'EOF'
  feat(procd,docs): PR 15 · v0.25.0-procd · M2+M3+M4-B complete

  - audit-trail bridge: procd events → sentinel-log via audit_append
  - perf baselines committed (spawn/fork/clone/tier-check/set-tier)
  - HORIZON L9 flipped to "partially done"
  - demo runbook updated with Stage 6 phantom-fork narrative

  Closes the M2 (process server), M3 (tier policed) and M4-B
  (pthread/glibc parity) milestones. Follow-ups: MCS, SMP/multikernel,
  COW fork, real signals, F_proc in LUCAS handlers, namespaces, ptrace.

  Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
  EOF
  )"
  git tag -a v0.25.0-procd -m "M2+M3+M4-B procd process server complete"
  git push origin main --tags
  ```

---

## Self-review checklist (run before declaring plan ready)

- [ ] **Spec coverage:** every section of the spec maps to at least one task. Section-by-section check:
  - Spec §1 (goals/scope/non-goals) → introduced in plan header + risks
  - Spec §2 (context) → reflected in PR 1 file list
  - Spec §3 (architecture) → PR 1 + PR 4 wire the three channels
  - Spec §4 (proc_t) → PR 2 ABI + PR 3 alloc/free
  - Spec §5 (proto + SHM) → PR 2 + PR 3 + PR 4
  - Spec §6 (sentinel + functor) → PR 10 + PR 11
  - Spec §7 (CLONE_* matrix + futex) → PR 8 + PR 12 + PR 13 + PR 14
  - Spec §8 (error model + audit events) → PR 4 (events) + PR 15 (audit bridge)
  - Spec §9 (testing) → unit tests in PR 3, smoke checks in every PR, E2E in PR 11/15
  - Spec §10 (phasing) → tasks 1–15
  - Spec §11 (open questions) → recorded in plan header risks + PR 15 commit message

- [ ] **Placeholder scan:** `grep -nE '\bTBD\b|\bTODO\b|fill in|implement later' docs/superpowers/plans/2026-05-26-procd-process-server.md` returns nothing.

- [ ] **Type consistency:**
  - `procd_op_t` enumerators: defined PR 2, used PR 5/6/7/8/9/10/13. All `PROCD_OP_*` form.
  - `procd_event_kind_t`: defined PR 2, used PR 4/10/11. All `PROCD_EV_*` form.
  - Functor enums: defined PR 2, used PR 10/11. `FFS_*`/`FNET_*`/`FPROC_*`.
  - `proc_t`/`thread_t` field names: defined PR 2, identical across PRs.
  - Helper names: `procd_slot_alloc`, `procd_slot_free`, `procd_thread_alloc`, `procd_thread_free`, `procd_table_get`, `procd_table_init`, `procd_tier_load`, `procd_seqlock_begin`, `procd_seqlock_end`, `procd_event_publish`, `procd_event_drain`, `procd_event_ring_init`. All consistent.

- [ ] **Risk gates honored:**
  - PR 5 (Rubicon): two-step option flip, legacy path preserved for 2 PRs.
  - Atomic ops: header uses `__atomic_*` builtins, no `<stdatomic.h>` dependency.
  - Demo regression: every PR (1–15) has a `just run · inject-script /agent_deception.py` regression gate in its acceptance criteria.
  - VKA sizing: CNode 14 bits, untyped budget 8 MiB.


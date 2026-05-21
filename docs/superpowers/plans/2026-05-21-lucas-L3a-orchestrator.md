# LUCAS L3a (orchestrator + fork + execve + wait4) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development to execute task-by-task.

**Goal:** Lucas-orchestrator runs as a separate seL4 process (with delegated untyped caps from root). It owns the sotBox table and implements `fork()`, `execve()`, and `wait4()`. Demo target: a tiny C test binary forks, child execve's another applet, parent wait4s, return status round-trips.

**Architecture:**
- Root spawns lucas-orchestrator at startup with a basic CSpace.
- Root copies a chunk of untyped caps (~16 untypeds, ~4 MiB total) into the orchestrator's CSpace at known slots.
- Root sends an IPC `BOOTSTRAP` message describing slot positions + paddrs/sizes.
- Orchestrator builds its own `simple_t` + `allocman` + `vka` from the delegated caps.
- Orchestrator hosts the L1/L2 syscall handlers as a library (sotOs-lucas.a).
- The single sotBox slot from L1/L2 becomes a multi-slot `sotbox_table_t`.
- `fork()` clones a sotBox (eager copy of vspace pages). `execve()` resets vspace + loads new ELF. `wait4()` blocks parent.

**Tech Stack:** C11 + seL4_libs + libcpio (shared with root for now). No new external deps.

**Spec reference:** `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md` Section 12 (L3 row) + Section 7 (orchestrator) + Section 8 (sotBox identity) + Section 13 Q2 (fork = eager copy).

---

## Naming

Per the prior "sotBox" decision, all NEW orchestrator-side identifiers use `sotbox_*` rather than `lucas_state_*`. The library code in `src/lucas/` keeps existing names to avoid churn (L1/L2 commits stay readable). The orchestrator process introduces `sotbox_t`, `sotbox_table_t`, `sotbox_spawn`, `sotbox_fork`, `sotbox_execve`, `sotbox_wait4`.

A `sotbox_t` IS the new name for what was `lucas_state_t` — same struct, different file (`include/orch/sotbox.h`). For L3a we can `typedef lucas_state_t sotbox_t;` to bridge without renaming files. L4+ migration completes the rename.

---

## File Structure

**New files:**
```
include/orch/
├── proto.h               [T2] IPC opcodes + structs (BOOTSTRAP, SPAWN, FORK, WAIT4)
└── sotbox.h              [T6] sotbox_t (alias to lucas_state_t) + sotbox_table_t

src/orch/
├── CMakeLists.txt        [T1] orchestrator process target
├── main.c                [T1] entry, IPC loop
├── bootstrap.c           [T4] receive delegation IPC, build vka/allocman
├── sotbox_table.c        [T8] slot allocator, lookup by pid
├── spawn.c               [T7] sotbox_spawn(elf_bytes, argv) · refactored lucas_run_l1
├── fork.c                [T9] sotbox_fork() · eager vspace copy
├── execve.c              [T10] sotbox_execve(path, argv, envp)
└── wait.c                [T11] sotbox_wait4() · parent block/unblock

src/test/lucas_fork_test/
├── fork_test.S           [T12] tiny x86_64 asm fork+exit child + wait parent
├── fork_test.bin         [T12] compiled fixture
├── CMakeLists.txt        [T12]
└── README.md             [T12]
```

**Modified files:**
```
src/root/bootstrap.c      [T3] sotos_spawn_orch · variant that delegates untypeds
src/root/main.c           [T3, T5] spawn orchestrator first, then send BOOTSTRAP IPC,
                                    then sleep / let orchestrator drive
src/lucas/state.h         [T6] state.h → sotbox.h via include shim · keep lucas_state_t alive
src/lucas/lucas_l1.c      [T7] lucas_run_l1 deprecated · spawn.c reimplements as library call
src/test/CMakeLists.txt   [T12] add lucas_fork_test
justfile                  [T13] qemu memory may need bump again (multi-sotBox + orch process)
```

---

## Conventions

- Build: `just -d /home/lkz/sotOs --justfile /home/lkz/sotOs/justfile build`
- Smoke: `timeout 15 qemu-system-x86_64 -m 1024 -display none -serial stdio -enable-kvm -cpu host -kernel /home/lkz/sotOs/build/images/kernel-x86_64-pc99 -initrd /home/lkz/sotOs/build/images/sotOs-root-image-x86_64-pc99 2>&1`
- Commits: atomic Conventional Commits.
- Comments: Rioplatense + English. Commit messages in English.
- ADR for non-trivial decisions in `docs/superpowers/specs/`.

---

### Task 1: lucas-orchestrator placeholder process

Spawn an empty process named `sotOs-lucas-orch` from root. It prints `[orch] alive` and halts. Validates that we can spawn a Lucas-owned process via the existing `sotos_spawn_child` (no cap delegation yet · T3 adds that).

**Files:**
- Create: `src/orch/main.c`
- Create: `src/orch/CMakeLists.txt`
- Modify: `src/CMakeLists.txt` (add_subdirectory orch)
- Modify: `src/root/main.c` (spawn orch before busybox)

- [ ] **Step 1: src/orch/main.c**

```c
/*
 * sotOs · lucas-orchestrator process.
 * 
 * Per spec Section 7, every Linux process running on sotOs lives inside
 * a sotBox. The orchestrator owns the sotBox table, the fault EP for
 * client syscall traps, and the lifecycle (spawn / fork / execve / wait4).
 */

#include <stdio.h>
#include <sel4/sel4.h>

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    printf("[orch] alive · placeholder process · L3a-T1\n");
    /* For T1 just suspend; T2 wires the IPC loop. */
    seL4_TCB_Suspend(seL4_CapInitThreadTCB);
    return 0;
}
```

- [ ] **Step 2: src/orch/CMakeLists.txt**

```cmake
add_executable(sotOs-lucas-orch main.c)
target_include_directories(sotOs-lucas-orch PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/include/orch)
target_link_libraries(sotOs-lucas-orch
    sel4 muslc sel4muslcsys sel4platsupport
    sel4simple sel4allocman sel4vka sel4utils sel4debug utils)
```

- [ ] **Step 3: src/CMakeLists.txt** — add `add_subdirectory(orch)`.

- [ ] **Step 4: Spawn orch from root** (`src/root/main.c`).

Right after the root `[root] bootstrap OK` print, BEFORE the busybox invocation, add:

```c
    seL4_CPtr orch_ep = sotos_spawn_child(&env, "sotOs-lucas-orch",
                                            "orch", 0, 0xC0FFEE);
    if (orch_ep == 0) {
        printf("[root] failed to spawn lucas-orchestrator · continuing degraded\n");
    } else {
        printf("[root] orchestrator EP=%lu\n", (unsigned long)orch_ep);
    }
```

- [ ] **Step 5: Build + smoke**

Expected serial fragment:
```
[root] orchestrator EP=...
[orch] alive · placeholder process · L3a-T1
```

Then the existing L2 busybox flow continues (because root still launches it directly).

- [ ] **Step 6: Commit**

```bash
git commit -m "feat(orch): placeholder lucas-orchestrator process (L3a-T1)

Empty entry that prints 'orch alive' and suspends. Validates that root
can spawn it via the existing sotos_spawn_child flow (no untyped
delegation yet · T3 adds that). L2 demo still works."
```

---

### Task 2: IPC protocol header + orchestrator IPC loop scaffold

Define the orchestrator-facing IPC protocol. The orchestrator listens on its incoming endpoint and dispatches by message label.

**Files:**
- Create: `include/orch/proto.h`
- Modify: `src/orch/main.c` (replace placeholder with IPC loop)

- [ ] **Step 1: `include/orch/proto.h`**

```c
/* sotOs · lucas-orchestrator IPC protocol.
 *
 * Root sends BOOTSTRAP once at startup with cap-delegation info.
 * Clients (or root, until L4) send SPAWN to create a sotBox from an ELF.
 * sotBoxes send themselves FORK / EXECVE / WAIT4 via their fault EP and
 * the orchestrator handles them in the fault loop (in-band; see fault_loop.c).
 *
 * Out-of-band orchestrator API (this header):
 */
#ifndef SOTOS_ORCH_PROTO_H
#define SOTOS_ORCH_PROTO_H

#include <stdint.h>

#define ORCH_OP_BOOTSTRAP    1
#define ORCH_OP_SPAWN        2
#define ORCH_OP_SHUTDOWN     3

#define ORCH_MAX_DELEGATED_UNTYPEDS  32

/* Sent by root in MR(0..N) as the payload of an ORCH_OP_BOOTSTRAP message. */
typedef struct orch_bootstrap_info {
    uint32_t  untyped_count;                       /* how many untypeds delegated */
    uint64_t  cnode_slot_first;                    /* first slot in orch's CNode */
    /* Per-untyped descriptors follow in MRs starting at offset 2 */
    uint64_t  ut_size_bits[ORCH_MAX_DELEGATED_UNTYPEDS];
    uint64_t  ut_paddr    [ORCH_MAX_DELEGATED_UNTYPEDS];
    uint64_t  ut_is_device[ORCH_MAX_DELEGATED_UNTYPEDS];
} orch_bootstrap_info_t;

#endif
```

- [ ] **Step 2: Modify `src/orch/main.c` to start an IPC loop**

```c
#include <stdio.h>
#include <sel4/sel4.h>
#include <orch/proto.h>

int main(int argc, char *argv[]) {
    (void)argc;

    /* argv[1] = badged-EP cap into orch's own CSpace (set by mint_cap_to_process). */
    seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
    if (!listen_ep) {
        printf("[orch] FATAL · no listen EP provided\n");
        return 1;
    }

    printf("[orch] alive · listening on EP=%lu\n", (unsigned long)listen_ep);

    bool bootstrapped = false;
    while (1) {
        seL4_Word badge;
        seL4_MessageInfo_t info = seL4_Recv(listen_ep, &badge);
        seL4_Word op = seL4_MessageInfo_get_label(info);
        seL4_Word len = seL4_MessageInfo_get_length(info);

        switch (op) {
            case ORCH_OP_BOOTSTRAP:
                printf("[orch] BOOTSTRAP received · len=%lu (T4 will parse)\n",
                       (unsigned long)len);
                bootstrapped = true;
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
                break;
            case ORCH_OP_SHUTDOWN:
                printf("[orch] SHUTDOWN received · halting\n");
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
                return 0;
            default:
                printf("[orch] unknown op=%lu · NAK\n", (unsigned long)op);
                seL4_Reply(seL4_MessageInfo_new(1, 0, 0, 0));
                break;
        }
        (void)bootstrapped;
    }
}
```

- [ ] **Step 3: Root sends an ORCH_OP_BOOTSTRAP** message (still with empty payload for now)

In `src/root/main.c`, after spawning orch (T1), add:

```c
    /* T2 sanity-check: send an empty BOOTSTRAP just so the IPC round-trip works.
     * T4 populates the actual payload. */
    seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_BOOTSTRAP, 0, 0, 0);
    seL4_Call(orch_ep, info);
    printf("[root] BOOTSTRAP ack received\n");
```

- [ ] **Step 4: Build + smoke**

Expected lines (order matters):
```
[orch] alive · listening on EP=...
[orch] BOOTSTRAP received · len=0 (T4 will parse)
[root] BOOTSTRAP ack received
```

- [ ] **Step 5: Commit**

```bash
git commit -m "feat(orch): IPC loop + protocol header

src/orch/main.c: blocking seL4_Recv loop dispatching by message label.
ORCH_OP_BOOTSTRAP / ORCH_OP_SPAWN / ORCH_OP_SHUTDOWN defined in
include/orch/proto.h with the orch_bootstrap_info_t payload struct.

Root now sends an empty BOOTSTRAP at startup as a sanity check; T4
populates the real cap-delegation payload."
```

---

### Task 3: Untyped cap delegation from root to orchestrator

Root picks a subset of its untyped caps and copies them into the orchestrator's CSpace. Builds the bootstrap payload. NOT yet using them on the orch side (T4 does that).

**Files:**
- Modify: `src/root/main.c` (delegation logic + populate BOOTSTRAP payload)
- Modify: `src/root/bootstrap.c` (return the `sel4utils_process_t` of orch so we can address its CNode)
- Modify: `src/root/bootstrap.h` (signature change · use a new sotos_spawn_orch that returns the process struct)

- [ ] **Step 1: Add `sotos_spawn_orch` variant**

In bootstrap.h:
```c
int sotos_spawn_orch(sotos_env_t *env, const char *elf_name,
                      sel4utils_process_t *out_proc,
                      seL4_CPtr *out_ep, seL4_Word badge);
```

In bootstrap.c (right next to sotos_spawn_child):
```c
int sotos_spawn_orch(sotos_env_t *env, const char *elf_name,
                      sel4utils_process_t *out_proc,
                      seL4_CPtr *out_ep, seL4_Word badge) {
    /* Same as sotos_spawn_child but exposes the process struct so caller
     * can write into the child's CNode. */
    sel4utils_process_config_t config = process_config_default_simple(
        &env->simple, elf_name, seL4_MaxPrio);
    config = process_config_mcp(config, seL4_MaxPrio);
    /* Bump the cnode size so we have room for delegated untypeds.
     * 14 bits = 16384 slots · plenty for ORCH_MAX_DELEGATED_UNTYPEDS=32 +
     * the few caps sel4utils mints (cspace root, vspace root, etc.). */
    config = process_config_cnode_size_bits(config, 14);

    int err = sel4utils_configure_process_custom(out_proc, &env->vka, &env->vspace,
                                                  config);
    if (err) return err;

    /* Allocate and mint the listening EP. */
    vka_object_t ep_obj;
    err = vka_alloc_endpoint(&env->vka, &ep_obj);
    if (err) return err;

    cspacepath_t ep_path;
    vka_cspace_make_path(&env->vka, ep_obj.cptr, &ep_path);
    seL4_CPtr child_ep_slot = sel4utils_mint_cap_to_process(out_proc, ep_path,
                                                              seL4_AllRights, badge);

    char slot_str[32];
    snprintf(slot_str, sizeof(slot_str), "%lu", (unsigned long)child_ep_slot);
    char *argv[] = { (char *)elf_name, slot_str };
    err = sel4utils_spawn_process_v(out_proc, &env->vka, &env->vspace, 2, argv, 1);
    if (err) return err;

    *out_ep = ep_obj.cptr;
    return 0;
}
```

- [ ] **Step 2: Root delegates untypeds**

In `src/root/main.c`, after spawning orch:

```c
    /* Delegate ORCH_MAX_DELEGATED_UNTYPEDS untypeds to the orchestrator.
     * Pick untypeds of size >= 2^18 (256 KiB) so the orch can fork a
     * busybox a few times. */
    orch_bootstrap_info_t bs = { 0 };
    seL4_Word desired_bits = 18;
    seL4_Word ut_count = simple_get_untyped_count(&env.simple);
    seL4_CPtr first_slot = sel4utils_copy_cap_to_process(&orch_proc, &env.vka,
                                                          /* placeholder · find next free */) ;
    /* Iterate untypeds, take ones with size_bits >= desired_bits */
    uint32_t taken = 0;
    for (seL4_Word i = 0; i < ut_count && taken < ORCH_MAX_DELEGATED_UNTYPEDS; ++i) {
        seL4_Word size_bits, paddr; uint32_t is_dev;
        seL4_CPtr ut = simple_get_nth_untyped(&env.simple, i, &size_bits, &paddr, &is_dev);
        if (is_dev) continue;
        if (size_bits < desired_bits) continue;
        cspacepath_t src;
        vka_cspace_make_path(&env.vka, ut, &src);
        seL4_CPtr dst_slot = sel4utils_copy_cap_to_process(&orch_proc, &env.vka, src.capPtr);
        if (taken == 0) bs.cnode_slot_first = dst_slot;
        bs.ut_size_bits[taken] = size_bits;
        bs.ut_paddr[taken]     = paddr;
        bs.ut_is_device[taken] = is_dev;
        ++taken;
    }
    bs.untyped_count = taken;
    printf("[root] delegated %u untypeds to orchestrator (first slot=%lu)\n",
           (unsigned)taken, (unsigned long)bs.cnode_slot_first);
```

(Note: `sel4utils_copy_cap_to_process` may not exist by that exact name. Search the seL4_libs headers for the correct copy helper: there's `sel4utils_copy_cap_to_process` or similar in `include/sel4utils/process.h`. If only a single-cap mint exists, write a loop.)

- [ ] **Step 3: Pass bootstrap_info via IPC**

Replace the empty BOOTSTRAP with a populated one:

```c
    /* Pack the bootstrap_info into IPC message registers.  At ~80 bytes
     * for 32 untypeds, this fits in the message buffer (4096 bytes is
     * plenty for a struct that's ~520 bytes). */
    seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_BOOTSTRAP,
                                                    0, 0,
                                                    sizeof(bs)/sizeof(seL4_Word));
    /* Copy struct into MRs */
    seL4_Word *src = (seL4_Word *)&bs;
    for (size_t i = 0; i < sizeof(bs)/sizeof(seL4_Word); ++i) {
        seL4_SetMR(i, src[i]);
    }
    seL4_Call(orch_ep, info);
    printf("[root] BOOTSTRAP delivered · %u untypeds delegated\n", bs.untyped_count);
```

- [ ] **Step 4: Orch dumps received bootstrap_info**

In orch/main.c BOOTSTRAP case, decode and dump:
```c
    case ORCH_OP_BOOTSTRAP: {
        orch_bootstrap_info_t bs;
        seL4_Word *dst = (seL4_Word *)&bs;
        for (size_t i = 0; i < len && i < sizeof(bs)/sizeof(seL4_Word); ++i) {
            dst[i] = seL4_GetMR(i);
        }
        printf("[orch] BOOTSTRAP · %u untypeds (first slot=%lu)\n",
               bs.untyped_count, (unsigned long)bs.cnode_slot_first);
        for (uint32_t i = 0; i < bs.untyped_count && i < 5; ++i) {
            printf("[orch]   ut[%u]: size=%lu paddr=0x%lx is_dev=%lu\n",
                   i, (unsigned long)bs.ut_size_bits[i],
                   (unsigned long)bs.ut_paddr[i],
                   (unsigned long)bs.ut_is_device[i]);
        }
        bootstrapped = true;
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
        break;
    }
```

- [ ] **Step 5: Build + smoke**

Expected:
```
[root] delegated N untypeds to orchestrator (first slot=...)
[orch] BOOTSTRAP · N untypeds (first slot=...)
[orch]   ut[0]: size=... paddr=... is_dev=0
...
[root] BOOTSTRAP delivered · N untypeds delegated
```

- [ ] **Step 6: Commit**

```bash
git commit -m "feat(root/orch): untyped cap delegation from root to orchestrator

sotos_spawn_orch (variant of sotos_spawn_child) bumps the child's
cnode size to 14 bits so there's room for delegated caps. After spawn,
root iterates its bootinfo untypeds, picks non-device ones with
size_bits >= 18 (256 KiB), and sel4utils_copy_cap_to_process'es them
into the orchestrator's CSpace at sequential slots starting from
cnode_slot_first.

The list (count, sizes, paddrs, is_device flags) is packed into an
orch_bootstrap_info_t struct and sent via ORCH_OP_BOOTSTRAP IPC.
T4 wires this into an allocman so orch can vka_alloc_* on its own."
```

---

### Task 4: Orchestrator builds vka/allocman from delegated untypeds

The orch reads the bootstrap struct, constructs an `allocman_t`, and adds the delegated untypeds. Verifies by allocating one endpoint object.

**Files:**
- Create: `src/orch/bootstrap.c`
- Modify: `src/orch/main.c` (call into bootstrap)
- Modify: `src/orch/CMakeLists.txt`

- [ ] **Step 1: bootstrap.c**

```c
#include <orch/proto.h>
#include <stdio.h>
#include <allocman/allocman.h>
#include <allocman/bootstrap.h>
#include <allocman/vka.h>
#include <vka/object.h>
#include <utils/util.h>

#define ORCH_ALLOCMAN_POOL_BYTES  (1 << 20)   /* 1 MiB */
static char allocman_pool[ORCH_ALLOCMAN_POOL_BYTES] __attribute__((aligned(4096)));

/* Built once in BOOTSTRAP handler · used by orch_vka() everywhere else. */
static allocman_t *g_allocman = NULL;
static vka_t       g_vka;

int orch_bootstrap_init(const orch_bootstrap_info_t *bs) {
    /* Bootstrap the allocman from the static pool.  This is the
     * 'bootstrap_use_current_simple'-style path but without simple · we
     * feed the untypeds explicitly. */
    g_allocman = bootstrap_use_current_1level(
        SEL4UTILS_CNODE_SLOT,           /* CSpace root slot */
        seL4_WordBits,                   /* cnode size */
        bs->cnode_slot_first + bs->untyped_count, /* first free slot */
        (1ul << 14),                     /* total slots in our cnode */
        sizeof(allocman_pool), allocman_pool);
    if (!g_allocman) {
        printf("[orch] bootstrap_use_current_1level failed\n");
        return -1;
    }
    /* Add the delegated untypeds to the allocman's untyped pool. */
    for (uint32_t i = 0; i < bs->untyped_count; ++i) {
        seL4_CPtr ut_slot = bs->cnode_slot_first + i;
        cspacepath_t ut_path = allocman_cspace_make_path(g_allocman, ut_slot);
        int err = allocman_utspace_add_uts(g_allocman, 1, &ut_path,
                                            (size_t *)&bs->ut_size_bits[i],
                                            (uintptr_t *)&bs->ut_paddr[i],
                                            ALLOCMAN_UT_KERNEL);
        if (err) {
            printf("[orch] add_uts failed (ut %u, err=%d)\n", i, err);
            return -1;
        }
    }
    allocman_make_vka(&g_vka, g_allocman);

    /* Sanity check: alloc one endpoint. */
    vka_object_t ep;
    int err = vka_alloc_endpoint(&g_vka, &ep);
    if (err) {
        printf("[orch] sanity alloc_endpoint failed (err=%d)\n", err);
        return err;
    }
    printf("[orch] vka ready · sanity EP cap=%lu\n", (unsigned long)ep.cptr);
    return 0;
}

vka_t *orch_vka(void) { return &g_vka; }
```

(Some sel4-libs internal APIs · function names like `bootstrap_use_current_1level`, `allocman_cspace_make_path`, `allocman_utspace_add_uts`, `ALLOCMAN_UT_KERNEL` need to be verified against the actual headers in `external/seL4_libs/libsel4allocman/include/`. The shape is right; precise names + signatures may need adjustment.)

- [ ] **Step 2: Wire BOOTSTRAP handler in main.c to call orch_bootstrap_init**

- [ ] **Step 3: Update CMakeLists** with `bootstrap.c` + sel4allocman lib link.

- [ ] **Step 4: Build + smoke**

Expected:
```
[orch] BOOTSTRAP · N untypeds (first slot=...)
[orch] vka ready · sanity EP cap=...
```

- [ ] **Step 5: Commit**

```bash
git commit -m "feat(orch): build vka/allocman from delegated untypeds

bootstrap.c initializes a 1-level allocman from a static 1-MiB pool,
feeds it the N untypeds delegated by root via ORCH_OP_BOOTSTRAP, and
exposes vka_t via orch_vka().  Sanity-checks by allocating one
endpoint successfully (proving the vka can carve from the delegated
untypeds).

Implementation may use sel4_libs internal helpers
(bootstrap_use_current_1level, allocman_utspace_add_uts) · names
verified at build time."
```

---

### Task 5: Sotbox library refactor (state.h → sotbox.h alias)

Rename the per-sotBox struct. Use a typedef for backward compatibility so existing L1/L2 handlers continue working unchanged.

**Files:**
- Create: `include/orch/sotbox.h`
- Modify: `src/lucas/state.h` (add typedef + include guard)

- [ ] **Step 1: include/orch/sotbox.h**

```c
#ifndef SOTOS_ORCH_SOTBOX_H
#define SOTOS_ORCH_SOTBOX_H

#include "../../src/lucas/state.h"   /* gets lucas_state_t */

/* Forward-compatible alias: post-L3 code uses sotbox_t. */
typedef lucas_state_t sotbox_t;

#define SOTBOX_MAX_SLOTS 8

typedef struct sotbox_table {
    sotbox_t slots[SOTBOX_MAX_SLOTS];
    bool     used [SOTBOX_MAX_SLOTS];
    /* Each slot holds one sotBox · slot index == fake pid (1-based). */
} sotbox_table_t;

#endif
```

- [ ] **Step 2: Build (no behavior change)** + commit

```bash
git commit -m "refactor(orch): introduce sotbox_t alias and sotbox_table_t"
```

---

### Task 6: Move LUCAS spawn into orch · refactor lucas_run_l1 → sotbox_spawn

The orchestrator now owns the sotBox table. Root no longer calls `lucas_run_l1` directly · instead, root sends an `ORCH_OP_SPAWN` IPC with the ELF bytes (via shared frame · OR for L3a-T6 simpler: orch reads its own CPIO).

**Files:**
- Create: `src/orch/spawn.c`
- Modify: `src/orch/main.c` (handle SPAWN op + call sotbox_spawn)
- Modify: `src/orch/CMakeLists.txt` (link to sotOs-lucas static library)
- Modify: `src/root/main.c` (replace lucas_run_l1 call with ORCH_OP_SPAWN IPC)
- Modify: `src/root/CMakeLists.txt` (orch now needs the busybox-static fixture in its CPIO too · OR root passes ELF via shared frame)

**Design choice for T6**: simplest path is to give the orchestrator its OWN CPIO archive (linked into its binary) containing busybox-static.bin. Root sends just "spawn the binary named X" (path string in shared frame OR as additional MRs).

- [ ] **Step 1: src/orch/spawn.c** — refactor of lucas_run_l1 from src/lucas/lucas_l1.c. Now takes sotbox_t* parameter (allocated from the table) and returns a pid. Reuses sotOs-lucas library functions.

```c
#include <orch/sotbox.h>
#include <stdio.h>
extern int lucas_run_l1(simple_t *, vka_t *, vspace_t *, const void *, unsigned long, const char *const argv[]);

int sotbox_spawn(sotbox_table_t *tab, simple_t *simple, vka_t *vka, vspace_t *vspace,
                  const void *elf_bytes, unsigned long elf_size,
                  const char *const argv[]) {
    /* Find a free slot. */
    int slot = -1;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        if (!tab->used[i]) { slot = i; break; }
    }
    if (slot < 0) return -1;
    tab->used[slot] = true;

    /* Call into the lucas library to set up + run.  For now this BLOCKS
     * the orchestrator inside the fault loop · L3b's wait4 unwinds this. */
    int rc = lucas_run_l1(simple, vka, vspace, elf_bytes, elf_size, argv);

    tab->used[slot] = false;
    return rc;
}
```

(For L3a we accept that sotbox_spawn blocks · multi-sotBox concurrency is the issue T7/T9 starts addressing. The eventual model is: orch's main loop dispatches faults from MULTIPLE sotBoxes concurrently · for L3a single-sotBox-blocking is OK.)

- [ ] **Step 2: Embed busybox-static.bin in orch's CPIO**

In `src/orch/CMakeLists.txt`:
```cmake
set(ORCH_CHILD_BINS "${LUCAS_BUSYBOX_BIN}")
include(${KernelRootCNodeSizeBits}/util_libs/libcpio/MakeCPIO.cmake OPTIONAL)
MakeCPIO(orch_archive.o "${ORCH_CHILD_BINS}" DEPENDS "${LUCAS_BUSYBOX_BIN}")
add_executable(sotOs-lucas-orch main.c bootstrap.c spawn.c orch_archive.o)
target_link_libraries(sotOs-lucas-orch sotOs-lucas
    sel4 muslc sel4muslcsys sel4platsupport
    sel4simple sel4allocman sel4vka sel4utils sel4debug utils cpio)
```

- [ ] **Step 3: Orch handles SPAWN op**

```c
    case ORCH_OP_SPAWN: {
        /* MR(0..N) carry the binary name (null-terminated). */
        char binname[64];
        for (size_t i = 0; i < sizeof(binname)/sizeof(seL4_Word); ++i) {
            ((seL4_Word *)binname)[i] = seL4_GetMR(i);
        }
        binname[sizeof(binname)-1] = '\0';

        unsigned long elf_size = 0;
        extern char _cpio_archive[], _cpio_archive_end[];
        unsigned long cpio_size = _cpio_archive_end - _cpio_archive;
        const void *elf_bytes = cpio_get_file(_cpio_archive, cpio_size,
                                               binname, &elf_size);
        if (!elf_bytes) {
            printf("[orch] SPAWN '%s' not found in CPIO\n", binname);
            seL4_Reply(seL4_MessageInfo_new(2, 0, 0, 0));
            break;
        }
        const char *argv[] = { binname, "ls", "/etc", NULL };
        int rc = sotbox_spawn(&g_sotbox_table,
                                /* simple, vka, vspace · own ones from bootstrap */ ...,
                                elf_bytes, elf_size, argv);
        printf("[orch] SPAWN '%s' rc=%d\n", binname, rc);
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
        break;
    }
```

- [ ] **Step 4: Root sends SPAWN instead of direct lucas_run_l1**

Replace the `lucas_run_l1(...)` block in root/main.c with:
```c
    {
        const char *binname = "busybox-static.bin";
        seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_SPAWN, 0, 0, 8);
        for (size_t i = 0; i < 8 && i*8 < strlen(binname)+1; ++i) {
            seL4_Word w = 0;
            memcpy(&w, binname + i*8, ((strlen(binname)+1) - i*8 > 8) ? 8 : (strlen(binname)+1 - i*8));
            seL4_SetMR(i, w);
        }
        seL4_Call(orch_ep, info);
        printf("[root] orch SPAWN(%s) completed\n", binname);
    }
```

- [ ] **Step 5: Smoke + Commit**

Expected: L2 demo (busybox ls /etc) still works, BUT now driven by the orchestrator. Output:
```
[root] orch SPAWN(busybox-static.bin) completed   ← AFTER busybox completes
[orch] SPAWN 'busybox-static.bin' rc=0
... busybox output (alpine-release, group, ...) appears in between ...
```

```bash
git commit -m "feat(orch): SPAWN op + sotbox_spawn from orch's own CPIO

orch now owns the busybox fixture (linked into its CPIO via
ORCH_CHILD_BINS).  Root sends ORCH_OP_SPAWN with the binary name in
MRs; orch looks it up in its CPIO and calls into the sotOs-lucas
library's lucas_run_l1 (which becomes a 'sotbox_spawn' lifecycle in
T8+).

L2 demo (ls /etc lists fake files) still works · sequence is now
root → IPC → orch → lucas → busybox client.  Orchestrator-as-process
infra is in place."
```

---

### Task 7: Multi-sotBox fault loop refactor

The lucas library's `fault_loop.c` currently uses a single static `lucas_state_t st`. Refactor so it dispatches faults from MULTIPLE sotBoxes by badge (set on the fault EP at TCB_Configure time).

**Files:**
- Modify: `src/lucas/fault_loop.c` (multi-sotBox lookup by badge)
- Modify: `src/lucas/client_setup.c` (badge fault EP per sotBox)
- Create: `src/orch/sotbox_table.c` (slot allocator)

- [ ] **Step 1: sotbox_table.c**
```c
#include <orch/sotbox.h>
sotbox_table_t g_sotbox_table = { 0 };

sotbox_t *sotbox_alloc(int *out_slot) {
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        if (!g_sotbox_table.used[i]) {
            g_sotbox_table.used[i] = true;
            *out_slot = i;
            return &g_sotbox_table.slots[i];
        }
    }
    *out_slot = -1;
    return NULL;
}

void sotbox_free(int slot) {
    if (slot >= 0 && slot < SOTBOX_MAX_SLOTS) g_sotbox_table.used[slot] = false;
}

sotbox_t *sotbox_lookup_by_badge(seL4_Word badge) {
    if (badge == 0 || badge > SOTBOX_MAX_SLOTS) return NULL;
    int slot = (int)(badge - 1);
    if (!g_sotbox_table.used[slot]) return NULL;
    return &g_sotbox_table.slots[slot];
}
```

- [ ] **Step 2: client_setup.c**

Per sotBox: mint a badged copy of the orch's fault EP. Slot index + 1 becomes the badge.

- [ ] **Step 3: fault_loop.c**

Replace the single-st pattern with badge-based lookup:
```c
while (1) {
    seL4_Word badge;
    seL4_MessageInfo_t info = seL4_Recv(orch_fault_ep, &badge);
    sotbox_t *st = sotbox_lookup_by_badge(badge);
    if (!st) {
        printf("[lucas] fault from unknown badge=%lu · ignoring\n", (unsigned long)badge);
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
        continue;
    }
    /* ... existing per-fault handling, using *st instead of g_st ... */
}
```

- [ ] **Step 4: Build + smoke** (L2 demo still works, but now we COULD have multiple sotBoxes; T8+ exercises that)

- [ ] **Step 5: Commit**

```bash
git commit -m "refactor(lucas/orch): multi-sotBox fault loop via badged EPs"
```

---

### Task 8: Two sotBoxes running sequentially

Demonstrate the multi-sotBox path by spawning busybox twice from orch (once with `echo`, once with `ls /etc`). Both run to completion sequentially.

- [ ] **Step 1**: orch's BOOTSTRAP handler (or a new ORCH_OP_DEMO) loops `sotbox_spawn` twice.

- [ ] **Step 2**: Smoke verifies BOTH "hello world from busybox" AND "alpine-release ... shells" appear.

- [ ] **Step 3**: Commit

```bash
git commit -m "test(orch): two sequential sotBoxes confirm multi-slot path"
```

---

### Task 9: fork() implementation · eager vspace copy

**Files:**
- Create: `src/orch/fork.c`
- Modify: `src/lucas/handlers_proc.c` (`lucas_sys_fork` handler that calls into orch's sotbox_fork via a function pointer · OR fork is handled in fault_loop directly)
- Modify: `include/lucas/syscalls.h` (LX_SYS_fork = 57, LX_SYS_clone = 56)

`fork()` (sysno 57) and `clone()` (sysno 56) both create new processes. Linux musl uses clone() with specific flags for fork() behavior. We implement BOTH but treat them identically (no thread support yet).

The implementation is in handlers_fault context (the orchestrator) because it needs access to:
- The sotbox table (allocate a new slot)
- The full vspace (eager copy)
- Per-sotBox state (copy from parent to child)

- [ ] **Step 1: src/orch/fork.c**

```c
#include <orch/sotbox.h>
#include <stdio.h>

extern sotbox_t *sotbox_alloc(int *out_slot);
extern int create_client_vspace(sotbox_t *);   /* from src/lucas/lucas_l1.c */
extern int lucas_client_setup(sotbox_t *);

int64_t sotbox_fork(sotbox_t *parent) {
    int slot;
    sotbox_t *child = sotbox_alloc(&slot);
    if (!child) return -(int64_t)11; /* -EAGAIN */

    /* Copy parent state · borrowed pointers stay the same.
     * Cap pointers are RESET because the child gets its own caps. */
    *child = *parent;
    child->client_tcb = 0;
    child->client_vspace = 0;
    memset(&child->client_vspace_abs, 0, sizeof(child->client_vspace_abs));
    child->fault_ep = 0;  /* new badged fault EP via client_setup */
    child->client_cnode = 0;
    child->client_ipc_buffer_frame = 0;
    child->fake_pid = slot + 1;
    /* Stack/brk addresses are copied so child sees the same vaddrs · we'll
     * remap with new frames. */

    if (create_client_vspace(child) != 0) return -(int64_t)12;

    /* Eager vspace copy: for each MAPPED page in parent's vspace, allocate
     * a new frame in child, copy contents.  Walk parent's vspace_t for
     * known reservation ranges (TEXT/DATA from elf_load, STACK, BRK, MMAP).
     *
     * Use vspace_get_cap(&parent->client_vspace_abs, page_vaddr) to find
     * each parent frame.  For each non-NULL result:
     *   1. vka_alloc_frame(&orch_vka, 12, &new_frame)
     *   2. vspace_new_pages_at_vaddr(&child->client_vspace_abs, page_vaddr,
     *                                1, 12, /-reservation-/)
     *   3. dup_and_map parent frame in orch's parent_vspace
     *   4. dup_and_map child frame in orch's parent_vspace
     *   5. memcpy parent contents to child
     *   6. unmap both
     *
     * For L3a we walk a fixed list of region descriptors (text+rodata, data,
     * stack, brk).  T10 (execve) tears these down · same metadata works
     * both ways.
     */
    /* ... eager copy loop ... */

    /* Set up TCB, fault EP (per-sotbox badged), CSpace, IPC buffer.  The
     * child resumes at the instruction AFTER the fork syscall, with RAX=0
     * (child sees fork return 0).  Parent's RAX is set to child's pid by
     * the caller (fault_loop). */
    if (lucas_client_setup(child) != 0) return -(int64_t)13;

    /* Configure child's initial registers: copy parent's registers, then
     * override RAX = 0 (child gets 0 from fork) and RIP += 2 (advance past
     * the syscall instruction in the child too · the parent's RIP is
     * advanced by the fault loop after we return). */
    seL4_UserContext regs;
    seL4_TCB_ReadRegisters(parent->client_tcb, false, 0, 18, &regs);
    regs.rax = 0;
    regs.rip += 2;
    seL4_TCB_WriteRegisters(child->client_tcb, false, 0, 18, &regs);

    /* Resume the child. */
    seL4_TCB_Resume(child->client_tcb);

    return (int64_t)child->fake_pid;
}
```

- [ ] **Step 2: Wire syscalls 56/57 into dispatch + handlers_proc.c**

```c
int64_t lucas_sys_fork(sotbox_t *st, uint64_t _0, uint64_t _1, uint64_t _2,
                        uint64_t _3, uint64_t _4, uint64_t _5) {
    extern int64_t sotbox_fork(sotbox_t *);
    return sotbox_fork(st);
}

int64_t lucas_sys_clone(sotbox_t *st, uint64_t flags, uint64_t newsp,
                         uint64_t ptid, uint64_t tls,
                         uint64_t ctid, uint64_t _5) {
    /* L3a: ignore flags and treat as fork.  L3+ supports real clone() for
     * threads. */
    (void)flags; (void)newsp; (void)ptid; (void)tls; (void)ctid; (void)_5;
    return lucas_sys_fork(st, 0, 0, 0, 0, 0, 0);
}
```

- [ ] **Step 3: Commit + smoke (test binary in T12)**

```bash
git commit -m "feat(orch): fork() implementation · eager vspace copy"
```

---

### Task 10: execve() implementation

**Files:**
- Create: `src/orch/execve.c`
- Modify: `src/lucas/handlers_proc.c` (`lucas_sys_execve`)

execve() flow:
1. Resolve path via VFS · for L3a, the only "executable" path is `/bin/busybox` (other names like `ls`, `echo` are busybox applets that re-execve to argv[0]).
2. Read the ELF bytes from the backend.
3. Tear down current sotBox vspace mappings (release current PT_LOAD frames + stack + brk + mmap regions).
4. Reload via the elf_loader (same as initial spawn).
5. Reset stack with new argv/envp.
6. Resume the sotBox at the new entry point.

- [ ] **Step 1: Add `/bin/busybox` to static_vfs** (per spec Section 8 plus the readlink target we set in T4 of L2).

Actually we already set `/proc/self/exe` → `/bin/busybox` in the proc backend. Now we need actual file content for opening `/bin/busybox`. Approach: special-case the open path · when the client tries to open `/bin/busybox`, the static_vfs returns a handle backed by the orchestrator's embedded `busybox-static.bin`. Or: add a `/bin/busybox` entry to static_vfs pointing at the binary data.

For T10: hardcode that execve of `/bin/busybox` loads the orch's embedded busybox.

- [ ] **Step 2: src/orch/execve.c**

```c
int64_t sotbox_execve(sotbox_t *st, const char *path,
                       const char *const argv[], const char *const envp[]) {
    /* Resolve path.  For L3a only /bin/busybox is supported · L3+ adds
     * arbitrary VFS-backed binaries. */
    unsigned long elf_size;
    extern char _cpio_archive[], _cpio_archive_end[];
    const void *elf_bytes = cpio_get_file(_cpio_archive,
                                          _cpio_archive_end - _cpio_archive,
                                          "busybox-static.bin", &elf_size);
    if (!elf_bytes) return -(int64_t)2;  /* -ENOENT */

    /* Validate. */
    if (!lucas_elf_validate(elf_bytes, elf_size)) return -(int64_t)8;  /* -ENOEXEC */

    /* Tear down current vspace mappings.  For L3a, the simplest path is
     * to allocate a NEW vspace + ASID and rebind the TCB to it.  The old
     * vspace's frames are leaked · L3+ tracks them in sotbox_t and frees
     * properly. */
    /* ... reset client_vspace, client_vspace_abs ... */
    if (create_client_vspace(st) != 0) return -(int64_t)12;

    /* Reload ELF + redo stack. */
    if (lucas_elf_load_into_client(st, elf_bytes, elf_size) != 0) return -(int64_t)5;
    st->entry_point = lucas_elf_entry(elf_bytes);

    if (lucas_stack_setup(st, argv, envp) != 0) return -(int64_t)12;

    /* Rebind TCB's vspace + reset registers. */
    int err = seL4_TCB_SetSpace(st->client_tcb, st->fault_ep,
                                 st->client_cnode, seL4_NilData,
                                 st->client_vspace, seL4_NilData);
    if (err) return -(int64_t)5;

    seL4_UserContext regs;
    memset(&regs, 0, sizeof(regs));
    regs.rip = st->entry_point;
    regs.rsp = st->stack_top;
    seL4_TCB_WriteRegisters(st->client_tcb, false, 0, 18, &regs);

    /* execve does NOT return to the caller (or returns errno only on failure).
     * On success we've replaced the calling thread's image. */
    return 0;
}
```

- [ ] **Step 3: Wire syscall 59 (execve) into dispatch**

`LX_SYS_execve = 59`. Handler reads path string from client vspace via `lucas_copy_cstr_from_client`, then argv/envp (each is `char **` so iterative copy).

- [ ] **Step 4: Commit**

```bash
git commit -m "feat(orch): execve() · vspace reset + ELF reload"
```

---

### Task 11: wait4() implementation

**Files:**
- Create: `src/orch/wait.c`
- Modify: `src/lucas/handlers_proc.c` (`lucas_sys_wait4`)

L3a's wait4 is simple because we only have ONE running sotBox at a time (parent blocks while child runs). The mechanism:
1. Parent calls wait4 · we mark `st->waiting_for_child = child_pid` (or -1 for any).
2. The orchestrator's fault loop, when a child sotBox calls exit_group, sets the child's `st->exited = true` + `st->exit_code`, then looks for waiting parents and unblocks them (Reply with the exit status set in their RAX).
3. The parent's wait4 syscall reply is delayed until the child exits.

For the orchestrator's fault loop, the child's exit handling needs to NOT seL4_Reply immediately to the parent · instead, store the pending fault and resume the parent later.

- [ ] **Step 1: Pending-reply tracking in sotbox_t**

Add to `sotbox_t`:
```c
int          exited;
int          exit_code;
int          waiting_for_child;   /* -1 means any · 0 means not waiting */
int          parent_slot;
seL4_CPtr    pending_reply_cap;   /* set by fault loop when parent waits */
```

- [ ] **Step 2: src/orch/wait.c**

(detailed code · see implementation skeleton)

- [ ] **Step 3: Commit**

```bash
git commit -m "feat(orch): wait4() · parent block until child exit"
```

---

### Task 12: fork_test fixture · validation

A tiny x86_64 asm binary that:
1. Calls fork (rax=57).
2. Parent prints `parent` + wait4 + prints exit status.
3. Child prints `child` + exit_group(42).

Expected output: `parent`, `child`, `parent saw 42` (in some order, depending on scheduling).

- [ ] **Step 1**: `src/test/lucas_fork_test/fork_test.S`
- [ ] **Step 2**: Build static binary, commit to repo.
- [ ] **Step 3**: Add to orchestrator's CPIO.
- [ ] **Step 4**: Root invokes ORCH_OP_SPAWN with fork_test.bin (instead of busybox).
- [ ] **Step 5**: Smoke + commit.

---

### Task 13: L3a milestone marker

Update spec table: mark L3a ✓. Final smoke. Commit.

```bash
git commit --allow-empty -m "milestone(lucas): L3a orchestrator + fork + execve + wait4 · COMPLETE"
```

---

## Risks

- **Cap delegation API name uncertainty**: `sel4utils_copy_cap_to_process`, `bootstrap_use_current_1level`, `allocman_utspace_add_uts` names verified at build-time. Adjust per the actual headers if they differ.
- **Single sotBox-at-a-time concurrency**: L3a accepts this limitation. L3b (pipes need concurrency) revisits.
- **Eager fork is expensive for big vspaces**: busybox has ~1 MiB of text + small data. 4 MiB delegated untyped pool gives 3-4 fork generations before exhaustion. Demo binary in T12 is tiny (~5 KiB), so 16 forks possible.
- **execve frame leak**: T10 leaks the old vspace's frames (no munmap-from-table tracking yet). Acceptable for L3a; L3+ implements an `sotbox_vspace_release()` that walks our reservation table and frees frames.

## Self-Review

- [ ] Cap delegation works (orch sanity-allocates an EP).
- [ ] L2 demo still completes (busybox ls /etc) but driven by orch.
- [ ] Two-sotBox sequential test passes.
- [ ] fork_test prints both parent and child markers; wait4 returns 42.
- [ ] execve loads busybox into an existing sotBox successfully.
- [ ] L3a spec table marker updated.

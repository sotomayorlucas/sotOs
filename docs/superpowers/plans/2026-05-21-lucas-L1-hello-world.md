# LUCAS L1 (hello-world Linux) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run a static Linux x86_64 ELF binary on sotOs and have it print "hello world\n" to the serial console via the Linux `write(1, ...)` syscall, then exit cleanly via `exit_group(0)`.

**Architecture:** `src/lucas/` is a **static library** (sotOs-lucas) linked into the rootserver. Root, after spawning the STO server, calls `lucas_run_l1(&env, "hello-linux.bin")` and that function does two jobs sequentially: (1) loader — parse the Linux ELF (found in root's existing CPIO archive), allocate a fresh client TCB+vspace using root's vka/vspace/simple, map the PT_LOAD segments, set up the initial stack; (2) companion — bind a fault endpoint to the client, resume it, then loop receiving faults and emulating Linux syscalls. For L1 the launcher and companion run inside the root task's address space; the spec's `lucas-orchestrator` and the per-process companion split are L3 concepts.

**Why the in-root design** (revision after T3's first attempt revealed the issue): `sotos_spawn_child` (existing code) creates a spawned child with its own CSpace/vspace but does NOT delegate untyped caps. Children of the existing pattern (`sotOs-sto`, tests, benches) only do `seL4_Recv/Call` on one endpoint and never allocate anything new. LUCAS is the first child that needs to allocate frames/TCBs/endpoints — without untyped delegation it can't. Rather than build a new cap-delegation mechanism in `sotos_spawn_child` (deferred to L3 when we have the orchestrator anyway), we sidestep by running LUCAS inline in root. The L3 refactor will extract LUCAS back into its own process with proper cap delegation.

**Tech Stack:** C11, seL4 + libsel4 raw + sel4utils + vka + vspace + simple-default + libcpio (already in our `external/` from prior milestones). Linux x86_64 syscall ABI. Pre-built static asm ELF as test fixture. CMake + Ninja + just.

**Spec reference:** `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md` Sections 5, 6, 8, 12 (milestone L1).

**Critical risk to validate early (Task 11):** when a Linux ELF executes `syscall` with a Linux syscall number (e.g., RAX=1 for write), does seL4 actually deliver an undefined-syscall fault to the configured fault endpoint? If not, we need an alternative (binary patching, or a different trap mechanism). Task 11 verifies this assumption with a stub client; if it fails, stop and reassess before continuing.

---

## File Structure

**New files** (all under `src/lucas/` unless noted):

```
src/lucas/
├── CMakeLists.txt                 [Task 1]
├── README.md                      [Task 1]
├── main.c                         [Task 3]  entry, owns the client lifecycle + fault loop
├── state.h                        [Task 2]  lucas_state_t
├── elf_loader.c                   [Task 6]  ELF header parsing
├── elf_loader.h                   [Task 6]
├── elf_segments.c                 [Task 7]  PT_LOAD iteration + vspace mapping
├── client_setup.c                 [Task 10] TCB/CSpace/IPC buffer config
├── client_setup.h                 [Task 10]
├── stack_setup.c                  [Task 9]  argv/envp/auxv initial stack
├── stack_setup.h                  [Task 9]
├── fault_loop.c                   [Task 11] fault Recv + register read
├── fault_loop.h                   [Task 11]
├── dispatch.c                     [Task 13] syscall_no → handler table
├── dispatch.h                     [Task 13]
├── handlers_proc.c                [Tasks 15-17, 20-21] exit/exit_group/getpid/uname/sched_yield/arch_prctl
├── handlers_fs.c                  [Tasks 14, 20] write/read
├── handlers_mem.c                 [Tasks 18-19] brk/mmap
└── handlers.h                     [Task 13] common handler signatures

include/lucas/
├── syscalls.h                     [Task 2]  Linux x86_64 syscall numbers
└── linux_abi.h                    [Task 2]  struct utsname, mmap flags, errnos

src/test/lucas_hello/
├── CMakeLists.txt                 [Task 4]
├── hello.S                        [Task 4]  asm source
├── hello-linux.bin                [Task 4]  pre-built static ELF, committed
└── README.md                      [Task 4]  rebuild instructions
```

**Modified files:**

```
src/CMakeLists.txt                add_subdirectory(lucas)              [Task 1]
src/root/main.c                   spawn sotOs-lucas                    [Task 3]
src/root/CMakeLists.txt           add sotOs-lucas + hello-linux.bin    [Task 3, 5]
src/test/CMakeLists.txt           add_subdirectory(lucas_hello)        [Task 4]
```

---

## Global revision note (after T3 first attempt revealed an architectural issue)

The plan's original Task 3 was based on the assumption that LUCAS could be a regular spawned process with its own seL4 environment (vka/vspace/simple). That assumption was wrong: `sotos_spawn_child` does not delegate untyped caps to spawned children. Without untypeds, the companion cannot allocate frames/TCBs/endpoints.

T3 has been rewritten. Throughout T4-T22:

- The file `src/lucas/main.c` does NOT exist · references to it in later tasks mean `src/lucas/lucas_l1.c` instead.
- The global `g_state` does NOT exist · references to it mean the local `lucas_state_t st` variable inside `lucas_run_l1()`.
- The companion-owned `simple_t`/`vka_t`/`allocman`/`own_vspace` fields are now pointers borrowed from root's env (`st.simple`/`st.vka`/`st.parent_vspace`). Calls like `&st->vka` become `st->vka` (already a pointer). Calls like `&st->own_vspace` become `st->parent_vspace`.
- There is no separate `lucas_archive.o` · the rootserver's `children_archive.o` carries the Linux ELF, and `root` invokes `lucas_run_l1(...)` with the ELF bytes already located via `cpio_get_file`.

The seL4 calls and the syscall handlers themselves are unchanged structurally · only the ownership of the environment changes.

## Conventions for every task

- **Build verification:** `just -d /home/lkz/sotOs --justfile /home/lkz/sotOs/justfile build` from any cwd. Final line should not contain "FAILED" or "error".
- **QEMU smoke verification:** unless stated otherwise:
  ```
  timeout 12 qemu-system-x86_64 \
    -m 512 -display none -serial stdio \
    -enable-kvm -cpu host \
    -kernel /home/lkz/sotOs/build/images/kernel-x86_64-pc99 \
    -initrd /home/lkz/sotOs/build/images/sotOs-root-image-x86_64-pc99 2>&1 | tail -50
  ```
- **Commit style:** Conventional Commits, descriptive body. Always one logical change per commit, atomic.
- **Comments:** Rioplatense + technical English; commit messages in English.

---

### Task 1: Scaffold `src/lucas/` build target

**Files:**
- Create: `src/lucas/CMakeLists.txt`
- Create: `src/lucas/README.md`
- Modify: `src/CMakeLists.txt` (one line addition)

- [ ] **Step 1: Create `src/lucas/CMakeLists.txt` with placeholder executable**

```cmake
add_executable(sotOs-lucas
    main.c
)

target_include_directories(sotOs-lucas PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    .
)

target_link_libraries(sotOs-lucas
    sel4
    muslc
    sel4muslcsys
    sel4platsupport
    sel4simple
    sel4simple-default
    sel4allocman
    sel4vka
    sel4utils
    sel4debug
    utils
    cpio
)
```

- [ ] **Step 2: Create minimal `src/lucas/main.c`**

```c
#include <stdio.h>

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    printf("[lucas] placeholder build · L1 task 1\n");
    while (1) {}
    return 0;
}
```

- [ ] **Step 3: Create `src/lucas/README.md`**

```markdown
# LUCAS · Linux Unified Compatibility Abstraction Subsystem

L1 milestone: load and run a static Linux ELF that calls
`write(1, "hello world\n", ...) + exit_group(0)`.

This binary (sotOs-lucas) acts as both ELF loader and per-client
syscall companion for L1. The orchestrator/multi-client split arrives
in L2+.

See `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md`
for the full architecture.
```

- [ ] **Step 4: Hook into `src/CMakeLists.txt`**

Edit `src/CMakeLists.txt`. After `add_subdirectory(bench)` and before `add_subdirectory(root)`, add:

```cmake
add_subdirectory(lucas)
```

The full src/CMakeLists.txt should now read (in this order):
```cmake
add_subdirectory(sto)
add_subdirectory(test)
add_subdirectory(bench)
add_subdirectory(lucas)
add_subdirectory(root)
```

- [ ] **Step 5: Build and verify**

Run: `just -d /home/lkz/sotOs --justfile /home/lkz/sotOs/justfile build`
Expected: ends with `Generating images/sotOs-root-image-x86_64-pc99`, no errors. New target `sotOs-lucas` appears in build output.

Verify the binary exists: `test -f /home/lkz/sotOs/build/projects/sotOs/lucas/sotOs-lucas && echo OK`

- [ ] **Step 6: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "build(lucas): scaffold sotOs-lucas placeholder target

L1 milestone groundwork. Empty main.c that just spins; further tasks
add ELF loading, fault handling, and syscall handlers.

See docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md
and docs/superpowers/plans/2026-05-21-lucas-L1-hello-world.md."
```

---

### Task 2: Linux ABI headers + lucas_state_t

**Files:**
- Create: `include/lucas/syscalls.h`
- Create: `include/lucas/linux_abi.h`
- Create: `src/lucas/state.h`

- [ ] **Step 1: Create `include/lucas/syscalls.h`**

```c
/*
 * sotOs · Linux x86_64 syscall numbers.
 *
 * Subset relevant to L1 (and forward to L2+). Source of truth is
 * Linux's arch/x86/entry/syscalls/syscall_64.tbl.
 */

#ifndef SOTOS_LUCAS_SYSCALLS_H
#define SOTOS_LUCAS_SYSCALLS_H

#define LX_SYS_read          0
#define LX_SYS_write         1
#define LX_SYS_open          2
#define LX_SYS_close         3
#define LX_SYS_stat          4
#define LX_SYS_fstat         5
#define LX_SYS_lseek         8
#define LX_SYS_mmap          9
#define LX_SYS_munmap        11
#define LX_SYS_brk           12
#define LX_SYS_rt_sigaction  13
#define LX_SYS_ioctl         16
#define LX_SYS_writev        20
#define LX_SYS_access        21
#define LX_SYS_sched_yield   24
#define LX_SYS_dup           32
#define LX_SYS_nanosleep     35
#define LX_SYS_getpid        39
#define LX_SYS_exit          60
#define LX_SYS_uname         63
#define LX_SYS_fcntl         72
#define LX_SYS_getcwd        79
#define LX_SYS_readlink      89
#define LX_SYS_gettimeofday  96
#define LX_SYS_getuid        102
#define LX_SYS_getgid        104
#define LX_SYS_geteuid       107
#define LX_SYS_getegid       108
#define LX_SYS_arch_prctl    158
#define LX_SYS_set_tid_address 218
#define LX_SYS_clock_gettime 228
#define LX_SYS_exit_group    231

#endif /* SOTOS_LUCAS_SYSCALLS_H */
```

- [ ] **Step 2: Create `include/lucas/linux_abi.h`**

```c
/*
 * sotOs · Linux ABI structures + flags used at the syscall boundary.
 *
 * Field layouts must match what Linux x86_64 binaries (musl or static asm)
 * expect. Verified against the Linux kernel headers.
 */

#ifndef SOTOS_LUCAS_LINUX_ABI_H
#define SOTOS_LUCAS_LINUX_ABI_H

#include <stdint.h>

/* uname() · 6 fixed-size strings of 65 bytes each */
struct lx_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

/* mmap flags · subset */
#define LX_PROT_READ     0x1
#define LX_PROT_WRITE    0x2
#define LX_PROT_EXEC     0x4

#define LX_MAP_PRIVATE   0x02
#define LX_MAP_ANONYMOUS 0x20
#define LX_MAP_FIXED     0x10

/* arch_prctl codes */
#define LX_ARCH_SET_FS   0x1002
#define LX_ARCH_GET_FS   0x1003
#define LX_ARCH_SET_GS   0x1001
#define LX_ARCH_GET_GS   0x1004

/* Linux errno values used in v1 (negated when returned) */
#define LX_ENOSYS        38
#define LX_EBADF         9
#define LX_EINVAL        22
#define LX_EFAULT        14
#define LX_ENOMEM        12

#endif /* SOTOS_LUCAS_LINUX_ABI_H */
```

- [ ] **Step 3: Create `src/lucas/state.h`**

```c
/*
 * sotOs · LUCAS companion state.
 *
 * One instance per Linux client. Holds caps to the client (TCB / vspace /
 * fault EP) and Linux process state mirrored from the client's perspective.
 *
 * No malloc · all bounded (LUCAS_MAX_FDS, etc).
 */

#ifndef SOTOS_LUCAS_STATE_H
#define SOTOS_LUCAS_STATE_H

#include <stdint.h>
#include <stddef.h>
#include <sel4/sel4.h>
#include <vka/vka.h>
#include <vspace/vspace.h>
#include <simple/simple.h>
#include <allocman/allocman.h>

#define LUCAS_MAX_FDS         16
#define LUCAS_PATH_MAX        256
#define LUCAS_INITIAL_STACK   (64 * 1024)
#define LUCAS_DEFAULT_BRK     (16 * 1024)   /* initial heap allowance */
#define LUCAS_MMAP_BASE       0x40000000UL  /* where MAP_ANONYMOUS lives */

typedef struct lucas_state {
    /* Companion's own seL4 environment */
    simple_t              simple;
    vka_t                 vka;
    allocman_t           *allocman;
    seL4_BootInfo        *boot_info;
    vspace_t              own_vspace;
    sel4utils_alloc_data_t own_vspace_data;

    /* Client's caps and address space */
    seL4_CPtr   client_tcb;
    seL4_CPtr   client_vspace;
    seL4_CPtr   client_cnode;
    seL4_CPtr   fault_ep;
    seL4_CPtr   client_ipc_buffer_frame;
    vspace_t    client_vspace_abs;
    sel4utils_alloc_data_t client_vspace_data;

    /* Linux process state */
    uintptr_t   entry_point;        /* RIP at start */
    uintptr_t   stack_top;          /* RSP at start */
    uintptr_t   brk_base;
    uintptr_t   brk_top;
    uintptr_t   mmap_high_water;
    int         fd_table[LUCAS_MAX_FDS];   /* 0=closed; <0=fake_fs entry; 1=stdout, 2=stderr (sentinel) */

    int         fake_pid;
    int         exited;
    int         exit_code;
} lucas_state_t;

#endif /* SOTOS_LUCAS_STATE_H */
```

- [ ] **Step 4: Verify headers parse with gcc**

```bash
gcc -fsyntax-only -I/home/lkz/sotOs/include -x c /home/lkz/sotOs/include/lucas/syscalls.h && echo "syscalls.h OK"
gcc -fsyntax-only -I/home/lkz/sotOs/include -x c /home/lkz/sotOs/include/lucas/linux_abi.h && echo "linux_abi.h OK"
```
Expected: both print "OK". (state.h depends on seL4 includes — leave for later when built in context.)

- [ ] **Step 5: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): Linux ABI headers + companion state struct

include/lucas/syscalls.h: Linux x86_64 syscall numbers (subset).
include/lucas/linux_abi.h: utsname, mmap flags, errnos, arch_prctl codes.
src/lucas/state.h: lucas_state_t with bounded fd_table, brk/mmap tracking,
client caps. No malloc."
```

---

### Task 3 (REVISED): Convert sotOs-lucas to a static library + add lucas_run_l1() entry, called from root

**Architecture change from prior T3 attempt**: LUCAS no longer runs as a separately spawned process. It runs inline in root, sharing root's vka/vspace/simple. See the plan header for rationale.

**Files:**
- Modify: `src/lucas/CMakeLists.txt` (add_executable → add_library STATIC)
- Replace: `src/lucas/main.c` → delete it, replace with `src/lucas/lucas_l1.c`
- Create: `src/lucas/lucas_l1.h` (public API)
- Modify: `src/lucas/state.h` (state struct now borrows root's env rather than owning one)
- Modify: `src/root/CMakeLists.txt` (link sotOs-lucas; remove from CHILD_BINS)
- Modify: `src/root/main.c` (call lucas_run_l1 after server spawn)

- [ ] **Step 1: Convert `src/lucas/CMakeLists.txt` to a static library**

Replace the entire file:

```cmake
add_library(sotOs-lucas STATIC
    lucas_l1.c
)

target_include_directories(sotOs-lucas PUBLIC
    ${CMAKE_SOURCE_DIR}/include
    .
)

target_link_libraries(sotOs-lucas
    sel4
    muslc
    sel4muslcsys
    sel4platsupport
    sel4simple
    sel4allocman
    sel4vka
    sel4utils
    sel4debug
    utils
    cpio
)
```

- [ ] **Step 2: Delete `src/lucas/main.c`**

```bash
rm /home/lkz/sotOs/src/lucas/main.c
```

The library has no entry point; root calls into it via `lucas_run_l1()`.

- [ ] **Step 3: Update `src/lucas/state.h`** — state borrows root's environment

The companion no longer owns a vka/vspace/simple/allocman. It receives pointers to root's. Replace the full content of `src/lucas/state.h` with:

```c
/*
 * sotOs · LUCAS L1 state.
 *
 * One instance per Linux client. Holds caps to the client (TCB / vspace /
 * fault EP) and Linux process state. For L1, the seL4 environment (vka,
 * vspace, simple) is borrowed from the root task; the L3 refactor that
 * extracts LUCAS into its own process will let it own its environment.
 *
 * No malloc · all bounded (LUCAS_MAX_FDS, etc).
 */

#ifndef SOTOS_LUCAS_STATE_H
#define SOTOS_LUCAS_STATE_H

#include <stdint.h>
#include <stddef.h>
#include <sel4/sel4.h>
#include <vka/vka.h>
#include <vspace/vspace.h>
#include <simple/simple.h>
#include <sel4utils/vspace.h>

#define LUCAS_MAX_FDS         16
#define LUCAS_PATH_MAX        256
#define LUCAS_INITIAL_STACK   (64 * 1024)
#define LUCAS_MMAP_BASE       0x40000000UL  /* where MAP_ANONYMOUS lives */

typedef struct lucas_state {
    /* Borrowed from root's environment · NOT freed by lucas. */
    simple_t   *simple;
    vka_t      *vka;
    vspace_t   *parent_vspace;   /* root's vspace · used for copy ops */

    /* Client-specific caps and address space (owned by lucas). */
    seL4_CPtr   client_tcb;
    seL4_CPtr   client_vspace;
    seL4_CPtr   client_cnode;
    seL4_CPtr   fault_ep;
    seL4_CPtr   client_ipc_buffer_frame;
    vspace_t    client_vspace_abs;
    sel4utils_alloc_data_t client_vspace_data;

    /* Linux process state */
    uintptr_t   entry_point;
    uintptr_t   stack_top;
    uintptr_t   brk_base;
    uintptr_t   brk_top;
    uintptr_t   mmap_high_water;
    int         fd_table[LUCAS_MAX_FDS];

    int         fake_pid;
    int         exited;
    int         exit_code;
} lucas_state_t;

#endif /* SOTOS_LUCAS_STATE_H */
```

- [ ] **Step 4: Create `src/lucas/lucas_l1.h`** — public entry API

```c
/*
 * sotOs · LUCAS L1 public API.
 *
 * For L1: a single entry point `lucas_run_l1()` called by root after
 * server spawning. It loads the named Linux ELF from root's CPIO archive,
 * creates a client process, and runs the syscall fault loop until the
 * client exits. Returns the client's exit code.
 */

#ifndef SOTOS_LUCAS_L1_H
#define SOTOS_LUCAS_L1_H

#include <sel4/sel4.h>
#include <vka/vka.h>
#include <vspace/vspace.h>
#include <simple/simple.h>

/* Run one Linux ELF to completion under LUCAS.
 *
 * Inputs:
 *   simple, vka, parent_vspace · the host (root task) environment.
 *   elf_bytes, elf_size        · pointer to the static Linux ELF in memory
 *                                 (usually retrieved via cpio_get_file).
 *
 * Returns the client's exit_group code on normal termination, or -1 on
 * setup failure.
 *
 * For L1 this is single-shot: one ELF, one client TCB, the function
 * returns when exit_group is called.
 */
int lucas_run_l1(simple_t *simple,
                  vka_t *vka,
                  vspace_t *parent_vspace,
                  const void *elf_bytes,
                  unsigned long elf_size);

#endif /* SOTOS_LUCAS_L1_H */
```

- [ ] **Step 5: Create `src/lucas/lucas_l1.c`** — entry skeleton

```c
/*
 * sotOs · LUCAS L1 entry implementation.
 *
 * Phase 1: receive host env + ELF bytes from root.
 * Phase 2: validate ELF, walk PT_LOAD segments (Task 6-7).
 * Phase 3: allocate client vspace, map segments, set up stack (Task 8-9).
 * Phase 4: allocate client TCB, fault EP, configure (Task 10).
 * Phase 5: enter fault loop until client exits (Tasks 11-21).
 */

#include "lucas_l1.h"
#include "state.h"

#include <stdio.h>
#include <string.h>

int lucas_run_l1(simple_t *simple,
                  vka_t *vka,
                  vspace_t *parent_vspace,
                  const void *elf_bytes,
                  unsigned long elf_size) {
    lucas_state_t st;
    memset(&st, 0, sizeof(st));
    st.simple        = simple;
    st.vka           = vka;
    st.parent_vspace = parent_vspace;

    printf("[lucas] L1 starting · elf=%p size=%lu\n", elf_bytes, elf_size);
    printf("[lucas] companion alive, environment borrowed from root\n");

    /* TODO Tasks 6-21:
     *   - validate ELF (Task 6)
     *   - allocate client vspace (Task 8)
     *   - map PT_LOAD segments (Task 8)
     *   - set up stack (Task 9)
     *   - configure client TCB + fault EP (Task 10)
     *   - run fault loop (Tasks 11-19)
     */
    printf("[lucas] L1 stub returning · client loading deferred to Task 6+\n");
    return 0;
}
```

- [ ] **Step 6: Modify `src/root/CMakeLists.txt`** — link the library, drop the binary from CHILD_BINS

Remove `"$<TARGET_FILE:sotOs-lucas>"` from `CHILD_BINS` and remove `sotOs-lucas` from `DEPENDS` of MakeCPIO. The library is linked into the rootserver, not packaged in the CPIO. Final CHILD_BINS should match the pre-T3-attempt state (the 9 existing children). Then add to `target_link_libraries(sotOs-root ...)`:

```cmake
target_link_libraries(sotOs-root
    sel4
    muslc
    sel4muslcsys
    sel4platsupport
    sel4simple
    sel4simple-default
    sel4allocman
    sel4vka
    sel4utils
    sel4debug
    utils
    sotOs-lucas
)
```

(Add `sotOs-lucas` to the existing target_link_libraries list of sotOs-root. The other lines should remain unchanged.)

- [ ] **Step 7: Modify `src/root/main.c`** — call lucas_run_l1 after server spawn

Add at the top of `src/root/main.c`:

```c
#include "../lucas/lucas_l1.h"
#include <cpio/cpio.h>
```

After the spawn of `sotOs-sto_cap_revoke` (the `revoke_ep` block), and BEFORE the existing comment about sto_conflict/sto_attacker, add:

```c
    /* L1: run LUCAS inline. Read the Linux ELF from the rootserver's
     * embedded CPIO archive (already linked here as _cpio_archive). */
    extern char _cpio_archive[];
    extern char _cpio_archive_end[];
    unsigned long cpio_size = (unsigned long)(_cpio_archive_end - _cpio_archive);
    unsigned long elf_size = 0;
    const void *elf_bytes = cpio_get_file(_cpio_archive, cpio_size,
                                           "hello-linux.bin", &elf_size);
    if (elf_bytes != NULL) {
        printf("[root] found hello-linux.bin in CPIO (%lu bytes) · invoking LUCAS\n",
               elf_size);
        int rc = lucas_run_l1(&env.simple, &env.vka, &env.vspace,
                               elf_bytes, elf_size);
        printf("[root] LUCAS returned %d\n", rc);
    } else {
        printf("[root] hello-linux.bin not in CPIO yet (added in Task 5)\n");
    }
```

Note: at this stage (T3 just done), `hello-linux.bin` is not yet in the CPIO — that's Task 5. So we expect the `else` branch to fire. T5 will make the `if` branch take over.

- [ ] **Step 8: Build**

```bash
just -d /home/lkz/sotOs --justfile /home/lkz/sotOs/justfile build
```

Expected: completes without errors. Look for `Linking C static library projects/sotOs/lucas/libsotOs-lucas.a` and `Linking C executable projects/sotOs/root/sotOs-root` (now linking the static lib).

- [ ] **Step 9: QEMU smoke**

Standard QEMU command.

Expected output includes:
```
[root] bootstrap OK · root task environment ready
[root] spawned sotOs-sto (badge=4096, ...)
[root] spawned sotOs-sto_hello (badge=40961, ...)
[root] spawned sotOs-sto_cap_revoke (badge=40962, ...)
[root] hello-linux.bin not in CPIO yet (added in Task 5)
[hello] sto_test · OK
[cap_revoke] sto_cap_revoke · OK · cap revoked on abort
```

(All existing test paths should keep working since lucas is no longer crowding the CPIO with its own binary or the untyped budget with a spawned process.)

- [ ] **Step 10: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "refactor(lucas): convert to static library, call from root

L1 task 3 (revised after the first attempt revealed that spawned-child
processes do not receive untyped caps from root, so a separate lucas
process cannot allocate the client's TCB/vspace/frames).

Architecture change for L1:
  - src/lucas/ is now a static library (libsotOs-lucas.a), not a binary.
  - root links the library and calls lucas_run_l1(&env, elf_bytes, ...)
    after spawning the STO server.
  - lucas_run_l1 receives root's vka/vspace/simple as borrowed pointers.
  - In L3 (orchestrator + per-client companions) we extract LUCAS back
    into its own process with proper cap delegation; the lucas_run_l1
    API stays the same shape.

This commit only adds the library skeleton + plumbing.  Tasks 6-21
fill in ELF loading, client TCB setup, and the fault loop."
```

---

### Task 4: Pre-built Linux hello binary fixture

**Files:**
- Create: `src/test/lucas_hello/hello.S`
- Create: `src/test/lucas_hello/README.md`
- Create: `src/test/lucas_hello/hello-linux.bin` (built artifact)
- Create: `src/test/lucas_hello/CMakeLists.txt`
- Modify: `src/test/CMakeLists.txt`

- [ ] **Step 1: Create `src/test/lucas_hello/hello.S`**

```asm
/*
 * sotOs · LUCAS L1 test fixture · static x86_64 Linux ELF.
 *
 * Uses only write(2) and exit_group(2). No libc, no TLS, no brk.
 * Designed to be the smallest possible binary that exercises the
 * happy path of our companion.
 *
 * Build (on a Linux host with binutils):
 *   gcc -nostdlib -static -no-pie -o hello-linux.bin hello.S
 *   strip hello-linux.bin
 *
 * Verify it works on Linux first:
 *   ./hello-linux.bin   # should print "hello world\n" and exit 0
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    # write(1, msg, 12)
    mov rax, 1            # SYS_write
    mov rdi, 1            # fd = stdout
    lea rsi, [rip + msg]
    mov rdx, 12           # length of "hello world\n"
    syscall

    # exit_group(0)
    mov rax, 231          # SYS_exit_group
    xor rdi, rdi          # code = 0
    syscall

    # not reached
    ud2

.section .rodata
msg:
    .ascii "hello world\n"
```

- [ ] **Step 2: Build the binary on the host**

```bash
cd /home/lkz/sotOs/src/test/lucas_hello
gcc -nostdlib -static -no-pie -o hello-linux.bin hello.S
strip hello-linux.bin
ls -la hello-linux.bin
file hello-linux.bin
```

Expected:
- `hello-linux.bin` size around 4-8 KB.
- `file` output includes "ELF 64-bit LSB executable, x86-64, ... statically linked".

- [ ] **Step 3: Test the binary on the host (sanity)**

```bash
chmod +x /home/lkz/sotOs/src/test/lucas_hello/hello-linux.bin
/home/lkz/sotOs/src/test/lucas_hello/hello-linux.bin
echo "Exit: $?"
```

Expected:
```
hello world
Exit: 0
```

If this fails, fix the asm before continuing.

- [ ] **Step 4: Create `src/test/lucas_hello/README.md`**

```markdown
# lucas_hello · L1 test fixture

`hello-linux.bin` is a pre-built static x86_64 Linux ELF used as the
test fixture for LUCAS milestone L1. It calls only `write(1, ...)` and
`exit_group(0)`. The asm source is `hello.S`.

## Rebuild

On any Linux host with binutils and a recent gcc:

```bash
gcc -nostdlib -static -no-pie -o hello-linux.bin hello.S
strip hello-linux.bin
```

Verify on the host before re-committing:

```bash
./hello-linux.bin && echo "host OK"
```

## Why commit the binary

The build uses the host's gcc, which works fine for L1. Once LUCAS
grows we may add a proper CMake `add_custom_command` driving an
external toolchain. For now, committing the ~5KB binary keeps the
build self-contained.
```

- [ ] **Step 5: Create `src/test/lucas_hello/CMakeLists.txt`**

```cmake
# Marker target for the L1 hello fixture · the binary is pre-built and
# committed; CMake doesn't compile it. We expose its path as a variable
# for the rootserver's CPIO bundling step (see src/root/CMakeLists.txt).

set(LUCAS_HELLO_BIN
    "${CMAKE_CURRENT_SOURCE_DIR}/hello-linux.bin"
    CACHE FILEPATH "Path to the pre-built static Linux hello ELF"
    FORCE)

if(NOT EXISTS "${LUCAS_HELLO_BIN}")
    message(WARNING "lucas_hello: ${LUCAS_HELLO_BIN} not found · rebuild per README.md")
endif()
```

- [ ] **Step 6: Hook into `src/test/CMakeLists.txt`**

Add the line at the end:

```cmake
add_subdirectory(lucas_hello)
```

The file should now read:
```cmake
add_subdirectory(sto_hello)
add_subdirectory(sto_conflict)
add_subdirectory(sto_attacker)
add_subdirectory(sto_cap_revoke)
add_subdirectory(lucas_hello)
```

- [ ] **Step 7: Build**

Run the build. Expected: no errors, and at configure time you should see no warning about LUCAS_HELLO_BIN missing.

- [ ] **Step 8: Commit (including the binary)**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "test(lucas_hello): static Linux hello-world ELF fixture

src/test/lucas_hello/hello.S: minimal asm, calls write(1) + exit_group(0).
hello-linux.bin: pre-built x86_64 ELF, verified runs on host Linux.
README.md: rebuild instructions.

The binary will be embedded in the rootserver CPIO archive (Task 5)
so the LUCAS companion can load it from there."
```

---

### Task 5: Embed hello-linux.bin in the rootserver CPIO

**Files:**
- Modify: `src/root/CMakeLists.txt`

- [ ] **Step 1: Update CHILD_BINS to include the Linux fixture**

In `src/root/CMakeLists.txt`, append `${LUCAS_HELLO_BIN}` to `CHILD_BINS`. Note: sotOs-lucas is NOT in this list (it's a static library linked into root, not a spawned process; see Task 3 revised).

```cmake
set(CHILD_BINS
    "$<TARGET_FILE:sotOs-sto>"
    "$<TARGET_FILE:sotOs-sto_hello>"
    "$<TARGET_FILE:sotOs-sto_conflict>"
    "$<TARGET_FILE:sotOs-sto_attacker>"
    "$<TARGET_FILE:sotOs-sto_cap_revoke>"
    "$<TARGET_FILE:sotOs-bench_baseline>"
    "$<TARGET_FILE:sotOs-bench_sto_ops>"
    "$<TARGET_FILE:sotOs-bench_throughput>"
    "$<TARGET_FILE:sotOs-bench_sweep_cost>"
    "${LUCAS_HELLO_BIN}"
)
MakeCPIO(children_archive.o "${CHILD_BINS}"
    DEPENDS sotOs-sto sotOs-sto_hello sotOs-sto_conflict sotOs-sto_attacker
            sotOs-sto_cap_revoke
            sotOs-bench_baseline sotOs-bench_sto_ops
            sotOs-bench_throughput sotOs-bench_sweep_cost
            "${LUCAS_HELLO_BIN}")
```

- [ ] **Step 2: Build**

Run the build. Expected: the CPIO step now logs `Generate CPIO archive children_archive.o` and the final image size grows by ~the size of hello-linux.bin (~5KB).

Verify the image:
```bash
ls -la /home/lkz/sotOs/build/images/sotOs-root-image-x86_64-pc99
```
The size should be a few KB larger than before.

- [ ] **Step 3: QEMU smoke (sanity, no behavior change yet)**

Run QEMU. Expected: same logs as Task 3 (lucas alive, waiting). The Linux ELF is in the CPIO but lucas hasn't been told to read it yet (Tasks 6+).

- [ ] **Step 4: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "build(root): embed hello-linux.bin in rootserver CPIO archive

The fixture is now reachable from inside the sotOs runtime via libcpio
lookup by name. Companion (Task 6 onward) will load it from there.
Image size grew by ~5KB."
```

---

### Task 6: ELF header validation

**Files:**
- Create: `src/lucas/elf_loader.h`
- Create: `src/lucas/elf_loader.c`
- Modify: `src/lucas/CMakeLists.txt`
- Modify: `src/lucas/main.c`

- [ ] **Step 1: Create `src/lucas/elf_loader.h`**

```c
/*
 * sotOs · LUCAS L1 · static x86_64 ELF loader.
 *
 * No dynamic linker. No interpreter. No relocations.
 * Validates the header and exposes PT_LOAD iteration.
 */

#ifndef SOTOS_LUCAS_ELF_LOADER_H
#define SOTOS_LUCAS_ELF_LOADER_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* Subset of Elf64_Ehdr; matches the on-disk layout exactly. */
typedef struct __attribute__((packed)) {
    uint8_t   e_ident[16];
    uint16_t  e_type;
    uint16_t  e_machine;
    uint32_t  e_version;
    uint64_t  e_entry;
    uint64_t  e_phoff;
    uint64_t  e_shoff;
    uint32_t  e_flags;
    uint16_t  e_ehsize;
    uint16_t  e_phentsize;
    uint16_t  e_phnum;
    uint16_t  e_shentsize;
    uint16_t  e_shnum;
    uint16_t  e_shstrndx;
} lucas_elf64_ehdr_t;

/* Subset of Elf64_Phdr. */
typedef struct __attribute__((packed)) {
    uint32_t  p_type;
    uint32_t  p_flags;
    uint64_t  p_offset;
    uint64_t  p_vaddr;
    uint64_t  p_paddr;
    uint64_t  p_filesz;
    uint64_t  p_memsz;
    uint64_t  p_align;
} lucas_elf64_phdr_t;

#define LUCAS_PT_NULL    0
#define LUCAS_PT_LOAD    1
#define LUCAS_PT_INTERP  3

#define LUCAS_PF_X       0x1
#define LUCAS_PF_W       0x2
#define LUCAS_PF_R       0x4

#define LUCAS_ET_EXEC    2
#define LUCAS_ET_DYN     3

#define LUCAS_EM_X86_64  62

/* Validate the file is a static x86_64 ELF we can load.
 * Returns true on OK, false with a printf-logged reason on failure. */
bool lucas_elf_validate(const void *elf_bytes, size_t size);

/* Get the entry point virtual address from a validated ELF. */
uint64_t lucas_elf_entry(const void *elf_bytes);

#endif /* SOTOS_LUCAS_ELF_LOADER_H */
```

- [ ] **Step 2: Create `src/lucas/elf_loader.c`**

```c
#include "elf_loader.h"
#include <string.h>
#include <stdio.h>

static const uint8_t lucas_elf_magic[4] = { 0x7f, 'E', 'L', 'F' };

bool lucas_elf_validate(const void *elf_bytes, size_t size) {
    if (size < sizeof(lucas_elf64_ehdr_t)) {
        printf("[lucas] elf: too small (%zu bytes)\n", size);
        return false;
    }
    const lucas_elf64_ehdr_t *eh = (const lucas_elf64_ehdr_t *)elf_bytes;

    if (memcmp(eh->e_ident, lucas_elf_magic, 4) != 0) {
        printf("[lucas] elf: bad magic\n");
        return false;
    }
    if (eh->e_ident[4] != 2) {       /* ELFCLASS64 */
        printf("[lucas] elf: not 64-bit\n");
        return false;
    }
    if (eh->e_ident[5] != 1) {       /* ELFDATA2LSB */
        printf("[lucas] elf: not little-endian\n");
        return false;
    }
    if (eh->e_type != LUCAS_ET_EXEC && eh->e_type != LUCAS_ET_DYN) {
        printf("[lucas] elf: unsupported e_type=%u\n", eh->e_type);
        return false;
    }
    if (eh->e_machine != LUCAS_EM_X86_64) {
        printf("[lucas] elf: not x86_64 (machine=%u)\n", eh->e_machine);
        return false;
    }
    if (eh->e_phentsize != sizeof(lucas_elf64_phdr_t)) {
        printf("[lucas] elf: unexpected phentsize=%u\n", eh->e_phentsize);
        return false;
    }
    if (eh->e_phoff + (uint64_t)eh->e_phnum * eh->e_phentsize > size) {
        printf("[lucas] elf: phdr table out of bounds\n");
        return false;
    }

    /* Static ELF check: must NOT have PT_INTERP. */
    const lucas_elf64_phdr_t *ph =
        (const lucas_elf64_phdr_t *)((const uint8_t *)elf_bytes + eh->e_phoff);
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        if (ph[i].p_type == LUCAS_PT_INTERP) {
            printf("[lucas] elf: PT_INTERP present (dynamic ELF), not supported in L1\n");
            return false;
        }
    }

    printf("[lucas] elf: valid 64-bit x86_64 %s, entry=0x%lx, phnum=%u\n",
           eh->e_type == LUCAS_ET_EXEC ? "EXEC" : "DYN",
           (unsigned long)eh->e_entry, eh->e_phnum);
    return true;
}

uint64_t lucas_elf_entry(const void *elf_bytes) {
    const lucas_elf64_ehdr_t *eh = (const lucas_elf64_ehdr_t *)elf_bytes;
    return eh->e_entry;
}
```

- [ ] **Step 3: Add elf_loader.c to `src/lucas/CMakeLists.txt`**

```cmake
add_executable(sotOs-lucas
    main.c
    elf_loader.c
)
```

- [ ] **Step 4: Wire validation into `lucas_run_l1` in `src/lucas/lucas_l1.c`**

In `src/lucas/lucas_l1.c`, add `#include "elf_loader.h"` near the top. Then in `lucas_run_l1`, immediately after the initial `printf` and the state init, call the validator on the elf_bytes that root passed in:

```c
    if (!lucas_elf_validate(elf_bytes, elf_size)) {
        printf("[lucas] ELF validation failed · aborting client\n");
        return -1;
    }
    st.entry_point = lucas_elf_entry(elf_bytes);
```

The CPIO lookup itself was done in root (Task 3 revised), so lucas just operates on the bytes.

Update `src/lucas/CMakeLists.txt` source list to include elf_loader.c:

```cmake
add_library(sotOs-lucas STATIC
    lucas_l1.c
    elf_loader.c
)
```

- [ ] **Step 5: Build**

Expected: build succeeds. The library now contains both lucas_l1.c and elf_loader.c.

- [ ] **Step 6: QEMU smoke**

Expected serial output (after Task 5 added hello-linux.bin to the CPIO):
```
[root] found hello-linux.bin in CPIO (4760 bytes) · invoking LUCAS
[lucas] L1 starting · elf=... size=4760
[lucas] companion alive, environment borrowed from root
[lucas] elf: valid 64-bit x86_64 EXEC, entry=0x401000, phnum=3
[root] LUCAS returned 0
```

(Exact size and entry depend on the actual binary.)

- [ ] **Step 7: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): ELF header validation in lucas_run_l1

elf_loader.c/.h: parses Elf64 header, validates 64-bit LSB x86_64,
EXEC or static DYN, no PT_INTERP. Logs entry point and phnum.

Wired into lucas_run_l1 · the CPIO lookup is already done by root,
which passes the ELF bytes to LUCAS as a parameter.

QEMU smoke confirms: root finds the binary, hands it to LUCAS, and
LUCAS validates the header before proceeding."
```

---

### Task 7: PT_LOAD iteration

**Files:**
- Modify: `src/lucas/elf_loader.h`
- Modify: `src/lucas/elf_loader.c`
- Modify: `src/lucas/main.c`

- [ ] **Step 1: Add PT_LOAD iterator API to elf_loader.h**

Append before `#endif`:

```c
/* Callback called for each PT_LOAD segment. Return false to abort. */
typedef bool (*lucas_pt_load_cb)(const lucas_elf64_phdr_t *ph,
                                  const void *segment_data,
                                  void *user);

/* Walk PT_LOAD segments of a validated ELF. */
bool lucas_elf_walk_pt_load(const void *elf_bytes,
                             lucas_pt_load_cb cb,
                             void *user);
```

- [ ] **Step 2: Implement in elf_loader.c**

Append:

```c
bool lucas_elf_walk_pt_load(const void *elf_bytes,
                             lucas_pt_load_cb cb,
                             void *user) {
    const lucas_elf64_ehdr_t *eh = (const lucas_elf64_ehdr_t *)elf_bytes;
    const lucas_elf64_phdr_t *ph =
        (const lucas_elf64_phdr_t *)((const uint8_t *)elf_bytes + eh->e_phoff);
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        if (ph[i].p_type != LUCAS_PT_LOAD) continue;
        const void *seg_data = (const uint8_t *)elf_bytes + ph[i].p_offset;
        if (!cb(&ph[i], seg_data, user)) return false;
    }
    return true;
}
```

- [ ] **Step 3: In main.c, call walk_pt_load with a logging-only callback**

Add after `lucas_elf_validate(...)`:

```c
    static bool log_pt_load(const lucas_elf64_phdr_t *ph,
                             const void *segment_data,
                             void *user) {
        (void)segment_data; (void)user;
        printf("[lucas]   PT_LOAD vaddr=0x%lx filesz=0x%lx memsz=0x%lx flags=%c%c%c\n",
               (unsigned long)ph->p_vaddr,
               (unsigned long)ph->p_filesz,
               (unsigned long)ph->p_memsz,
               (ph->p_flags & LUCAS_PF_R) ? 'R' : '-',
               (ph->p_flags & LUCAS_PF_W) ? 'W' : '-',
               (ph->p_flags & LUCAS_PF_X) ? 'X' : '-');
        return true;
    }
    lucas_elf_walk_pt_load(elf_bytes, log_pt_load, NULL);
```

(C does not allow nested functions in standard C11, so move `log_pt_load` to file scope at the top of main.c, above `int main(...)`.)

- [ ] **Step 4: Build + smoke**

Expected serial output now includes:
```
[lucas] loading hello-linux.bin (4760 bytes)
[lucas] elf: valid 64-bit x86_64 EXEC, entry=0x401000, phnum=3
[lucas]   PT_LOAD vaddr=0x400000 filesz=0xe8 memsz=0xe8 flags=R--
[lucas]   PT_LOAD vaddr=0x401000 filesz=0x1d memsz=0x1d flags=R-X
[lucas]   PT_LOAD vaddr=0x402000 filesz=0xc memsz=0xc flags=R--
```
(Exact addresses and sizes depend on the actual asm; verify they make sense.)

- [ ] **Step 5: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): PT_LOAD iteration with callback

Adds lucas_elf_walk_pt_load() to elf_loader. Main.c uses it to dump
each loadable segment's vaddr/sizes/flags. Confirms the hello fixture
exposes 3 PT_LOAD segments (RO header, RX text, RO data) all in the
0x400000 range, as expected for a static no-PIE ELF."
```

---

### Task 8: Client vspace + segment mapping

**Files:**
- Create: `src/lucas/elf_segments.c`
- Modify: `src/lucas/elf_loader.h`
- Modify: `src/lucas/CMakeLists.txt`
- Modify: `src/lucas/main.c`

This task is the most seL4-heavy step. We allocate a new vspace for the client and map the ELF segments into it.

- [ ] **Step 1: Add an API in elf_loader.h for segment mapping**

Append to elf_loader.h before `#endif`:

```c
/* Forward declaration so we don't pull seL4 headers into a pure-ELF API. */
struct lucas_state;

/* Allocate a fresh client vspace inside `st->client_vspace_abs`, then
 * map each PT_LOAD segment of `elf_bytes` into it. Returns 0 on success. */
int lucas_elf_load_into_client(struct lucas_state *st, const void *elf_bytes);
```

- [ ] **Step 2: Create src/lucas/elf_segments.c**

```c
#include "elf_loader.h"
#include "state.h"

#include <sel4utils/vspace.h>
#include <sel4utils/process.h>
#include <vspace/vspace.h>
#include <vka/object.h>
#include <string.h>
#include <stdio.h>

#define LUCAS_PAGE_BITS  12
#define LUCAS_PAGE_SIZE  (1UL << LUCAS_PAGE_BITS)

static seL4_CapRights_t map_rights(uint32_t pf) {
    /* All segments are at least readable. */
    bool r = true;
    bool w = (pf & LUCAS_PF_W) != 0;
    bool x = (pf & LUCAS_PF_X) != 0;
    (void)r; (void)x;
    return w ? seL4_ReadWrite : seL4_CanRead;
}

typedef struct {
    lucas_state_t *st;
    int            err;
} map_ctx_t;

static bool map_one_pt_load(const lucas_elf64_phdr_t *ph,
                             const void *seg_data,
                             void *user) {
    map_ctx_t *ctx = user;
    lucas_state_t *st = ctx->st;
    if (ph->p_memsz == 0) return true;

    /* Round vaddr down to page boundary. */
    uintptr_t vaddr_start = ph->p_vaddr & ~(LUCAS_PAGE_SIZE - 1);
    uintptr_t vaddr_end   = (ph->p_vaddr + ph->p_memsz + LUCAS_PAGE_SIZE - 1)
                            & ~(LUCAS_PAGE_SIZE - 1);
    size_t num_pages = (vaddr_end - vaddr_start) / LUCAS_PAGE_SIZE;

    printf("[lucas]   mapping vaddr 0x%lx..0x%lx (%zu page%s)\n",
           (unsigned long)vaddr_start, (unsigned long)vaddr_end,
           num_pages, num_pages == 1 ? "" : "s");

    seL4_CapRights_t rights = map_rights(ph->p_flags);

    /* Allocate + map frames into the client vspace. We use
     * vspace_new_pages_at_vaddr which both reserves and maps. */
    void *res = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                           (void *)vaddr_start,
                                           num_pages,
                                           LUCAS_PAGE_BITS,
                                           rights);
    if (!res) {
        printf("[lucas]   vspace_new_pages_at_vaddr failed\n");
        ctx->err = -1;
        return false;
    }

    /* Map the same frames into our own vspace temporarily so we can copy
     * segment contents. We do this by sharing the underlying frame caps.
     *
     * Simpler approach for L1: copy by re-mapping page by page. Use
     * sel4utils_copy_data_to_vspace if available; otherwise we map
     * each frame in our vspace, memcpy, unmap. */
    int err = sel4utils_copy_data_to_vspace(&st->vka,
                                             &st->client_vspace_abs,
                                             &st->own_vspace,
                                             (void *)ph->p_vaddr,
                                             seg_data,
                                             ph->p_filesz);
    if (err) {
        printf("[lucas]   copy_data_to_vspace failed (err=%d)\n", err);
        ctx->err = err;
        return false;
    }

    /* Zero the bss tail if memsz > filesz */
    if (ph->p_memsz > ph->p_filesz) {
        size_t bss_size = ph->p_memsz - ph->p_filesz;
        static uint8_t zeros[4096];   /* in BSS of companion */
        size_t off = 0;
        while (off < bss_size) {
            size_t chunk = bss_size - off < sizeof(zeros)
                            ? bss_size - off : sizeof(zeros);
            int e = sel4utils_copy_data_to_vspace(&st->vka,
                                                   &st->client_vspace_abs,
                                                   &st->own_vspace,
                                                   (void *)(ph->p_vaddr + ph->p_filesz + off),
                                                   zeros, chunk);
            if (e) { ctx->err = e; return false; }
            off += chunk;
        }
    }

    return true;
}

int lucas_elf_load_into_client(struct lucas_state *st, const void *elf_bytes) {
    map_ctx_t ctx = { .st = st, .err = 0 };
    if (!lucas_elf_walk_pt_load(elf_bytes, map_one_pt_load, &ctx)) {
        return ctx.err ? ctx.err : -1;
    }
    return 0;
}
```

> **Risk note:** `sel4utils_copy_data_to_vspace` exists in current seL4_libs but signature may differ; verify against `external/seL4_libs/libsel4utils/include/sel4utils/vspace.h` if compile fails. The function does the "map both vspaces, memcpy, unmap own" dance internally.

- [ ] **Step 3: Update src/lucas/CMakeLists.txt**

```cmake
add_executable(sotOs-lucas
    main.c
    elf_loader.c
    elf_segments.c
    lucas_archive.o
)
```

- [ ] **Step 4: Create client vspace in main.c**

In main.c, after `bootstrap_self(...)` succeeds and before the ELF validation, add a helper:

```c
static int create_client_vspace(lucas_state_t *st) {
    /* Allocate VSpace root (PML4 on x86_64). */
    vka_object_t vspace_root_obj;
    int err = vka_alloc_vspace_root(&st->vka, &vspace_root_obj);
    if (err) {
        printf("[lucas] vka_alloc_vspace_root failed (err=%d)\n", err);
        return err;
    }
    st->client_vspace = vspace_root_obj.cptr;

    /* Assign ASID. */
    err = seL4_X86_ASIDPool_Assign(simple_get_init_cap(&st->simple,
                                                       seL4_CapInitThreadASIDPool),
                                    st->client_vspace);
    if (err) {
        printf("[lucas] ASIDPool_Assign failed (err=%d)\n", err);
        return err;
    }

    /* Bootstrap a vspace_t abstraction over the new PD. */
    err = sel4utils_get_vspace(&st->own_vspace,
                                &st->client_vspace_abs,
                                &st->client_vspace_data,
                                &st->vka,
                                st->client_vspace,
                                NULL, NULL);
    if (err) {
        printf("[lucas] sel4utils_get_vspace failed (err=%d)\n", err);
        return err;
    }

    printf("[lucas] client vspace ready (cptr=%lu)\n",
           (unsigned long)st->client_vspace);
    return 0;
}
```

Call it after `bootstrap_self`:

```c
    if (create_client_vspace(&g_state) != 0) {
        printf("[lucas] client vspace setup failed · halting\n");
        while (1) seL4_Yield();
    }
```

- [ ] **Step 5: After validation + log walk, call elf_load_into_client**

Replace the existing `log_pt_load` walk with the real load:

```c
    if (lucas_elf_load_into_client(&g_state, elf_bytes) != 0) {
        printf("[lucas] segment mapping failed · halting\n");
        while (1) seL4_Yield();
    }
    g_state.entry_point = lucas_elf_entry(elf_bytes);
    printf("[lucas] all segments mapped · entry=0x%lx\n",
           (unsigned long)g_state.entry_point);
```

Remove the file-scope `log_pt_load` function and `lucas_elf_walk_pt_load(...)` invocation from Task 7 — the mapping function logs its own progress.

- [ ] **Step 6: Build + smoke**

Expected serial output:
```
[lucas] client vspace ready (cptr=...)
[lucas] loading hello-linux.bin (4760 bytes)
[lucas] elf: valid 64-bit x86_64 EXEC, entry=0x401000, phnum=3
[lucas]   mapping vaddr 0x400000..0x401000 (1 page)
[lucas]   mapping vaddr 0x401000..0x402000 (1 page)
[lucas]   mapping vaddr 0x402000..0x403000 (1 page)
[lucas] all segments mapped · entry=0x401000
```

> **If `sel4utils_copy_data_to_vspace` doesn't exist with that exact name in our seL4_libs version**, search `external/seL4_libs/libsel4utils/include/sel4utils/` for the equivalent (likely `sel4utils_create_word_args` is unrelated; the correct one is in `vspace.h`). Common alternate name: `sel4utils_copyout`. Adjust accordingly.

- [ ] **Step 7: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): client vspace + PT_LOAD segment mapping

elf_segments.c: maps each PT_LOAD into the client vspace using
sel4utils_copy_data_to_vspace. Rounds vaddr/memsz to page boundaries.
Zeroes the bss tail (memsz > filesz).

main.c: allocates a fresh PML4 + ASID for the client, bootstraps a
vspace_t abstraction over it, then loads the ELF.

Verified in QEMU: hello-linux.bin's 3 PT_LOAD segments map cleanly
into client vspace at 0x400000-0x403000."
```

---

### Task 9: Initial stack with argv/envp/auxv

**Files:**
- Create: `src/lucas/stack_setup.h`
- Create: `src/lucas/stack_setup.c`
- Modify: `src/lucas/CMakeLists.txt`
- Modify: `src/lucas/main.c`

The Linux x86_64 process entry ABI expects RSP to point at:
```
[ argc ]               <- RSP
[ argv[0] pointer ]
[ argv[1] pointer ]
...
[ NULL ]
[ envp[0] pointer ]
...
[ NULL ]
[ auxv: (AT_RANDOM, ptr-to-16-bytes), (AT_NULL, 0) ]
[ argv strings, envp strings ]
```

The argv/envp pointers point to strings somewhere in the client vspace. AT_RANDOM is required for stack canary init in libc; static asm doesn't need it but we add it for forward compat.

- [ ] **Step 1: Create `src/lucas/stack_setup.h`**

```c
#ifndef SOTOS_LUCAS_STACK_SETUP_H
#define SOTOS_LUCAS_STACK_SETUP_H

#include <stdint.h>
#include <stddef.h>

struct lucas_state;

/* Allocate the client's initial stack and lay out argv/envp/auxv.
 * Sets st->stack_top to the resulting RSP value the client should start with.
 * Returns 0 on success. */
int lucas_stack_setup(struct lucas_state *st,
                       const char *const argv[],
                       const char *const envp[]);

#endif /* SOTOS_LUCAS_STACK_SETUP_H */
```

- [ ] **Step 2: Create `src/lucas/stack_setup.c`**

```c
#include "stack_setup.h"
#include "state.h"

#include <sel4utils/vspace.h>
#include <string.h>
#include <stdio.h>

#define LX_AT_NULL    0
#define LX_AT_RANDOM  25

#define STACK_PAGES   16    /* 64 KiB · LUCAS_INITIAL_STACK / 4096 */

int lucas_stack_setup(struct lucas_state *st,
                       const char *const argv[],
                       const char *const envp[]) {
    /* Allocate stack region high in client vspace. Pick a fixed base
     * just below the canonical Linux high address; for L1 simplicity we
     * use 0x7ffff0000000. */
    uintptr_t stack_base = 0x7ffff0000000UL;
    void *res = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                           (void *)stack_base,
                                           STACK_PAGES,
                                           12,
                                           seL4_ReadWrite);
    if (!res) {
        printf("[lucas] stack allocation failed\n");
        return -1;
    }
    uintptr_t stack_top_vaddr = stack_base + STACK_PAGES * 4096;

    /* Build the stack contents in a local buffer, then copy into client. */
    static uint8_t buf[LUCAS_INITIAL_STACK];
    uint8_t *bp = buf + sizeof(buf);   /* fill top-down */

    /* Count argv/envp */
    int argc = 0;
    while (argv[argc]) ++argc;
    int envc = 0;
    while (envp[envc]) ++envc;

    /* Reserve room and write strings at the high end. */
    uintptr_t client_strings_base = stack_top_vaddr;
    /* Strings list: collect argv strings first then envp. */
    const char *all_strs[32];
    int nstr = 0;
    for (int i = 0; i < argc; ++i) all_strs[nstr++] = argv[i];
    for (int i = 0; i < envc; ++i) all_strs[nstr++] = envp[i];

    /* Compute total string bytes (with NULs). */
    size_t strings_total = 0;
    for (int i = 0; i < nstr; ++i) strings_total += strlen(all_strs[i]) + 1;

    /* String area sits at top; we record pointers to each string. */
    uintptr_t string_ptrs[32];
    uintptr_t strings_vaddr = stack_top_vaddr - strings_total;
    /* Round down to 8-byte align for safety */
    strings_vaddr &= ~7UL;
    uintptr_t cur = strings_vaddr;
    for (int i = 0; i < nstr; ++i) {
        string_ptrs[i] = cur;
        size_t l = strlen(all_strs[i]) + 1;
        memcpy(buf + (cur - stack_base), all_strs[i], l);
        cur += l;
    }

    /* AT_RANDOM needs 16 bytes somewhere accessible. Park them below strings. */
    uintptr_t random_vaddr = strings_vaddr - 16;
    random_vaddr &= ~15UL;
    static const uint8_t random_bytes[16] = {
        0xde,0xad,0xbe,0xef,0x01,0x23,0x45,0x67,
        0x89,0xab,0xcd,0xef,0xfe,0xed,0xfa,0xce
    };
    memcpy(buf + (random_vaddr - stack_base), random_bytes, 16);

    /* Now build the upper structure. Stack grows down · start at the top
     * minus the random+strings area, aligned to 16 bytes per x86_64 SysV. */
    uintptr_t struct_top = random_vaddr;
    struct_top &= ~15UL;

    /* Count entries:
     *   argc(1) + argv ptrs(argc) + NULL(1) + envp ptrs(envc) + NULL(1)
     *   + auxv (AT_RANDOM, ptr) + (AT_NULL, 0) = 4 qwords
     */
    int n_qwords = 1 + argc + 1 + envc + 1 + 4;
    /* Ensure final RSP is 16-byte aligned at entry to _start. After
     * pushing n_qwords*8 bytes, RSP = struct_top - n_qwords*8. */
    uintptr_t rsp = struct_top - n_qwords * 8;
    /* Adjust to 16-byte align rsp. */
    if (rsp & 8) {
        /* Insert one extra qword before argc to align. */
        struct_top -= 8;
        rsp -= 8;
    }

    uintptr_t p = struct_top;
    /* Write top-down: auxv NULL terminator, AT_RANDOM, envp NULL, envp
     * pointers (reverse), argv NULL, argv pointers (reverse), argc */

    /* auxv pairs (two qwords each), written low-to-high in memory:
     * AT_RANDOM ptr, AT_NULL 0. Layout in memory (low → high):
     *   [argc][argv0...argvN-1][NULL][envp0...envpM-1][NULL]
     *   [AT_RANDOM][random_vaddr][AT_NULL][0]
     */
    /* We'll just write directly low-to-high from `rsp`. */

    uintptr_t out = rsp;
    *(uint64_t *)(buf + (out - stack_base)) = (uint64_t)argc;  out += 8;
    for (int i = 0; i < argc; ++i) {
        *(uint64_t *)(buf + (out - stack_base)) = (uint64_t)string_ptrs[i];
        out += 8;
    }
    *(uint64_t *)(buf + (out - stack_base)) = 0; out += 8;   /* argv NULL */
    for (int i = 0; i < envc; ++i) {
        *(uint64_t *)(buf + (out - stack_base)) = (uint64_t)string_ptrs[argc + i];
        out += 8;
    }
    *(uint64_t *)(buf + (out - stack_base)) = 0; out += 8;   /* envp NULL */
    /* auxv */
    *(uint64_t *)(buf + (out - stack_base)) = LX_AT_RANDOM; out += 8;
    *(uint64_t *)(buf + (out - stack_base)) = random_vaddr; out += 8;
    *(uint64_t *)(buf + (out - stack_base)) = LX_AT_NULL;   out += 8;
    *(uint64_t *)(buf + (out - stack_base)) = 0;            out += 8;

    /* Copy the buffer (only the region we touched) into the client vspace. */
    uintptr_t copy_start = rsp;
    size_t    copy_size  = stack_top_vaddr - copy_start;
    int err = sel4utils_copy_data_to_vspace(&st->vka,
                                             &st->client_vspace_abs,
                                             &st->own_vspace,
                                             (void *)copy_start,
                                             buf + (copy_start - stack_base),
                                             copy_size);
    if (err) {
        printf("[lucas] stack copy failed (err=%d)\n", err);
        return err;
    }

    st->stack_top = rsp;
    printf("[lucas] stack ready · top=0x%lx (argc=%d, envc=%d, strings=%zu B)\n",
           (unsigned long)st->stack_top, argc, envc, strings_total);
    return 0;
}
```

> **Note**: this is dense code but very mechanical. The key invariant is that after the entry point loads RSP from the value we set, the layout matches the Linux SysV ABI. A common subtle bug is alignment — verify in Task 22 the static binary doesn't crash on entry.

- [ ] **Step 3: Add stack_setup.c to CMakeLists**

```cmake
add_executable(sotOs-lucas
    main.c
    elf_loader.c
    elf_segments.c
    stack_setup.c
    lucas_archive.o
)
```

- [ ] **Step 4: Call stack_setup in main.c**

After `lucas_elf_load_into_client` succeeds:

```c
    static const char *argv[] = { "hello-linux", NULL };
    static const char *envp[] = { "PATH=/bin", NULL };
    if (lucas_stack_setup(&g_state, argv, envp) != 0) {
        printf("[lucas] stack setup failed · halting\n");
        while (1) seL4_Yield();
    }
```

- [ ] **Step 5: Build + smoke**

Expected serial output adds:
```
[lucas] stack ready · top=0x7fffefffff?? (argc=1, envc=1, strings=23 B)
```

(Exact RSP varies with alignment.)

- [ ] **Step 6: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): initial stack setup with argv/envp/auxv

stack_setup.c builds the Linux x86_64 process-entry stack layout:
argc, argv ptrs + NULL, envp ptrs + NULL, AT_RANDOM (16 bytes), AT_NULL.
Strings live at the high end of the stack. RSP set to be 16-byte
aligned at first instruction of _start per SysV ABI.

The asm hello fixture doesn't read these values but musl-static
binaries (L2+) will, so we wire it up now."
```

---

### Task 10: Client TCB configuration

**Files:**
- Create: `src/lucas/client_setup.h`
- Create: `src/lucas/client_setup.c`
- Modify: `src/lucas/CMakeLists.txt`
- Modify: `src/lucas/main.c`

- [ ] **Step 1: Create `src/lucas/client_setup.h`**

```c
#ifndef SOTOS_LUCAS_CLIENT_SETUP_H
#define SOTOS_LUCAS_CLIENT_SETUP_H

struct lucas_state;

/* Allocate the client TCB + a minimal CSpace + an IPC buffer frame.
 * Bind the fault endpoint. Set initial registers (RIP=entry, RSP=stack_top).
 * Does NOT resume. Returns 0 on success. */
int lucas_client_setup(struct lucas_state *st);

/* Resume the client TCB. After this it begins executing the Linux ELF. */
int lucas_client_resume(struct lucas_state *st);

#endif /* SOTOS_LUCAS_CLIENT_SETUP_H */
```

- [ ] **Step 2: Create `src/lucas/client_setup.c`**

```c
#include "client_setup.h"
#include "state.h"

#include <sel4utils/vspace.h>
#include <vka/object.h>
#include <vka/capops.h>
#include <stdio.h>
#include <string.h>

int lucas_client_setup(lucas_state_t *st) {
    int err;

    /* Allocate fault endpoint. */
    vka_object_t fault_ep_obj;
    err = vka_alloc_endpoint(&st->vka, &fault_ep_obj);
    if (err) { printf("[lucas] fault EP alloc failed\n"); return err; }
    st->fault_ep = fault_ep_obj.cptr;

    /* Allocate a minimal CSpace for the client. Single-level, 4 bits
     * (16 slots) is plenty for L1 since the client uses no caps. */
    vka_object_t cnode_obj;
    err = vka_alloc_cnode_object(&st->vka, 4, &cnode_obj);
    if (err) { printf("[lucas] cnode alloc failed\n"); return err; }
    st->client_cnode = cnode_obj.cptr;

    /* Allocate IPC buffer frame and map it into client vspace at a
     * known address (just above the stack region). */
    vka_object_t ipc_frame_obj;
    err = vka_alloc_frame(&st->vka, 12, &ipc_frame_obj);
    if (err) { printf("[lucas] IPC frame alloc failed\n"); return err; }
    st->client_ipc_buffer_frame = ipc_frame_obj.cptr;

    uintptr_t ipc_vaddr = 0x7ffff1000000UL;
    err = sel4utils_map_page(&st->vka, st->client_vspace,
                              st->client_ipc_buffer_frame,
                              (void *)ipc_vaddr,
                              seL4_ReadWrite, 1, NULL);
    if (err) { printf("[lucas] map IPC buffer failed (%d)\n", err); return err; }

    /* Allocate TCB. */
    vka_object_t tcb_obj;
    err = vka_alloc_tcb(&st->vka, &tcb_obj);
    if (err) { printf("[lucas] TCB alloc failed\n"); return err; }
    st->client_tcb = tcb_obj.cptr;

    /* Configure: bind fault EP, CSpace, VSpace, IPC buffer. */
    err = seL4_TCB_Configure(st->client_tcb,
                              st->fault_ep,
                              st->client_cnode,
                              seL4_NilData,
                              st->client_vspace,
                              seL4_NilData,
                              ipc_vaddr,
                              st->client_ipc_buffer_frame);
    if (err) { printf("[lucas] TCB_Configure failed (%d)\n", err); return err; }

    /* Set priority (same as ourselves so Yield rotates). */
    err = seL4_TCB_SetPriority(st->client_tcb,
                                simple_get_init_cap(&st->simple, seL4_CapInitThreadTCB),
                                seL4_MaxPrio);
    if (err) { printf("[lucas] SetPriority failed (%d)\n", err); /* non-fatal */ }

    /* Write initial registers · RIP = entry, RSP = stack_top, all else 0. */
    seL4_UserContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.rip = st->entry_point;
    ctx.rsp = st->stack_top;
    err = seL4_TCB_WriteRegisters(st->client_tcb, false, 0,
                                   sizeof(ctx)/sizeof(seL4_Word), &ctx);
    if (err) { printf("[lucas] WriteRegisters failed (%d)\n", err); return err; }

    printf("[lucas] client TCB configured · fault_ep=%lu cnode=%lu\n",
           (unsigned long)st->fault_ep, (unsigned long)st->client_cnode);
    return 0;
}

int lucas_client_resume(lucas_state_t *st) {
    int err = seL4_TCB_Resume(st->client_tcb);
    if (err) printf("[lucas] TCB_Resume failed (%d)\n", err);
    else      printf("[lucas] client resumed · executing Linux ELF\n");
    return err;
}
```

- [ ] **Step 3: Add to CMakeLists**

```cmake
add_executable(sotOs-lucas
    main.c
    elf_loader.c
    elf_segments.c
    stack_setup.c
    client_setup.c
    lucas_archive.o
)
```

- [ ] **Step 4: Call from main.c**

After stack_setup:

```c
    if (lucas_client_setup(&g_state) != 0) {
        printf("[lucas] client TCB setup failed · halting\n");
        while (1) seL4_Yield();
    }
    if (lucas_client_resume(&g_state) != 0) {
        printf("[lucas] client resume failed · halting\n");
        while (1) seL4_Yield();
    }
```

Replace the trailing `printf("[lucas] waiting ...")` with:

```c
    printf("[lucas] fault loop entering (no handlers yet)\n");
    while (1) {
        seL4_Word badge;
        seL4_MessageInfo_t info = seL4_Recv(g_state.fault_ep, &badge);
        printf("[lucas] fault received · label=%lu length=%lu\n",
               (unsigned long)seL4_MessageInfo_get_label(info),
               (unsigned long)seL4_MessageInfo_get_length(info));
        /* For now, just reply with no changes; client will keep faulting
         * on the same instruction. Task 11+ implements real handling. */
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
    }
```

- [ ] **Step 5: Build + smoke**

Expected serial output:
```
[lucas] stack ready · top=...
[lucas] client TCB configured · fault_ep=... cnode=...
[lucas] client resumed · executing Linux ELF
[lucas] fault loop entering (no handlers yet)
[lucas] fault received · label=... length=...
[lucas] fault received · label=... length=...
...
```

The fault loop will spin: the client executes `syscall`, faults, we reply (without advancing RIP), client re-executes same `syscall`, faults again, etc. The repeated fault messages prove that **(a) the client started executing**, and **(b) faults reach the companion**.

**This is the critical validation point for our seL4 fault-routing assumption.** If we don't see repeated fault messages, the assumption is wrong and we need to investigate (see Risk note at top of plan).

- [ ] **Step 6: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): client TCB config + fault EP + initial Recv loop

client_setup.c: allocates the client TCB, fault EP, minimal cnode,
IPC buffer frame mapped at 0x7ffff1000000. TCB_Configure binds them
all together with seL4_MaxPrio priority. Initial registers set
RIP=entry, RSP=stack_top.

main.c resumes the client and enters a Recv loop on the fault EP.
For now the loop just acks faults with no state change · the client
re-faults on its first syscall instruction repeatedly. This proves
seL4 routes Linux syscall traps to our fault endpoint, which is the
foundational assumption of the LUCAS design.

If repeated fault messages do NOT appear, the assumption is broken
and the plan needs revision; see plan's risk note for alternatives."
```

---

### Task 11: Decode fault info + read client registers

**Files:**
- Create: `src/lucas/fault_loop.h`
- Create: `src/lucas/fault_loop.c`
- Modify: `src/lucas/CMakeLists.txt`
- Modify: `src/lucas/main.c`

- [ ] **Step 1: Create `src/lucas/fault_loop.h`**

```c
#ifndef SOTOS_LUCAS_FAULT_LOOP_H
#define SOTOS_LUCAS_FAULT_LOOP_H

struct lucas_state;

/* Run the companion's fault loop. Returns when the client exits. */
void lucas_fault_loop(struct lucas_state *st);

#endif /* SOTOS_LUCAS_FAULT_LOOP_H */
```

- [ ] **Step 2: Create `src/lucas/fault_loop.c`**

```c
#include "fault_loop.h"
#include "state.h"

#include <sel4/sel4.h>
#include <stdio.h>

void lucas_fault_loop(lucas_state_t *st) {
    printf("[lucas] fault loop entering\n");
    while (!st->exited) {
        seL4_Word badge;
        seL4_MessageInfo_t info = seL4_Recv(st->fault_ep, &badge);
        seL4_Word label = seL4_MessageInfo_get_label(info);

        seL4_UserContext regs;
        int err = seL4_TCB_ReadRegisters(st->client_tcb, false, 0,
                                          sizeof(regs)/sizeof(seL4_Word), &regs);
        if (err) {
            printf("[lucas] ReadRegisters failed (err=%d)\n", err);
            /* Reply to keep client unblocked, then bail. */
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            return;
        }

        printf("[lucas] fault label=%lu rip=0x%lx rax=%lu (rdi=0x%lx rsi=0x%lx rdx=0x%lx)\n",
               (unsigned long)label,
               (unsigned long)regs.rip,
               (unsigned long)regs.rax,
               (unsigned long)regs.rdi,
               (unsigned long)regs.rsi,
               (unsigned long)regs.rdx);

        /* TODO Task 13: dispatch on rax to a syscall handler.
         * For now, return -ENOSYS and advance RIP past the syscall instr (2 bytes). */
        regs.rax = (uint64_t)(-38);   /* -ENOSYS */
        regs.rip += 2;
        err = seL4_TCB_WriteRegisters(st->client_tcb, false, 0,
                                       sizeof(regs)/sizeof(seL4_Word), &regs);
        if (err) {
            printf("[lucas] WriteRegisters failed (err=%d)\n", err);
        }

        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
    }
    printf("[lucas] fault loop exited · client_exit_code=%d\n", st->exit_code);
}
```

- [ ] **Step 3: Add to CMakeLists**

```cmake
add_executable(sotOs-lucas
    main.c
    elf_loader.c
    elf_segments.c
    stack_setup.c
    client_setup.c
    fault_loop.c
    lucas_archive.o
)
```

- [ ] **Step 4: Use lucas_fault_loop in main.c**

Replace the inline Recv loop with:

```c
    lucas_fault_loop(&g_state);
    printf("[lucas] L1 demo complete · final state code=%d\n", g_state.exit_code);
    while (1) seL4_Yield();
```

Also add `#include "fault_loop.h"` near the top.

- [ ] **Step 5: Build + smoke**

Expected: the fault loop logs once per faulting syscall. The hello binary calls 2 syscalls (write, exit_group); both faults are received, the dispatcher returns ENOSYS, and the binary likely exits abnormally (writes "hello world" never happens because write returned ENOSYS).

Possible output:
```
[lucas] fault loop entering
[lucas] fault label=4 rip=0x40100a rax=1 (rdi=0x1 rsi=0x402000 rdx=0xc)
[lucas] fault label=4 rip=0x40101a rax=231 (rdi=0x0 rsi=0x0 rdx=0x0)
[lucas] fault label=4 rip=0x40102a rax=??? (...)
```

The third fault may be at `ud2` (`mov rax,231; xor rdi,rdi; syscall` followed by `ud2`). Since exit_group returned ENOSYS, RIP advanced past `syscall` and hit `ud2`. So we'll see one more fault (label might be different — VMFault rather than syscall).

This is fine for Task 11. We're just verifying register reads work.

- [ ] **Step 6: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): fault loop with register read + ENOSYS stub

fault_loop.c reads client registers on each fault via
seL4_TCB_ReadRegisters, logs RIP/RAX/args, then writes back rax=-ENOSYS
and advances RIP by 2 (past 'syscall' instr).

The hello fixture now traverses both syscalls (write, exit_group);
both return ENOSYS for now. Real handlers land in Tasks 14-21."
```

---

### Task 12: Dispatch table + ENOSYS handler

**Files:**
- Create: `src/lucas/dispatch.h`
- Create: `src/lucas/dispatch.c`
- Create: `src/lucas/handlers.h`
- Modify: `src/lucas/CMakeLists.txt`
- Modify: `src/lucas/fault_loop.c`

- [ ] **Step 1: Create `src/lucas/handlers.h`**

```c
/*
 * sotOs · LUCAS · syscall handler signature common to all handlers.
 *
 * Args follow Linux x86_64: RAX = syscall_no, then RDI, RSI, RDX, R10, R8, R9.
 * Handlers receive args[0..5] = those registers (in that order; note: r10, not rcx).
 *
 * Handlers may issue STO IPC, modify *st, etc. They return an int64_t that
 * the dispatcher writes back to RAX.
 */

#ifndef SOTOS_LUCAS_HANDLERS_H
#define SOTOS_LUCAS_HANDLERS_H

#include <stdint.h>

struct lucas_state;

typedef int64_t (*lucas_handler_fn)(struct lucas_state *st,
                                     uint64_t a0, uint64_t a1, uint64_t a2,
                                     uint64_t a3, uint64_t a4, uint64_t a5);

#endif
```

- [ ] **Step 2: Create `src/lucas/dispatch.h`**

```c
#ifndef SOTOS_LUCAS_DISPATCH_H
#define SOTOS_LUCAS_DISPATCH_H

#include "handlers.h"

struct lucas_state;

/* Find the handler for syscall number `sysno`. Returns the ENOSYS stub
 * if not registered. */
lucas_handler_fn lucas_dispatch(unsigned int sysno);

#endif
```

- [ ] **Step 3: Create `src/lucas/dispatch.c`**

```c
#include "dispatch.h"
#include "state.h"
#include <lucas/linux_abi.h>
#include <lucas/syscalls.h>
#include <stdio.h>

/* Forward declarations · defined in handlers_*.c (Tasks 14-21). */
int64_t sys_write       (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t sys_read        (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t sys_exit        (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t sys_exit_group  (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t sys_brk         (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t sys_mmap        (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t sys_arch_prctl  (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t sys_uname       (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t sys_getpid      (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t sys_sched_yield (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

/* ENOSYS stub · logs which syscall hit it. */
static int64_t sys_enosys(lucas_state_t *st,
                           uint64_t a0, uint64_t a1, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5) {
    (void)st; (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    return -(int64_t)LX_ENOSYS;
}

lucas_handler_fn lucas_dispatch(unsigned int sysno) {
    switch (sysno) {
        case LX_SYS_read:         return sys_read;
        case LX_SYS_write:        return sys_write;
        case LX_SYS_mmap:         return sys_mmap;
        case LX_SYS_brk:          return sys_brk;
        case LX_SYS_sched_yield:  return sys_sched_yield;
        case LX_SYS_getpid:       return sys_getpid;
        case LX_SYS_exit:         return sys_exit;
        case LX_SYS_uname:        return sys_uname;
        case LX_SYS_arch_prctl:   return sys_arch_prctl;
        case LX_SYS_exit_group:   return sys_exit_group;
        default:                  return sys_enosys;
    }
}
```

- [ ] **Step 4: Use dispatch in fault_loop.c**

Replace the inline ENOSYS reply with:

```c
#include "dispatch.h"
/* ... */

        unsigned int sysno = (unsigned int)regs.rax;
        lucas_handler_fn handler = lucas_dispatch(sysno);
        int64_t ret = handler(st,
                               regs.rdi, regs.rsi, regs.rdx,
                               regs.r10, regs.r8,  regs.r9);
        regs.rax = (uint64_t)ret;
        regs.rip += 2;
```

- [ ] **Step 5: Add stub implementations of all 10 handlers**

To keep the build green before Tasks 14-21 fill in real logic, add a temporary `src/lucas/handlers_stubs.c`:

```c
/*
 * Temporary ENOSYS-returning stubs for all 10 L1 handlers.
 * Each real implementation lands in a later task and replaces the
 * stub here by being moved to its proper handlers_*.c file.
 */

#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>

#define STUB(name) \
    int64_t name(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2, \
                  uint64_t a3, uint64_t a4, uint64_t a5) { \
        (void)st;(void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5; \
        return -(int64_t)LX_ENOSYS; \
    }

STUB(sys_write)
STUB(sys_read)
STUB(sys_exit)
STUB(sys_exit_group)
STUB(sys_brk)
STUB(sys_mmap)
STUB(sys_arch_prctl)
STUB(sys_uname)
STUB(sys_getpid)
STUB(sys_sched_yield)
```

Add to CMakeLists:

```cmake
add_executable(sotOs-lucas
    main.c
    elf_loader.c
    elf_segments.c
    stack_setup.c
    client_setup.c
    fault_loop.c
    dispatch.c
    handlers_stubs.c
    lucas_archive.o
)
```

- [ ] **Step 6: Build + smoke**

Build should succeed. Smoke shows same behavior as Task 11 (all syscalls return ENOSYS, but now via the dispatch table).

- [ ] **Step 7: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): syscall dispatch table + ENOSYS handler stubs

dispatch.c routes RAX → handler function. handlers.h defines the
common handler signature. handlers_stubs.c provides ENOSYS-returning
placeholders for all 10 L1 syscalls (replaced one by one in Tasks
14-21 as real implementations land).

Behavior unchanged from Task 11 (everything still returns ENOSYS).
The plumbing is now in place for incremental handler implementation."
```

---

### Task 13: handle_write (stdio path)

**Files:**
- Create: `src/lucas/handlers_fs.c`
- Modify: `src/lucas/handlers_stubs.c` (remove sys_write stub)
- Modify: `src/lucas/CMakeLists.txt`

The write handler needs to read bytes from the client's vspace. Since we mapped all the client's frames using sel4utils, we can use `sel4utils_copy_from_vspace` (or similar) to copy out.

- [ ] **Step 1: Create `src/lucas/handlers_fs.c`**

```c
/*
 * sotOs · LUCAS · fs handlers · write, read.
 *
 * L1 only handles fd in {1, 2} for write (stdout/stderr → serial)
 * and fd == 0 for read (always returns 0 / EOF). No real fd table yet.
 */

#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>

#include <sel4utils/vspace.h>
#include <sel4/sel4.h>
#include <stdio.h>

/* Output one byte to the serial console. seL4 debug build provides
 * seL4_DebugPutChar. */
static void serial_putc(char c) {
#ifdef CONFIG_PRINTING
    seL4_DebugPutChar(c);
#else
    (void)c;
#endif
}

int64_t sys_write(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr,
                   uint64_t count, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;

    if (fd != 1 && fd != 2) {
        return -(int64_t)LX_EBADF;
    }
    if (count == 0) return 0;

    /* Read the bytes from client vspace into a local bounded buffer in
     * chunks (so we don't need to allocate). */
    static char chunk[256];
    size_t total_written = 0;
    while (total_written < count) {
        size_t this_chunk = (count - total_written) < sizeof(chunk)
                            ? (count - total_written) : sizeof(chunk);
        int err = sel4utils_copy_from_vspace(&st->vka,
                                              &st->own_vspace,
                                              &st->client_vspace_abs,
                                              chunk,
                                              (void *)(buf_vaddr + total_written),
                                              this_chunk);
        if (err) {
            return -(int64_t)LX_EFAULT;
        }
        for (size_t i = 0; i < this_chunk; ++i) {
            serial_putc(chunk[i]);
        }
        total_written += this_chunk;
    }

    return (int64_t)total_written;
}

int64_t sys_read(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr,
                  uint64_t count, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)buf_vaddr; (void)count;
    (void)_a3; (void)_a4; (void)_a5;

    if (fd != 0) {
        return -(int64_t)LX_EBADF;
    }
    /* L1: stdin is always EOF. */
    return 0;
}
```

> **Risk note**: `sel4utils_copy_from_vspace` exists in current seL4_libs (counterpart of `_to_vspace`). If the name differs, check `external/seL4_libs/libsel4utils/include/sel4utils/vspace.h` and adjust.

- [ ] **Step 2: Remove sys_write and sys_read stubs from handlers_stubs.c**

Delete the lines:
```c
STUB(sys_write)
STUB(sys_read)
```

- [ ] **Step 3: Add handlers_fs.c to CMakeLists**

```cmake
add_executable(sotOs-lucas
    main.c
    elf_loader.c
    elf_segments.c
    stack_setup.c
    client_setup.c
    fault_loop.c
    dispatch.c
    handlers_stubs.c
    handlers_fs.c
    lucas_archive.o
)
```

- [ ] **Step 4: Build + smoke**

Expected: the hello binary's first syscall is `write(1, "hello world\n", 12)`. The companion now handles it: 12 bytes copy from client vspace, output to serial. Then `exit_group(0)` still returns ENOSYS (Task 15 fixes), so RIP advances to `ud2` which causes another fault.

Serial output:
```
[lucas] fault label=4 rip=0x... rax=1 ...
hello world
[lucas] fault label=4 rip=0x... rax=231 ...
[lucas] fault label=4 rip=0x... rax=??? ...   # ud2 fault
```

The string "hello world" appears in the serial · L1's headline intermediate result. Task 14 closes the loop by implementing exit_group.

- [ ] **Step 5: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): sys_write (stdio) + sys_read (EOF stub)

handlers_fs.c implements write(1, buf, count) and write(2, ...) by
copying from client vspace via sel4utils_copy_from_vspace in 256-byte
chunks and emitting each byte via seL4_DebugPutChar.

sys_read on fd 0 returns 0 (EOF) · L1 doesn't take stdin.

The hello fixture's 'write(1, \"hello world\\n\", 12)' now produces
\"hello world\" on the serial console. exit_group still returns
ENOSYS (Task 14 fixes), so the binary keeps faulting after that."
```

---

### Task 14: handle_exit_group + handle_exit

**Files:**
- Create: `src/lucas/handlers_proc.c`
- Modify: `src/lucas/handlers_stubs.c` (remove sys_exit and sys_exit_group)
- Modify: `src/lucas/CMakeLists.txt`

- [ ] **Step 1: Create `src/lucas/handlers_proc.c`**

```c
/*
 * sotOs · LUCAS · proc handlers · exit, exit_group, getpid, sched_yield,
 *                                  uname, arch_prctl.
 *
 * L1 scope. Other procs go into L2+.
 */

#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>

#include <sel4/sel4.h>
#include <stdio.h>

int64_t sys_exit_group(lucas_state_t *st, uint64_t code,
                        uint64_t _a1, uint64_t _a2, uint64_t _a3,
                        uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    printf("[lucas] sys_exit_group(%lu) · client terminating\n",
           (unsigned long)code);
    st->exited    = 1;
    st->exit_code = (int)code;
    seL4_TCB_Suspend(st->client_tcb);
    /* Return value irrelevant · client is gone. */
    return 0;
}

int64_t sys_exit(lucas_state_t *st, uint64_t code,
                  uint64_t a1, uint64_t a2, uint64_t a3,
                  uint64_t a4, uint64_t a5) {
    /* exit() and exit_group() are equivalent for single-threaded L1. */
    return sys_exit_group(st, code, a1, a2, a3, a4, a5);
}
```

- [ ] **Step 2: Remove sys_exit and sys_exit_group from handlers_stubs.c**

Delete:
```c
STUB(sys_exit)
STUB(sys_exit_group)
```

- [ ] **Step 3: Add handlers_proc.c to CMakeLists**

```cmake
add_executable(sotOs-lucas
    main.c
    elf_loader.c
    elf_segments.c
    stack_setup.c
    client_setup.c
    fault_loop.c
    dispatch.c
    handlers_stubs.c
    handlers_fs.c
    handlers_proc.c
    lucas_archive.o
)
```

- [ ] **Step 4: Build + smoke**

Expected:
```
[lucas] fault label=... rip=... rax=1 ...
hello world
[lucas] fault label=... rip=... rax=231 ...
[lucas] sys_exit_group(0) · client terminating
[lucas] fault loop exited · client_exit_code=0
[lucas] L1 demo complete · final state code=0
```

No more spurious faults after exit_group. **This is the L1 happy path completing.**

- [ ] **Step 5: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): sys_exit + sys_exit_group · L1 happy path closed

handlers_proc.c: exit_group sets st->exited, captures exit_code,
suspends the client TCB. exit aliases to exit_group for single-
threaded L1.

The fault loop terminates when st->exited becomes true.

QEMU smoke now shows the full happy path:
  'hello world' printed
  sys_exit_group(0) · client terminating
  fault loop exited · client_exit_code=0

That's L1 minimum viable · L1 production-ready after Tasks 15-21
fill in the remaining handlers for forward compat."
```

---

### Task 15: handle_arch_prctl (ARCH_SET_FS)

**Files:**
- Modify: `src/lucas/handlers_proc.c`
- Modify: `src/lucas/handlers_stubs.c` (remove sys_arch_prctl)

Musl static binaries call `arch_prctl(ARCH_SET_FS, addr)` early to set up TLS. Our asm hello doesn't, but a musl-static "hello.c" would. Implementing this handler unblocks L1's broader compatibility.

- [ ] **Step 1: Append sys_arch_prctl to handlers_proc.c**

```c
int64_t sys_arch_prctl(lucas_state_t *st, uint64_t code, uint64_t addr,
                        uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    switch (code) {
        case LX_ARCH_SET_FS: {
            /* seL4 x86_64 provides seL4_TCB_SetTLSBase to set the FS base. */
            int err = seL4_TCB_SetTLSBase(st->client_tcb, addr);
            if (err) {
                printf("[lucas] arch_prctl SET_FS: TCB_SetTLSBase failed (%d)\n", err);
                return -(int64_t)LX_EINVAL;
            }
            printf("[lucas] arch_prctl SET_FS · base=0x%lx\n", (unsigned long)addr);
            return 0;
        }
        case LX_ARCH_GET_FS:
        case LX_ARCH_SET_GS:
        case LX_ARCH_GET_GS:
        default:
            return -(int64_t)LX_EINVAL;
    }
}
```

> **Risk note**: `seL4_TCB_SetTLSBase` exists in current seL4 x86_64. If absent, alternative: write the FS register directly via WriteRegisters with `regs.fs_base = addr` (depends on whether the seL4 UserContext struct exposes fs_base).

- [ ] **Step 2: Remove from stubs**

Delete from handlers_stubs.c:
```c
STUB(sys_arch_prctl)
```

- [ ] **Step 3: Build + smoke**

Smoke is the same (asm hello doesn't call arch_prctl). Verify build is green.

- [ ] **Step 4: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): sys_arch_prctl (ARCH_SET_FS) for TLS setup

Musl static binaries call arch_prctl(ARCH_SET_FS, addr) very early
to initialize the thread pointer. We forward to seL4_TCB_SetTLSBase
which sets the x86_64 FS base MSR for the target TCB.

ARCH_GET_FS / ARCH_*GS return EINVAL for now (not needed by musl
init paths).

The asm hello fixture does not exercise this but a musl-static hello
will (planned L2 testing)."
```

---

### Task 16: handle_uname (stub)

**Files:**
- Modify: `src/lucas/handlers_proc.c`
- Modify: `src/lucas/handlers_stubs.c` (remove sys_uname)

- [ ] **Step 1: Append sys_uname to handlers_proc.c**

```c
#include <string.h>

int64_t sys_uname(lucas_state_t *st, uint64_t buf_vaddr,
                   uint64_t _a1, uint64_t _a2, uint64_t _a3,
                   uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    struct lx_utsname utsname;
    memset(&utsname, 0, sizeof(utsname));
    strcpy(utsname.sysname,  "Linux");
    strcpy(utsname.nodename, "linux-host");
    strcpy(utsname.release,  "6.1.0");
    strcpy(utsname.version,  "#1 SMP PREEMPT_DYNAMIC Wed May 21 2026");
    strcpy(utsname.machine,  "x86_64");
    /* domainname stays empty */

    int err = sel4utils_copy_data_to_vspace(&st->vka,
                                             &st->client_vspace_abs,
                                             &st->own_vspace,
                                             (void *)buf_vaddr,
                                             &utsname,
                                             sizeof(utsname));
    if (err) return -(int64_t)LX_EFAULT;
    return 0;
}
```

Add `#include <lucas/linux_abi.h>` and `#include <sel4utils/vspace.h>` at the top of handlers_proc.c if not already present.

- [ ] **Step 2: Remove from stubs**

Delete:
```c
STUB(sys_uname)
```

- [ ] **Step 3: Build + smoke**

Same as before; asm hello doesn't call uname.

- [ ] **Step 4: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): sys_uname returns fake Linux 6.1.0 utsname

Per Section 8 (identity profile) of the spec, uname must report
Linux/6.1.0/x86_64 with no sotOs hints visible from the Linux ABI.

Default sysname='Linux', release='6.1.0', machine='x86_64',
nodename='linux-host', version='#1 SMP PREEMPT_DYNAMIC Wed May 21 2026'.

Configurable profile (Ubuntu/Alpine/Debian) is L5 work; L1 just nails
the kernel-level fake."
```

---

### Task 17: handle_brk

**Files:**
- Create: `src/lucas/handlers_mem.c`
- Modify: `src/lucas/handlers_stubs.c` (remove sys_brk)
- Modify: `src/lucas/CMakeLists.txt`

- [ ] **Step 1: Create `src/lucas/handlers_mem.c`**

```c
/*
 * sotOs · LUCAS · memory handlers · brk, mmap.
 *
 * L1 scope: brk grows a contiguous heap region; mmap supports only
 * MAP_ANONYMOUS|MAP_PRIVATE.
 */

#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>

#include <sel4utils/vspace.h>
#include <stdio.h>

#define LUCAS_BRK_BASE  0x10000000UL    /* fixed location for heap */

int64_t sys_brk(lucas_state_t *st, uint64_t new_brk,
                 uint64_t _a1, uint64_t _a2, uint64_t _a3,
                 uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    /* Initialize brk on first call. */
    if (st->brk_base == 0) {
        st->brk_base = LUCAS_BRK_BASE;
        st->brk_top  = LUCAS_BRK_BASE;
    }

    if (new_brk == 0) {
        /* Query · return current brk_top. */
        return (int64_t)st->brk_top;
    }
    if (new_brk < st->brk_base) {
        return (int64_t)st->brk_top;  /* Linux semantics: refuse, return current */
    }
    if (new_brk == st->brk_top) {
        return (int64_t)st->brk_top;
    }

    if (new_brk > st->brk_top) {
        /* Grow. Map pages from brk_top up to round(new_brk, page). */
        uintptr_t cur_top   = (st->brk_top + 4095) & ~4095UL;
        uintptr_t target_top = (new_brk + 4095) & ~4095UL;
        size_t pages = (target_top - cur_top) / 4096;
        if (pages > 0) {
            void *res = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                                   (void *)cur_top,
                                                   pages, 12,
                                                   seL4_ReadWrite);
            if (!res) {
                printf("[lucas] sys_brk: grow failed (target=0x%lx)\n",
                       (unsigned long)new_brk);
                return (int64_t)st->brk_top;
            }
        }
    } else {
        /* Shrink not supported in L1 (we leak pages until L2 munmap). */
    }

    st->brk_top = new_brk;
    return (int64_t)st->brk_top;
}
```

- [ ] **Step 2: Remove sys_brk stub**

Delete from handlers_stubs.c:
```c
STUB(sys_brk)
```

- [ ] **Step 3: Add to CMakeLists**

```cmake
add_executable(sotOs-lucas
    main.c
    elf_loader.c
    elf_segments.c
    stack_setup.c
    client_setup.c
    fault_loop.c
    dispatch.c
    handlers_stubs.c
    handlers_fs.c
    handlers_proc.c
    handlers_mem.c
    lucas_archive.o
)
```

- [ ] **Step 4: Build + smoke**

Same behavior; asm hello doesn't call brk.

- [ ] **Step 5: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): sys_brk · grow-only heap at 0x10000000

handlers_mem.c implements brk. First call initializes brk_base/brk_top
to LUCAS_BRK_BASE (0x10000000). brk(0) returns current top; brk(addr)
grows by mapping new pages via vspace_new_pages_at_vaddr; shrink is
deferred to L2 (we accept the leak for L1).

Musl uses brk during malloc init. asm hello doesn't trigger this."
```

---

### Task 18: handle_mmap (MAP_ANONYMOUS)

**Files:**
- Modify: `src/lucas/handlers_mem.c`
- Modify: `src/lucas/handlers_stubs.c` (remove sys_mmap)

- [ ] **Step 1: Append sys_mmap to handlers_mem.c**

```c
int64_t sys_mmap(lucas_state_t *st, uint64_t addr, uint64_t length,
                  uint64_t prot, uint64_t flags, uint64_t fd, uint64_t offset) {
    (void)offset;

    /* L1 supports only MAP_ANONYMOUS|MAP_PRIVATE without MAP_FIXED. */
    if (!(flags & LX_MAP_ANONYMOUS)) {
        printf("[lucas] sys_mmap: non-anonymous (flags=0x%lx) not supported\n",
               (unsigned long)flags);
        return -(int64_t)LX_ENOSYS;
    }
    if (!(flags & LX_MAP_PRIVATE)) {
        return -(int64_t)LX_EINVAL;
    }
    if (fd != (uint64_t)-1 && !(flags & LX_MAP_ANONYMOUS)) {
        return -(int64_t)LX_EINVAL;
    }
    if (length == 0) return -(int64_t)LX_EINVAL;

    /* Round length up to page. */
    size_t pages = (length + 4095) / 4096;

    /* Pick vaddr. If client requested specific addr (MAP_FIXED), respect; otherwise
     * allocate from our mmap_high_water region. */
    uintptr_t chosen_vaddr;
    if ((flags & LX_MAP_FIXED) && addr != 0) {
        chosen_vaddr = addr & ~4095UL;
    } else {
        if (st->mmap_high_water == 0) {
            st->mmap_high_water = LUCAS_MMAP_BASE;
        }
        chosen_vaddr = st->mmap_high_water;
        st->mmap_high_water += pages * 4096;
    }

    seL4_CapRights_t rights = seL4_ReadWrite;
    if (prot == LX_PROT_READ) rights = seL4_CanRead;
    /* For simplicity, treat any write/exec as RW · L2 will refine. */

    void *res = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                           (void *)chosen_vaddr,
                                           pages, 12, rights);
    if (!res) {
        return -(int64_t)LX_ENOMEM;
    }

    /* Anonymous pages must be zeroed (Linux semantics). vspace_new_pages
     * returns freshly-allocated frames which seL4 zeros by default. Verify
     * once with a printf in development if needed; for L1 we trust the
     * zero-page guarantee. */
    return (int64_t)chosen_vaddr;
}
```

- [ ] **Step 2: Remove from stubs**

Delete:
```c
STUB(sys_mmap)
```

- [ ] **Step 3: Build + smoke**

Same behavior; asm hello doesn't call mmap.

- [ ] **Step 4: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): sys_mmap · MAP_ANONYMOUS|MAP_PRIVATE only

handlers_mem.c implements mmap for anonymous private mappings. Pages
allocated from a bump pointer (mmap_high_water, base 0x40000000).
MAP_FIXED supported via explicit addr; other flag combinations return
ENOSYS or EINVAL.

Pages are zeroed by seL4's frame allocator (Linux mmap MAP_ANONYMOUS
semantics).

Refinements in L2: MAP_SHARED, file-backed mmap, mprotect respecting
prot flags, munmap that actually frees."
```

---

### Task 19: handle_getpid + handle_sched_yield

**Files:**
- Modify: `src/lucas/handlers_proc.c`
- Modify: `src/lucas/handlers_stubs.c` (remove both)

- [ ] **Step 1: Append both handlers to handlers_proc.c**

```c
int64_t sys_getpid(lucas_state_t *st, uint64_t _a0, uint64_t _a1,
                    uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (st->fake_pid == 0) st->fake_pid = 1;   /* init pid */
    return (int64_t)st->fake_pid;
}

int64_t sys_sched_yield(lucas_state_t *st, uint64_t _a0, uint64_t _a1,
                         uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    seL4_Yield();
    return 0;
}
```

- [ ] **Step 2: Remove stubs**

Delete from handlers_stubs.c:
```c
STUB(sys_getpid)
STUB(sys_sched_yield)
```

- [ ] **Step 3: Build + smoke**

Same behavior.

- [ ] **Step 4: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): sys_getpid + sys_sched_yield

getpid returns the LUCAS-managed fake_pid (default 1 == 'init').
sched_yield maps directly to seL4_Yield().

This closes out the 10-syscall coverage for L1.  At this point
handlers_stubs.c is empty (all stubs replaced)."
```

---

### Task 20: Drop handlers_stubs.c (cleanup)

**Files:**
- Delete: `src/lucas/handlers_stubs.c`
- Modify: `src/lucas/CMakeLists.txt`

- [ ] **Step 1: Verify handlers_stubs.c has no remaining STUB lines**

```bash
grep -c STUB /home/lkz/sotOs/src/lucas/handlers_stubs.c
```
Expected: `0` or `1` (only the `#define STUB(name)` macro itself).

- [ ] **Step 2: Delete the file**

```bash
rm /home/lkz/sotOs/src/lucas/handlers_stubs.c
```

- [ ] **Step 3: Remove from CMakeLists**

Edit `src/lucas/CMakeLists.txt`, remove the line `handlers_stubs.c` from the sources list:

```cmake
add_executable(sotOs-lucas
    main.c
    elf_loader.c
    elf_segments.c
    stack_setup.c
    client_setup.c
    fault_loop.c
    dispatch.c
    handlers_fs.c
    handlers_proc.c
    handlers_mem.c
    lucas_archive.o
)
```

- [ ] **Step 4: Build + smoke**

Expected: linker succeeds; smoke shows the same happy path.

- [ ] **Step 5: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "refactor(lucas): drop temporary handlers_stubs.c

All 10 L1 syscall handlers now have real implementations in
handlers_fs.c, handlers_proc.c, handlers_mem.c. The temporary
ENOSYS-only stubs file is no longer needed."
```

---

### Task 21: Final QEMU verification + L1 polish

**Files:**
- Possibly minor edits in main.c for cleaner logs

- [ ] **Step 1: Run the full QEMU smoke and capture output**

```bash
timeout 12 qemu-system-x86_64 \
  -m 512 -display none -serial stdio \
  -enable-kvm -cpu host \
  -kernel /home/lkz/sotOs/build/images/kernel-x86_64-pc99 \
  -initrd /home/lkz/sotOs/build/images/sotOs-root-image-x86_64-pc99 \
  2>&1 | tee /tmp/lucas-l1-smoke.log
```

- [ ] **Step 2: Verify required lines are present**

```bash
grep -E '\[lucas\] L1 starting' /tmp/lucas-l1-smoke.log
grep -E '\[lucas\] companion alive' /tmp/lucas-l1-smoke.log
grep -E '\[lucas\] elf: valid 64-bit x86_64' /tmp/lucas-l1-smoke.log
grep -E '\[lucas\] all segments mapped' /tmp/lucas-l1-smoke.log
grep -E '\[lucas\] client TCB configured' /tmp/lucas-l1-smoke.log
grep -E '\[lucas\] client resumed' /tmp/lucas-l1-smoke.log
grep -E '\[lucas\] fault loop entering' /tmp/lucas-l1-smoke.log
grep -E '^hello world$' /tmp/lucas-l1-smoke.log
grep -E '\[lucas\] sys_exit_group\(0\) · client terminating' /tmp/lucas-l1-smoke.log
grep -E '\[lucas\] L1 demo complete' /tmp/lucas-l1-smoke.log
```

All 10 greps should match exactly one line each. If any miss, the milestone is incomplete.

- [ ] **Step 3: Final commit (milestone marker)**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit --allow-empty -m "milestone(lucas): L1 hello-world Linux ELF runs end-to-end

The full L1 demo target from the spec is reached.

Serial output:
  [root] spawned sotOs-lucas
  [lucas] L1 starting
  [lucas] companion alive, environment ready
  [lucas] client vspace ready
  [lucas] loading hello-linux.bin (~5KB)
  [lucas] elf: valid 64-bit x86_64 EXEC, entry=0x401000
  [lucas] all segments mapped
  [lucas] stack ready
  [lucas] client TCB configured
  [lucas] client resumed
  [lucas] fault loop entering
  [lucas] fault label=4 rip=... rax=1 ...
  hello world
  [lucas] fault label=4 rip=... rax=231 ...
  [lucas] sys_exit_group(0) · client terminating
  [lucas] fault loop exited · client_exit_code=0

Next milestone (L2): VFS abstraction + 'busybox ls /etc'."
```

- [ ] **Step 4: Update plan checkbox (mark this plan done in tracking)**

Mark this plan as complete in your tracker.

- [ ] **Step 5: Update spec status (optional but tidy)**

In `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md`, you may want to mark L1 as ✓ in Section 12. This is a documentation-only commit:

```bash
# Find this in the spec:
#   | **L1** | loader + companion + 10 syscalls | `lucas_hello` prints "hello world\n" and exits |
# Change to:
#   | **L1** ✓ | loader + companion + 10 syscalls | `lucas_hello` prints "hello world\n" and exits |
git -C /home/lkz/sotOs add docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md
git -C /home/lkz/sotOs commit -m "docs(spec): mark milestone L1 complete"
```

---

## Self-review checklist

Run through this before declaring L1 complete:

- [ ] All 10 syscalls in the spec (Section 6.3 fs/mem/proc lines for L1) have implementations: write, read, exit, exit_group, brk, mmap, arch_prctl, uname, getpid, sched_yield.
- [ ] Linux ELF loader handles the 3 PT_LOAD segments of hello-linux.bin.
- [ ] Client TCB configured with fault EP + vspace + IPC buffer; resumes successfully.
- [ ] Fault loop reads + writes registers correctly; RIP advances by 2 past `syscall`.
- [ ] sotOs-lucas binary is in the rootserver CPIO; root spawns it; it spawns and loads its own client.
- [ ] hello-linux.bin is in the lucas CPIO archive (linked into sotOs-lucas, separate from rootserver archive).
- [ ] QEMU serial shows "hello world" between the write fault and the exit_group fault.
- [ ] `git status` is clean.
- [ ] No leftover TODOs in the L1 code that block L1 (acceptable: TODOs for L2+ features clearly marked).

---

## Risk register (what to watch during execution)

1. **seL4 fault routing assumption** (Task 11): if Linux `syscall` instructions don't generate faults that reach our fault EP, the entire approach is unviable for L1. Stop and reassess.
2. **`sel4utils_copy_data_to_vspace` / `sel4utils_copy_from_vspace`** naming: if these helpers don't exist with these exact names in our seL4_libs commit, find the equivalents in `external/seL4_libs/libsel4utils/include/sel4utils/vspace.h`. Document the swap in the commit message.
3. **`seL4_TCB_SetTLSBase`** availability (Task 15): if absent on our seL4 build, fall back to writing FS via `seL4_TCB_WriteRegisters` extended fields.
4. **Page fault on stack access** (Task 9): if the client crashes immediately, suspect stack-not-mapped or misalignment. Verify the stack region is mapped before resume (use `printf` to dump frame caps before TCB_Resume).
5. **Hello binary doesn't actually exit** (Task 14): the asm `exit_group` uses RAX=231. If exit doesn't terminate, double-check the dispatch entry maps 231 → sys_exit_group, not just 60 → sys_exit.

If any risk materializes, document the workaround in the relevant task's commit message. Do not silently mutate the plan.

---

## What's NOT in L1 (deferred to later milestones)

- VFS abstraction (L2)
- fake_fs entries for /etc, /proc, /dev (L2)
- More syscalls: open/read/close real files, stat, getdents64, ioctl (L2)
- fork, execve, wait4, pipe, signals (L3)
- orchestrator service (L3)
- sotShell + sotinfo (L4)
- Profile system / Ubuntu emulation (L5)
- STAR (sentinel, shadow STO, honey planting) (L6-L8)

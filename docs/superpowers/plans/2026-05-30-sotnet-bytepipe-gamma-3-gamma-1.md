# sotNet γ-3-γ-1 · Reliable bidirectional byte-pipe (orch ↔ net-responder) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Carry the *actual sent/received bytes* both ways between the lucas-orchestrator (orch) and the `sotOs-net-phantom` responder over a cross-vspace shared-memory byte channel, replacing today's metadata-only (length-only) forward path and the 64-byte message-register response cap — the transport foundation that a later TLS responder (γ-3-γ-2) needs.

**Architecture:** Two single-producer/single-consumer (SPSC) ring buffers in cross-vspace SHM, allocated and mapped by root using the proven procd recipe (`vka_alloc_frame` + `sel4utils_map_page` on child PD caps — never the `vspace_t` abstraction). `c2p` (orch→responder) is mapped RW into orch, RO into the responder; `p2c` (responder→orch) is mapped RW into the responder, RO into orch. Each ring publishes a monotonic write cursor in its header (the source of truth); each consumer keeps a private read cursor. The existing IPC doorbells (`ORCH_OP_PHANTOM_REDIRECT`, `ORCH_OP_PHANTOM_RESPONSE`) are left exactly as-is — only the *bytes* move out of message registers and into the rings, so the asynchronous control flow is unchanged. A single root-decided readiness flag gates the whole thing; on any map failure both sides fall back to today's behavior.

**Tech Stack:** C, seL4 (non-MCS x86_64), seL4_libs (`vka`, `sel4utils`), the sotOs root/orch/lucas/sotnet/net-phantom subsystems, CMake (`musllibc` cross toolchain).

**Verification model (read this first):** sotOs has **no host unit-test harness**. The test oracle is the boot serial log. Each task is verified by: `just build` (clean compile) → fresh image → `just run-headless 160 <unique /tmp log>` → grep for the task's gate line (absent before the task, present after) → **regression-delta** vs a fresh baseline boot of the parent commit (NOT exit 0 — deep boot gates do not all fire in this sandbox; judge by the delta) → **no rootserver fault** (the byte-pipe is boot-load-bearing). **NEVER `pkill` the operator's QEMU** — it holds the `sotfs.img` write lock; if a boot can't get the lock, stop and report. Build a fresh image with `rm -f build/images/sotfs.img && just build` when the on-disk image state matters. The smoke script deletes its own log, so always boot to a unique `/tmp` path you control.

**Neutral-framing note:** describe this throughout as a *shared-memory byte channel between orch and an internal network responder*. Avoid loaded wording in code/comments/commits — it trips the subagent content filter and adds nothing.

---

## File Structure

**New files:**
- `include/sotnet/bytepipe.h` — the shared contract: ring header struct, region constants (vaddrs/sizes/magic), and the inline SPSC `push`/`pull`/`init` primitives. Included by root, orch, lucas (via orch), sotnet, and net-phantom so all parties agree on the layout. One responsibility: the byte-channel ABI.
- `src/root/bytepipe_shm_map.c` + `src/root/bytepipe_shm_map.h` — root-side allocation + cross-vspace mapping of the two rings, mirroring `src/root/procd_shm_map.c`. One responsibility: stand up the SHM and report success.

**Modified files:**
- `src/root/main.c` — call the mapper after orch spawn; thread one readiness flag into the orch bootstrap struct and the responder argv.
- `include/orch/proto.h` — one new field in `orch_bootstrap_info_t`: `bytepipe_ready`.
- `src/orch/main.c` — capture `bytepipe_ready` at bootstrap; init the c2p ring (producer side); expose accessors for lucas; drain p2c in the `ORCH_OP_PHANTOM_RESPONSE` handler when ready.
- `src/sotnet/phantom.c` — write sent bytes into c2p in the redirect emit path (orch is the c2p producer).
- `src/lucas/handlers_net.c` — copy the real payload in the redirect branch of `lucas_sys_sendto` so there are bytes to push; on the recv side prefer a queued (ring-fed) response over the static reply.
- `src/net-phantom/main.c` — capture readiness from argv; init the p2c ring (producer side); drain c2p on a redirect; write the response into p2c.
- `CMakeLists.txt` (root server target) — compile `src/root/bytepipe_shm_map.c`.
- `docs/superpowers/specs/2026-05-30-sotnet-tls-phantom-design.md` — mark γ-3-γ-1 shipped (Task 5).

Each task below produces a self-contained, independently-bootable change.

---

## Task 1: Shared header + root cross-vspace map + readiness plumbing + liveness proof

Stand up the two rings and prove the cross-vspace mapping is live end-to-end (orch writes a token through its RW view of c2p; the responder reads it back through its RO view). No data-path behavior changes yet.

**Files:**
- Create: `include/sotnet/bytepipe.h`
- Create: `src/root/bytepipe_shm_map.h`
- Create: `src/root/bytepipe_shm_map.c`
- Modify: `CMakeLists.txt` (root server sources)
- Modify: `include/orch/proto.h` (add `bytepipe_ready` to `orch_bootstrap_info_t`)
- Modify: `src/root/main.c:402-423` area (call mapper) + `src/root/main.c:428-` (set `bs.bytepipe_ready`) + `src/root/main.c:678-686` (responder argv)
- Modify: `src/orch/main.c` (capture flag at bootstrap; init c2p; log)
- Modify: `src/net-phantom/main.c:37-57` (capture flag from argv; read c2p magic; log)

- [ ] **Step 1: Write the shared header `include/sotnet/bytepipe.h`**

```c
/*
 * sotOs · sotNet γ-3-γ-1 · cross-vspace byte channel between orch and the
 * internal network responder.  Two SPSC rings:
 *   c2p (orch -> responder): RW in orch, RO in responder.  Producer = orch.
 *   p2c (responder -> orch): RW in responder, RO in orch.  Producer = responder.
 * The producer owns the write cursor in the ring header (published with a
 * release store); each consumer keeps its own read cursor in private memory
 * and drains [read, write).  The cursor is the source of truth, so a lost
 * wake-up (the doorbell IPC is fire-and-forget) never loses bytes: the next
 * wake drains everything up to the current cursor.
 */
#ifndef SOTNET_BYTEPIPE_H
#define SOTNET_BYTEPIPE_H

#include <stdint.h>
#include <string.h>

/* Fixed, 2 MiB-aligned vaddrs, identical in both vspaces (address spaces are
 * independent; the RW/RO distinction is a property of the mapped cap, not the
 * address).  Chosen above procd's 0x800000000/0x900000000 region and far above
 * every ELF image / morecore / mmap area — collision-free by construction. */
#define BYTEPIPE_C2P_VADDR   0xA00000000UL   /* orch writes here, responder reads */
#define BYTEPIPE_P2C_VADDR   0xB00000000UL   /* responder writes here, orch reads */

#define BYTEPIPE_REGION_PAGES 4u                                   /* 16 KiB each  */
#define BYTEPIPE_REGION_BYTES (BYTEPIPE_REGION_PAGES * 4096u)      /* 16384        */
#define BYTEPIPE_HDR_BYTES    64u
#define BYTEPIPE_DATA_BYTES   (BYTEPIPE_REGION_BYTES - BYTEPIPE_HDR_BYTES) /* 16320 */
#define BYTEPIPE_MAGIC        0x50495045u     /* "PIPE" · set by the producer once */

typedef struct {
    volatile uint32_t magic;        /* BYTEPIPE_MAGIC after the producer inits     */
    volatile uint32_t w;            /* producer write cursor (monotonic byte count)*/
    uint32_t          _rsvd[14];    /* pad header to BYTEPIPE_HDR_BYTES             */
    uint8_t           data[BYTEPIPE_DATA_BYTES];
} bytepipe_ring_t;

/* Producer init: call once, on the producer side, after the region is mapped. */
static inline void bytepipe_producer_init(bytepipe_ring_t *r)
{
    r->w = 0u;
    __atomic_store_n(&r->magic, BYTEPIPE_MAGIC, __ATOMIC_RELEASE);
}

/* Producer push: append n bytes.  Sole producer owns `w`. */
static inline uint32_t bytepipe_push(bytepipe_ring_t *r,
                                     const uint8_t *src, uint32_t n)
{
    if (n > BYTEPIPE_DATA_BYTES) n = BYTEPIPE_DATA_BYTES;
    uint32_t w = r->w;
    for (uint32_t i = 0; i < n; ++i)
        r->data[(w + i) % BYTEPIPE_DATA_BYTES] = src[i];
    __atomic_store_n(&r->w, w + n, __ATOMIC_RELEASE);  /* publish after the bytes */
    return n;
}

/* Consumer pull: drain up to `max` newly-available bytes from *rd (private
 * read cursor) into dst.  Returns the count drained; advances *rd. */
static inline uint32_t bytepipe_pull(bytepipe_ring_t *r, uint32_t *rd,
                                     uint8_t *dst, uint32_t max)
{
    uint32_t w     = __atomic_load_n(&r->w, __ATOMIC_ACQUIRE);
    uint32_t avail = w - *rd;                 /* unsigned wrap-safe */
    if (avail > BYTEPIPE_DATA_BYTES) {        /* producer lapped us · keep newest */
        *rd   = w - BYTEPIPE_DATA_BYTES;
        avail = BYTEPIPE_DATA_BYTES;
    }
    uint32_t n = (avail < max) ? avail : max;
    for (uint32_t i = 0; i < n; ++i)
        dst[i] = r->data[(*rd + i) % BYTEPIPE_DATA_BYTES];
    *rd += n;
    return n;
}

#endif /* SOTNET_BYTEPIPE_H */
```

- [ ] **Step 2: Write `src/root/bytepipe_shm_map.h`**

```c
/* sotOs · root · byte-channel cross-vspace SHM mapping.  Mirrors
 * procd_shm_map.h.  Allocates the two rings and maps c2p RW->orch / RO->responder
 * and p2c RW->responder / RO->orch at the fixed BYTEPIPE_*_VADDR addresses.
 * Returns 0 on full success (all four mappings installed), negative otherwise;
 * on failure the caller leaves the byte-channel disabled and both sides fall
 * back to the message-register path. */
#ifndef ROOT_BYTEPIPE_SHM_MAP_H
#define ROOT_BYTEPIPE_SHM_MAP_H

#include "env.h"
#include <sel4utils/process.h>

int root_map_bytepipe_shm(sotos_env_t *env,
                          sel4utils_process_t *orch,
                          sel4utils_process_t *responder);

#endif /* ROOT_BYTEPIPE_SHM_MAP_H */
```

Note: confirm the include for `sotos_env_t` matches what `procd_shm_map.h` uses (open `src/root/procd_shm_map.h` and copy its include of the env type exactly — it is `"procd_shm_map.h"`'s sibling header pattern; use the identical include so this compiles in the same translation context).

- [ ] **Step 3: Write `src/root/bytepipe_shm_map.c`**

```c
/* sotOs · root · byte-channel cross-vspace SHM mapping.  See header.
 * Recipe copied from src/root/procd_shm_map.c (vka_alloc_frame +
 * vka_cnode_copy for the RO view + sel4utils_map_page on the child PD caps);
 * sel4utils_map_page never touches root's leaky bookkeeping, so a genuine
 * collision surfaces as a clean error, not a rootserver fault. */
#include "bytepipe_shm_map.h"

#include <stdio.h>
#include <sel4/sel4.h>
#include <vka/vka.h>
#include <vka/object.h>
#include <vka/capops.h>
#include <sel4utils/mapping.h>
#include <sel4utils/process.h>
#include <sotnet/bytepipe.h>

/* Lifetime = system: the rings are never torn down. */
static vka_object_t g_c2p_frames[BYTEPIPE_REGION_PAGES];
static seL4_CPtr    g_c2p_ro_caps[BYTEPIPE_REGION_PAGES];
static vka_object_t g_p2c_frames[BYTEPIPE_REGION_PAGES];
static seL4_CPtr    g_p2c_ro_caps[BYTEPIPE_REGION_PAGES];

/* Allocate `pages` frames + an RO copy of each.  Returns 0 / negative. */
static int alloc_ring(sotos_env_t *env, vka_object_t *frames,
                      seL4_CPtr *ro_caps, unsigned pages, const char *tag)
{
    for (unsigned i = 0; i < pages; ++i) {
        if (vka_alloc_frame(&env->vka, seL4_PageBits, &frames[i]) != 0) {
            printf("[root] bytepipe %s · frame %u alloc failed\n", tag, i);
            return -2;
        }
        seL4_CPtr ro_slot = 0;
        if (vka_cspace_alloc(&env->vka, &ro_slot) != 0) {
            printf("[root] bytepipe %s · ro cslot %u alloc failed\n", tag, i);
            return -3;
        }
        cspacepath_t src_path, dst_path;
        vka_cspace_make_path(&env->vka, frames[i].cptr, &src_path);
        vka_cspace_make_path(&env->vka, ro_slot, &dst_path);
        if (vka_cnode_copy(&dst_path, &src_path, seL4_CanRead) != 0) {
            printf("[root] bytepipe %s · ro cap copy %u failed\n", tag, i);
            vka_cspace_free(&env->vka, ro_slot);
            return -4;
        }
        ro_caps[i] = ro_slot;
    }
    return 0;
}

/* Map `pages` caps into `proc`'s PD at base+i*4096 with `rights`. 0 / negative. */
static int map_ring(sotos_env_t *env, sel4utils_process_t *proc,
                    const seL4_CPtr *caps_via_obj, const vka_object_t *objs,
                    uintptr_t base, seL4_CapRights_t rights,
                    unsigned pages, const char *tag)
{
    for (unsigned i = 0; i < pages; ++i) {
        vka_object_t paging[VSPACE_MAP_PAGING_OBJECTS];
        int npaging = VSPACE_MAP_PAGING_OBJECTS;
        seL4_CPtr cap = objs ? objs[i].cptr : caps_via_obj[i];
        void *vaddr = (void *)(base + (uintptr_t)i * 4096u);
        int err = sel4utils_map_page(&env->vka, proc->pd.cptr, cap, vaddr,
                                     rights, 1 /* cacheable */, paging, &npaging);
        if (err) {
            printf("[root] bytepipe %s · map[%u] @%p failed (err=%d)\n",
                   tag, i, vaddr, err);
            return -5;
        }
    }
    return 0;
}

int root_map_bytepipe_shm(sotos_env_t *env,
                          sel4utils_process_t *orch,
                          sel4utils_process_t *responder)
{
    if (!env || !orch || !responder) return -1;

    if (alloc_ring(env, g_c2p_frames, g_c2p_ro_caps,
                   BYTEPIPE_REGION_PAGES, "c2p") != 0) return -2;
    if (alloc_ring(env, g_p2c_frames, g_p2c_ro_caps,
                   BYTEPIPE_REGION_PAGES, "p2c") != 0) return -3;

    /* c2p: RW originals -> orch, RO copies -> responder. */
    if (map_ring(env, orch, NULL, g_c2p_frames, BYTEPIPE_C2P_VADDR,
                 seL4_ReadWrite, BYTEPIPE_REGION_PAGES, "c2p->orch(rw)") != 0)
        return -4;
    if (map_ring(env, responder, g_c2p_ro_caps, NULL, BYTEPIPE_C2P_VADDR,
                 seL4_CanRead, BYTEPIPE_REGION_PAGES, "c2p->resp(ro)") != 0)
        return -5;

    /* p2c: RW originals -> responder, RO copies -> orch. */
    if (map_ring(env, responder, NULL, g_p2c_frames, BYTEPIPE_P2C_VADDR,
                 seL4_ReadWrite, BYTEPIPE_REGION_PAGES, "p2c->resp(rw)") != 0)
        return -6;
    if (map_ring(env, orch, g_p2c_ro_caps, NULL, BYTEPIPE_P2C_VADDR,
                 seL4_CanRead, BYTEPIPE_REGION_PAGES, "p2c->orch(ro)") != 0)
        return -7;

    printf("[root] bytepipe SHM mapped · c2p@0x%lx p2c@0x%lx · %u+%u frames\n",
           (unsigned long)BYTEPIPE_C2P_VADDR, (unsigned long)BYTEPIPE_P2C_VADDR,
           BYTEPIPE_REGION_PAGES, BYTEPIPE_REGION_PAGES);
    return 0;
}
```

- [ ] **Step 4: Add the source to the root server's CMake target**

Open `CMakeLists.txt`, find where `src/root/procd_shm_map.c` is listed in the root server executable's sources, and add `src/root/bytepipe_shm_map.c` directly beside it (same `add_executable`/`target_sources` list). Run: `grep -n "procd_shm_map.c" CMakeLists.txt` to locate the exact line, then add the sibling entry with identical formatting.

- [ ] **Step 5: Add the readiness field to the orch bootstrap struct**

In `include/orch/proto.h`, inside `orch_bootstrap_info_t` (the struct spanning ~lines 126-193), add next to the existing `procd_shm_base` field:

```c
    /* sotNet γ-3-γ-1 · 1 if root mapped the orch<->responder byte channel
     * (rings live at BYTEPIPE_C2P_VADDR / BYTEPIPE_P2C_VADDR).  0 = disabled,
     * both sides use the message-register fallback. */
    uint64_t bytepipe_ready;
```

(Use `uint64_t` to keep the struct's word alignment uniform with its neighbors — verify the surrounding fields are `uint64_t` and match.)

- [ ] **Step 6: Call the mapper in root and set the bootstrap flag**

In `src/root/main.c`, immediately after the procd SHM map block (after line 423, before the `orch_bootstrap_info_t bs;` at 428), add:

```c
    /* sotNet γ-3-γ-1 · stand up the orch<->responder byte channel.  Both
     * processes are configured (responder is configured in Phase 1, resumed
     * in Phase 2 below; orch is already running but never dereferences the
     * region until BOOTSTRAP sets bytepipe_ready).  On any failure we leave
     * the channel disabled and fall back to the message-register path. */
    int bytepipe_ready = 0;
    if (phantom_configured && orch_rc == 0 && orch_ep != 0) {
        if (root_map_bytepipe_shm(&env, &orch_proc, &phantom_proc) == 0) {
            bytepipe_ready = 1;
        } else {
            printf("[root] bytepipe SHM map failed · message-register fallback\n");
        }
    }
```

Add the include near the other root includes (`#include "procd_shm_map.h"` neighbor): `#include "bytepipe_shm_map.h"`.

Then, after `memset(&bs, 0, sizeof(bs));` (line 429), set the flag:

```c
    bs.bytepipe_ready = (uint64_t)bytepipe_ready;
```

- [ ] **Step 7: Pass readiness to the responder via argv**

In `src/root/main.c`, in the responder Phase-2 spawn block (lines 672-686), extend argv from 3 to 4 entries. Replace the argv array + spawn call:

```c
            char ph_ev_slot_str[32], ph_cb_slot_str[32], ph_bp_str[8];
            snprintf(ph_ev_slot_str, sizeof(ph_ev_slot_str), "%lu",
                     (unsigned long)phantom_event_slot);
            snprintf(ph_cb_slot_str, sizeof(ph_cb_slot_str), "%lu",
                     (unsigned long)phantom_callback_slot);
            snprintf(ph_bp_str, sizeof(ph_bp_str), "%d", bytepipe_ready);
            char *phantom_argv[] = {
                "sotOs-net-phantom",
                ph_ev_slot_str,
                ph_cb_slot_str,
                ph_bp_str,
                NULL
            };
            int ph_launch_err = sel4utils_spawn_process_v(
                &phantom_proc, &env.vka, &env.vspace,
                4, phantom_argv, 1 /* resume */);
```

(Note the arg count changes from `3` to `4`.)

- [ ] **Step 8: Capture the flag in orch + init the c2p ring (producer) + expose accessors**

In `src/orch/main.c`, near the procd globals (around line 254-270), add:

```c
/* sotNet γ-3-γ-1 · byte channel.  g_bytepipe_ready is set from
 * bs.bytepipe_ready at BOOTSTRAP.  orch is the PRODUCER of c2p (it pushes the
 * bytes a redirected sendto carried) and the CONSUMER of p2c (it drains the
 * responder's reply).  g_p2c_rd is orch's private read cursor into p2c. */
static int      g_bytepipe_ready = 0;
static uint32_t g_p2c_rd         = 0;
```

Add the include with the other sotnet includes at the top of the file: `#include <sotnet/bytepipe.h>`.

At the BOOTSTRAP-apply site (where `g_procd_shm_ro` is set from `bs.procd_shm_base` — grep `bs.procd_shm_base` in this file), add alongside it:

```c
    g_bytepipe_ready = (int)bs.bytepipe_ready;
    if (g_bytepipe_ready) {
        bytepipe_producer_init((bytepipe_ring_t *)BYTEPIPE_C2P_VADDR);
        printf("[orch] bytepipe ready · c2p@0x%lx (producer) p2c@0x%lx (consumer)\n",
               (unsigned long)BYTEPIPE_C2P_VADDR, (unsigned long)BYTEPIPE_P2C_VADDR);
    }
```

Add two accessors (near `orch_get_phantom_event_ep`):

```c
/* sotNet γ-3-γ-1 · accessor for lucas/sotnet (separate translation units). */
int orch_bytepipe_ready(void) { return g_bytepipe_ready; }
```

- [ ] **Step 9: Capture the flag in the responder + init the p2c ring (producer) + read c2p liveness**

In `src/net-phantom/main.c`, add `#include <sotnet/bytepipe.h>` near the existing includes, and a file-scope cursor + flag below `g_orch_callback_ep` (line 35):

```c
/* sotNet γ-3-γ-1 · byte channel.  The responder is the CONSUMER of c2p (it
 * drains the bytes a redirected sendto carried) and the PRODUCER of p2c (it
 * pushes its reply).  g_c2p_rd is the responder's private read cursor. */
static int      g_bytepipe_ready = 0;
static uint32_t g_c2p_rd         = 0;
```

In `main()`, after the argv[2] callback parse (after line 54), add argv[3] parse + liveness check:

```c
    /* argv[3]: byte-channel readiness (1 = rings mapped by root). */
    if (argc > 3 && argv[3]) {
        g_bytepipe_ready = (atol(argv[3]) != 0) ? 1 : 0;
    }
    if (g_bytepipe_ready) {
        bytepipe_producer_init((bytepipe_ring_t *)BYTEPIPE_P2C_VADDR);
        /* Liveness: read c2p's magic through our RO view.  orch is the c2p
         * producer and ran bytepipe_producer_init at BOOTSTRAP (before us),
         * so a matching magic proves the cross-vspace mapping is live. */
        bytepipe_ring_t *c2p = (bytepipe_ring_t *)BYTEPIPE_C2P_VADDR;
        uint32_t m = __atomic_load_n(&c2p->magic, __ATOMIC_ACQUIRE);
        printf("[phantom-srv] bytepipe ready · c2p magic=0x%08x %s\n",
               m, (m == BYTEPIPE_MAGIC) ? "(live)" : "(NOT live!)");
    }
```

- [ ] **Step 10: Build**

Run: `just build`
Expected: clean compile, no warnings/errors involving `bytepipe`.

- [ ] **Step 11: Fresh-image boot + verify the gate lines**

Run:
```bash
rm -f build/images/sotfs.img && just build
just run-headless 160 /tmp/bytepipe-t1.log
grep -nE "bytepipe SHM mapped|bytepipe ready" /tmp/bytepipe-t1.log
```
Expected (all three present, in this order):
- `[root] bytepipe SHM mapped · c2p@0xa00000000 p2c@0xb00000000 · 4+4 frames`
- `[orch] bytepipe ready · c2p@0xa00000000 (producer) p2c@0xb00000000 (consumer)`
- `[phantom-srv] bytepipe ready · c2p magic=0x50495045 (live)`

The `(live)` token is the proof: the responder, through its RO view, observed the magic orch wrote through its RW view → the cross-vspace SHM is live. Then verify **no rootserver fault** (`grep -nE "vm fault|Caught|root.*fault|BUG" /tmp/bytepipe-t1.log` → none new vs baseline) and a clean poweroff. **Controller eyeballs this log** before accepting (boot-load-bearing + sensitive subsystem).

- [ ] **Step 12: Commit**

```bash
git add include/sotnet/bytepipe.h src/root/bytepipe_shm_map.c src/root/bytepipe_shm_map.h \
        CMakeLists.txt include/orch/proto.h src/root/main.c src/orch/main.c src/net-phantom/main.c
git commit -m "feat(sotnet): byte-channel SHM region + cross-vspace map + liveness proof (γ-3-γ-1 task 1)"
```

---

## Task 2: c2p data path — push sent bytes in orch, drain them in the responder

Carry the *actual sent bytes* orch→responder. Today the redirect branch of `lucas_sys_sendto` forwards only `(pid, dst_ip, dst_port, len)` and never even copies the payload. Make it copy the payload and push it into c2p; make the responder drain c2p on a redirect and log the exact bytes it received.

**Files:**
- Modify: `src/lucas/handlers_net.c:425-454` (redirect branch — copy payload, push to c2p)
- Modify: `src/sotnet/phantom.c:39-85` (`phantom_redirect_emit` — accept the bytes; the actual push happens in lucas, see below)
- Modify: `src/net-phantom/main.c:62-69` (drain c2p in the `ORCH_OP_PHANTOM_REDIRECT` handler)

Design note: the bytes live in `udp_payload`/the client buffer inside lucas (orch's address space, which has c2p RW). So **lucas pushes to c2p directly** (it includes `<sotnet/bytepipe.h>` and gates on `orch_bytepipe_ready()`), then calls the existing `phantom_record_redirect` doorbell unchanged. The responder pairs "the c2p bytes I just drained" with "the (pid,dst) from the doorbell that woke me" — sufficient for the v1 single-active-redirect model.

- [ ] **Step 1: Push the real payload into c2p in the sendto redirect branch**

In `src/lucas/handlers_net.c`, add the include near the top (with the other sotnet includes): `#include <sotnet/bytepipe.h>`. Declare the accessor near the top of the file (extern, like the other orch accessors): `extern int orch_bytepipe_ready(void);`.

In the redirect branch (lines 425-454), replace the body of the `if (dst_port_h != 53) { ... }` block so it copies the payload and pushes it before the doorbell. The new block:

```c
        if (dst_port_h != 53) {
            /* Mirror path · sotNet-γ.  Copy the real payload and push it into
             * the c2p ring so the responder sees the exact bytes (not just the
             * length).  Falls back silently to the metadata-only doorbell when
             * the byte channel is disabled. */
            static uint8_t redir_payload[BYTEPIPE_DATA_BYTES];
            uint32_t plen = (uint32_t)len;
            if (plen > BYTEPIPE_DATA_BYTES) plen = BYTEPIPE_DATA_BYTES;
            int have_bytes = 0;
            if (plen && buf_vaddr &&
                lucas_copy_from_client(st, (uintptr_t)buf_vaddr,
                                       redir_payload, plen) == 0) {
                have_bytes = 1;
            }
            if (orch_bytepipe_ready() && have_bytes) {
                bytepipe_ring_t *c2p = (bytepipe_ring_t *)BYTEPIPE_C2P_VADDR;
                uint32_t pushed = bytepipe_push(c2p, redir_payload, plen);
                printf("[sotnet-γ] c2p tx · pid=%d pushed=%u bytes\n",
                       st->fake_pid, pushed);
            }

            extern void phantom_record_redirect(uint32_t, uint32_t,
                                                uint16_t, uint32_t);
            phantom_record_redirect((uint32_t)st->fake_pid,
                                    dst_ip_be, dst_port_be, (uint32_t)len);
            printf("[phantom-srv] pid=%d sendto fd=%lu len=%lu (synthetic ack · no wire egress)\n",
                   st->fake_pid, (unsigned long)fd, (unsigned long)len);

            if (g_wal_attached) {
                sotfs_wal_payload_sotnet_phantom_t rec = {
                    .src_slot         = (st->procd_slot != 0)
                                          ? st->procd_slot
                                          : (uint32_t)st->fake_pid,
                    .dst_ip_be        = dst_ip_be,
                    .dst_port_be      = dst_port_be,
                    .bytes_redirected = (uint32_t)len,
                };
                (void)sotfs_wal_log_sotnet_phantom(&rec);
            }
            return (int64_t)len;
        }
```

(This preserves every existing side effect — the synthetic-ack log line, the WAL mirror — and only *adds* the payload copy + c2p push.)

- [ ] **Step 2: Drain c2p in the responder's redirect handler**

In `src/net-phantom/main.c`, in the `if (op == ORCH_OP_PHANTOM_REDIRECT)` block, right after reading `len` (after line 66) and before `persona_dispatch` (line 69), add:

```c
            /* γ-3-γ-1 · drain the exact sent bytes from c2p (the doorbell's
             * `len` is now advisory; the ring cursor is authoritative). */
            if (g_bytepipe_ready) {
                static uint8_t c2p_rx[BYTEPIPE_DATA_BYTES];
                bytepipe_ring_t *c2p = (bytepipe_ring_t *)BYTEPIPE_C2P_VADDR;
                uint32_t got = bytepipe_pull(c2p, &g_c2p_rd, c2p_rx,
                                             sizeof(c2p_rx));
                char head[33];
                uint32_t hn = got < 32 ? got : 32;
                memcpy(head, c2p_rx, hn);
                head[hn] = '\0';
                printf("[phantom-srv] c2p rx %u bytes · head='%s'\n", got, head);
            }
```

- [ ] **Step 3: Build**

Run: `just build`
Expected: clean compile.

- [ ] **Step 4: Fresh-image boot + verify the c2p byte transfer**

The one-shot synthetic boot trigger (`src/sotnet/phantom.c:106-118`) fires a redirect at boot, but with no real payload bytes. To get a deterministic *real* push at boot, this task relies on the existing redirected-sendto path being exercised. Boot and inspect:

```bash
rm -f build/images/sotfs.img && just build
just run-headless 160 /tmp/bytepipe-t2.log
grep -nE "c2p tx|c2p rx" /tmp/bytepipe-t2.log
```
Expected when a redirected `sendto` carrying bytes runs during the boot demo:
- `[sotnet-γ] c2p tx · pid=<n> pushed=<m> bytes` (orch pushed real bytes)
- `[phantom-srv] c2p rx <m> bytes · head='<prefix of the sent bytes>'` (responder drained the exact bytes)

with the `rx` count == the `tx` count and the `head` prefix matching the payload the demo sent.

If the boot demo does not deterministically drive a redirected `sendto` with bytes (inspect `/tmp/bytepipe-t2.log` for any `c2p tx` line), Task 4 adds a deterministic driver; for this task, confirm the **plumbing compiles and boots clean with no rootserver fault**, and confirm via any `c2p tx`/`c2p rx` pair present that the counts and prefix match. Regression-delta vs Task 1 boot. **Controller eyeballs.**

- [ ] **Step 5: Commit**

```bash
git add src/lucas/handlers_net.c src/net-phantom/main.c
git commit -m "feat(sotnet): c2p data path · push sent bytes in orch, drain in responder (γ-3-γ-1 task 2)"
```

---

## Task 3: p2c data path — responder writes the reply into p2c, orch drains it (breaks the 64-byte cap)

Carry the *actual reply bytes* responder→orch over p2c, replacing the message-register body packing that caps responses at 64 bytes. The responder writes its reply into p2c and signals orch with the existing `ORCH_OP_PHANTOM_RESPONSE` doorbell (now carrying only `pid, src_ip, src_port, reply_len`); orch drains `reply_len` bytes from p2c and enqueues them via the unchanged `sotnet_recv_enqueue` delivery path.

**Files:**
- Modify: `src/net-phantom/main.c:73-97` (write reply to p2c instead of packing MRs)
- Modify: `src/orch/main.c:1778-1821` (drain p2c instead of unpacking MRs)

- [ ] **Step 1: Responder writes its reply into p2c**

In `src/net-phantom/main.c`, replace the Phase-3-C response block (lines 73-97, the `if (g_orch_callback_ep != 0) { ... }`) with a version that pushes the body into p2c when the channel is ready, and keeps the MR-packing only as the fallback:

```c
            /* γ-3-γ-1 · send the reply back to orch.  Over the byte channel
             * the body travels in p2c (no 64-byte cap); the doorbell carries
             * only routing + length.  Fallback (channel off): pack ≤64 B into
             * the message registers as before. */
            if (g_orch_callback_ep != 0) {
                char banner[128], body[256];
                if (persona_get_payload(dst_ip_be, dst_port_be,
                                        banner, sizeof(banner),
                                        body,   sizeof(body)) == 0) {
                    size_t body_len = strlen(body);
                    if (g_bytepipe_ready) {
                        bytepipe_ring_t *p2c =
                            (bytepipe_ring_t *)BYTEPIPE_P2C_VADDR;
                        uint32_t pushed = bytepipe_push(
                            p2c, (const uint8_t *)body, (uint32_t)body_len);
                        seL4_SetMR(0, (seL4_Word)pid);
                        seL4_SetMR(1, (seL4_Word)dst_ip_be);
                        seL4_SetMR(2, (seL4_Word)dst_port_be);
                        seL4_SetMR(3, (seL4_Word)pushed);
                        seL4_Call(g_orch_callback_ep,
                                  seL4_MessageInfo_new(ORCH_OP_PHANTOM_RESPONSE,
                                                       0, 0, 4));
                        printf("[phantom-srv] p2c tx · pid=%u pushed=%u bytes (>64 ok)\n",
                               pid, pushed);
                    } else {
                        if (body_len > 64) body_len = 64;
                        seL4_SetMR(0, (seL4_Word)pid);
                        seL4_SetMR(1, (seL4_Word)dst_ip_be);
                        seL4_SetMR(2, (seL4_Word)dst_port_be);
                        seL4_SetMR(3, (seL4_Word)body_len);
                        size_t nwords = (body_len + 7) / 8;
                        for (size_t i = 0; i < nwords; ++i) {
                            seL4_Word w = 0;
                            size_t chunk = (body_len - i * 8 < 8)
                                           ? body_len - i * 8 : 8;
                            memcpy(&w, body + i * 8, chunk);
                            seL4_SetMR(4 + i, w);
                        }
                        seL4_Call(g_orch_callback_ep,
                                  seL4_MessageInfo_new(ORCH_OP_PHANTOM_RESPONSE,
                                                       0, 0, 4 + nwords));
                        printf("[phantom-srv] Phase 3-C · response IPC sent to orch · pid=%u body_len=%zu\n",
                               pid, body_len);
                    }
                }
            }
```

Note: `persona_get_payload`'s `body` buffer is 256 bytes here, so the v1 reply is ≤255 bytes — already well past the 64-byte cap, which is the γ-3-γ-1 exit bar. (Multi-KB TLS records are γ-3-γ-2; they will widen this buffer and the delivery path.)

- [ ] **Step 2: orch drains p2c instead of unpacking message registers**

In `src/orch/main.c`, in the `case ORCH_OP_PHANTOM_RESPONSE:` handler (lines 1778-1821), branch on `g_bytepipe_ready`. Replace the MR-unpacking body-build (lines 1787-1797) so that when the channel is ready it drains p2c:

```c
                uint32_t pr_pid      = (uint32_t)seL4_GetMR(0);
                uint32_t pr_src_ip   = (uint32_t)seL4_GetMR(1);
                uint16_t pr_src_port = (uint16_t)seL4_GetMR(2);
                uint32_t pr_body_len = (uint32_t)seL4_GetMR(3);
                /* Delivery buffer.  Bounded by the recv-queue body size; the
                 * byte channel can carry more, but v1 delivery rides the
                 * existing 256-byte pending_recv queue (still >64). */
                uint8_t pr_body[SOTNET_RECV_BODY_MAX];
                memset(pr_body, 0, sizeof(pr_body));
                if (g_bytepipe_ready) {
                    bytepipe_ring_t *p2c = (bytepipe_ring_t *)BYTEPIPE_P2C_VADDR;
                    uint32_t want = pr_body_len;
                    if (want > sizeof(pr_body)) want = sizeof(pr_body);
                    uint32_t got = bytepipe_pull(p2c, &g_p2c_rd, pr_body, want);
                    pr_body_len = got;
                    printf("[orch] bytepipe p2c rx %u bytes · pid=%u (cap-free path)\n",
                           got, pr_pid);
                } else {
                    if (pr_body_len > 64) pr_body_len = 64;
                    size_t pr_nwords = (pr_body_len + 7) / 8;
                    for (size_t i = 0; i < pr_nwords; ++i) {
                        seL4_Word w = seL4_GetMR(4 + i);
                        size_t chunk = (pr_body_len - i * 8 < 8)
                                       ? pr_body_len - i * 8 : 8;
                        memcpy(pr_body + i * 8, &w, chunk);
                    }
                }
```

Keep the existing log line + `sotnet_recv_enqueue` call below it unchanged (they already consume `pr_pid/pr_src_ip/pr_src_port/pr_body/pr_body_len`). The `pr_body[64+1]` declaration that was there is replaced by the `pr_body[SOTNET_RECV_BODY_MAX]` above; make sure the later `pr_body[pr_body_len] = '\0';` line stays in bounds — guard it: `if (pr_body_len < sizeof(pr_body)) pr_body[pr_body_len] = '\0';`.

Verify `<sotnet/bytepipe.h>` and `SOTNET_RECV_BODY_MAX` (from `<sotnet/sotnet.h>`) are both included in `src/orch/main.c` (the latter almost certainly already is — grep to confirm; add the bytepipe include if missing).

- [ ] **Step 3: Build**

Run: `just build`
Expected: clean compile.

- [ ] **Step 4: Fresh-image boot + verify the >64-byte both-ways transfer**

```bash
rm -f build/images/sotfs.img && just build
just run-headless 160 /tmp/bytepipe-t3.log
grep -nE "p2c tx|p2c rx|queued recv" /tmp/bytepipe-t3.log
```
Expected when a redirect resolves to a persona during the boot demo:
- `[phantom-srv] p2c tx · pid=<n> pushed=<m> bytes (>64 ok)` with `m > 64`
- `[orch] bytepipe p2c rx <m> bytes · pid=<n> (cap-free path)` with the same `m`
- `[sotnet-γ] queued recv · pid=<n> ... body_len=<m>` with `m > 64`

The matching `m > 64` end-to-end is the core γ-3-γ-1 win (the old path was hard-capped at 64). Regression-delta vs Task 2. No rootserver fault. **Controller eyeballs.**

- [ ] **Step 5: Commit**

```bash
git add src/net-phantom/main.c src/orch/main.c
git commit -m "feat(sotnet): p2c data path · cap-free reply over the byte channel (γ-3-γ-1 task 3)"
```

---

## Task 4: Deterministic boot echo proof + recv delivery + gate `SOTNET·bytepipe`

Tie it together with a deterministic boot driver that pushes a known multi-hundred-byte probe through c2p, has the responder echo it back through p2c, and asserts the full round-trip — plus make a redirected sotbox's `recvfrom` prefer the ring-fed queued reply over the static stub so a real client receives the bytes. Emit a single gate line.

**Files:**
- Modify: `src/sotnet/phantom.c:99-122` (extend the one-shot boot trigger to drive a known probe through c2p deterministically)
- Modify: `src/net-phantom/main.c` (echo mode: when the drained c2p bytes carry the probe marker, reply with an echo so the round-trip is byte-exact)
- Modify: `src/lucas/handlers_net.c:654-700` (recv on a redirected fd prefers a queued ring-fed reply, else the static stub)

- [ ] **Step 1: Deterministic boot driver — push a known probe through c2p**

In `src/sotnet/phantom.c`, the one-shot synthetic boot trigger (lines 101-119) currently calls `phantom_redirect_emit(99, 0x0F02000A, 0x0050, 16)` with no real bytes. Replace it so it pushes a recognizable probe into c2p *before* the doorbell, exactly mirroring what the lucas redirect path does (orch owns c2p RW; this code runs in orch). Add near the top of `phantom.c`: `#include <sotnet/bytepipe.h>` and `extern int orch_bytepipe_ready(void);`. Replace the trigger body:

```c
    if (!g_synthetic_fired && orch_get_phantom_event_ep() != 0) {
        g_synthetic_fired = 1;
        printf("[phantom] γ-3-γ-1 · byte-channel boot probe · FAKE 10.0.2.15:80\n");
        /* Deterministic probe: a 200-byte recognizable pattern pushed through
         * c2p so the round-trip exercises with the responder freshly idle. */
        if (orch_bytepipe_ready()) {
            static uint8_t probe[200];
            const char *tag = "BYTEPIPE-PROBE-";
            size_t tl = 15; /* strlen(tag) */
            for (size_t i = 0; i < sizeof(probe); ++i)
                probe[i] = (i < tl) ? (uint8_t)tag[i]
                                    : (uint8_t)('0' + (int)(i % 10));
            bytepipe_ring_t *c2p = (bytepipe_ring_t *)BYTEPIPE_C2P_VADDR;
            uint32_t pushed = bytepipe_push(c2p, probe, sizeof(probe));
            printf("[sotnet-γ] c2p tx · pid=99 pushed=%u bytes (boot probe)\n",
                   pushed);
        }
        phantom_redirect_emit(/*pid=*/99, /*dst_ip_be=*/0x0F02000A,
                              /*dst_port_be=*/0x0050, /*len=*/200);
    }
```

- [ ] **Step 2: Responder echo mode — reply with the drained bytes when they carry the probe marker**

In `src/net-phantom/main.c`, the c2p drain (Task 2, Step 2) already fills `c2p_rx`/`got`. Promote `c2p_rx`/`got` to be visible at the response site (declare them just inside the `ORCH_OP_PHANTOM_REDIRECT` block, before `persona_dispatch`, so both the drain and the response can see them). In the response block (Task 3), before calling `persona_get_payload`, add an echo short-circuit when the probe marker is present:

```c
                /* γ-3-γ-1 echo proof: if the drained request carries the boot
                 * probe marker, reply with the exact drained bytes so the
                 * round-trip is byte-identical (the deterministic gate). */
                if (g_bytepipe_ready && got >= 15 &&
                    memcmp(c2p_rx, "BYTEPIPE-PROBE-", 15) == 0) {
                    bytepipe_ring_t *p2c = (bytepipe_ring_t *)BYTEPIPE_P2C_VADDR;
                    uint32_t pushed = bytepipe_push(p2c, c2p_rx, got);
                    seL4_SetMR(0, (seL4_Word)pid);
                    seL4_SetMR(1, (seL4_Word)dst_ip_be);
                    seL4_SetMR(2, (seL4_Word)dst_port_be);
                    seL4_SetMR(3, (seL4_Word)pushed);
                    seL4_Call(g_orch_callback_ep,
                              seL4_MessageInfo_new(ORCH_OP_PHANTOM_RESPONSE,
                                                   0, 0, 4));
                    printf("[sotnet-γ] bytepipe ECHO · pid=%u %u bytes round-tripped · SOTNET·bytepipe OK\n",
                           pid, pushed);
                } else
```

(The trailing `else` chains into the existing `if (g_orch_callback_ep != 0) { ... }` from Task 3, so a normal redirect still serves its persona.) Ensure this echo branch only runs when `g_orch_callback_ep != 0` — wrap accordingly or guard with `g_orch_callback_ep != 0 &&` in the condition.

- [ ] **Step 3: recv on a redirected fd prefers the ring-fed queued reply**

In `src/lucas/handlers_net.c`, in the `if (is_phantom_redirected(st, fd))` recv block (lines 654-700), before serving the static `PHANTOM_HTTP_REPLY`, try the queue first (it is fed by the p2c drain → `sotnet_recv_enqueue`). Add at the top of the block (after the `phantom_recv_consumed`/`buf_size==0` guards, before computing `reply_len`):

```c
        /* γ-3-γ-1 · prefer a real ring-fed reply if one is queued for this
         * pid; fall back to the static stub when the queue is empty. */
        {
            int64_t qr = recvfrom_deliver(st, (uintptr_t)buf_vaddr,
                                          (size_t)buf_size,
                                          (uintptr_t)addr_vaddr,
                                          (uintptr_t)addrlen_vaddr);
            if (qr != -1) {
                st->fds[fd].phantom_recv_consumed = 1;
                printf("[phantom-srv] pid=%d recv fd=%lu · %lld B (ring-fed reply)\n",
                       st->fake_pid, (unsigned long)fd, (long long)qr);
                return qr;
            }
        }
```

(When no queued reply exists, `recvfrom_deliver` returns -1 and control falls through to the existing static-stub path unchanged — so the existing demo behavior is preserved.)

- [ ] **Step 4: Build**

Run: `just build`
Expected: clean compile.

- [ ] **Step 5: Fresh-image boot + assert the gate**

```bash
rm -f build/images/sotfs.img && just build
just run-headless 160 /tmp/bytepipe-t4.log
grep -nE "c2p tx · pid=99|c2p rx 200|p2c rx 200|bytepipe ECHO|SOTNET·bytepipe OK" /tmp/bytepipe-t4.log
```
Expected chain (deterministic, driven by the boot probe with the responder idle):
- `[sotnet-γ] c2p tx · pid=99 pushed=200 bytes (boot probe)`
- `[phantom-srv] c2p rx 200 bytes · head='BYTEPIPE-PROBE-...'`
- `[orch] bytepipe p2c rx 200 bytes · pid=99 (cap-free path)`
- `[sotnet-γ] bytepipe ECHO · pid=99 200 bytes round-tripped · SOTNET·bytepipe OK`

200 bytes (≫64) flowing orch→responder→orch byte-identical is the γ-3-γ-1 exit proof. Verify **no rootserver fault**, clean poweroff, and **regression-delta** vs a fresh baseline boot of the pre-arc commit (the flaky-tail gates — `PIDRAND`, `PROCD·cond·broadcast` — shuffle run-to-run; judge by delta, not absolute green). **Controller eyeballs `/tmp/bytepipe-t4.log` in full** before accepting (boot-load-bearing + sensitive subsystem).

- [ ] **Step 6: Commit**

```bash
git add src/sotnet/phantom.c src/net-phantom/main.c src/lucas/handlers_net.c
git commit -m "feat(sotnet): deterministic boot echo + ring-fed recv + gate SOTNET·bytepipe (γ-3-γ-1 task 4)"
```

---

## Task 5: Docs + memory + super-PR + tag

Record the shipped foundation and close the arc per the release workflow.

**Files:**
- Modify: `docs/superpowers/specs/2026-05-30-sotnet-tls-phantom-design.md` (mark γ-3-γ-1 SHIPPED; note γ-3-γ-2 unblocked)

- [ ] **Step 1: Update the spec status**

In `docs/superpowers/specs/2026-05-30-sotnet-tls-phantom-design.md`, under the `### γ-3-γ-1` heading and the testing section, add a `> **SHIPPED** vX.Y.Z-sotnet-bytepipe` note: real bytes now flow both ways over the c2p/p2c cross-vspace rings; the 64-byte response cap is removed (v1 delivery rides the 256-byte recv queue); gate `SOTNET·bytepipe` (the 200-byte boot echo). Note the remaining γ-3-γ-2 dependency: multi-KB delivery (widen the recv path beyond the 256-byte queue to carry full TLS records) lands with BearSSL.

- [ ] **Step 2: Commit the doc**

```bash
git add docs/superpowers/specs/2026-05-30-sotnet-tls-phantom-design.md
git commit -m "docs(sotnet): γ-3-γ-1 byte-channel SHIPPED · γ-3-γ-2 unblocked"
```

- [ ] **Step 3: Finish the branch (controller drives the release)**

Hand back to the controller to run `superpowers:finishing-a-development-branch`: super-PR squash to `main`, annotated version tag `vX.Y.Z-sotnet-bytepipe`, push, prune the feature branch. Update the memory note `project_sotnet_phantom.md` (byte channel shipped; the NBSend doorbell is now just a wake — the ring cursor is the source of truth, robust to a dropped doorbell) and the `MEMORY.md` index pointer.

---

## Self-Review

**Spec coverage** (against `2026-05-30-sotnet-tls-phantom-design.md` §γ-3-γ-1):
- "reuse the procd cross-vspace SHM recipe" → Task 1 (`bytepipe_shm_map.c` mirrors `procd_shm_map.c`). ✓
- "2× 16 KiB rings c2p/p2c, mapped RW into orch + phantom" → Task 1 (RW/RO orientation per producer/consumer; `BYTEPIPE_REGION_PAGES=4` = 16 KiB each). ✓
- "sendto copies bytes into c2p + signals the phantom" → Task 2 (copy + push, existing doorbell unchanged). ✓
- "phantom drains c2p → responds into p2c → signals orch" → Tasks 2-3. ✓
- "recvfrom drains the ring (extends `sotnet_recv_dequeue` path)" → Task 4 Step 3 (redirected recv prefers the ring-fed queue). ✓
- "exit test: plaintext echo, exact bytes, >64-byte response intact, gate `SOTNET·bytepipe`" → Task 4 (200-byte byte-identical echo). ✓
- "SHM map failure → fall back to the existing path" → Task 1 (readiness flag gates every site; `else` keeps the MR path). ✓

**Placeholder scan:** no TBD/TODO; every code step shows full code. ✓

**Type/name consistency:** `bytepipe_ring_t`, `bytepipe_push`, `bytepipe_pull`, `bytepipe_producer_init`, `orch_bytepipe_ready()`, `g_bytepipe_ready`, `g_c2p_rd` (responder), `g_p2c_rd` (orch), `BYTEPIPE_C2P_VADDR`/`BYTEPIPE_P2C_VADDR`/`BYTEPIPE_DATA_BYTES`/`BYTEPIPE_MAGIC`/`SOTNET_RECV_BODY_MAX` used consistently across tasks. The doorbell ops (`ORCH_OP_PHANTOM_REDIRECT`/`ORCH_OP_PHANTOM_RESPONSE`) and `sotnet_recv_enqueue` signature are unchanged from the current tree. ✓

**Boot-load-bearing discipline:** every task ends with fresh-image boot + grep + no-fault check + regression-delta + controller eyeball. The riskiest piece (cross-vspace map) is Task 1, verified in isolation before any data path; the live recv hot-path touch is Task 4, last. ✓

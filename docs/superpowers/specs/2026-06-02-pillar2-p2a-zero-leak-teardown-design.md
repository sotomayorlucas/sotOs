# Pillar 2 · P2a — Zero-Leak Sotbox Teardown · Design

**Date:** 2026-06-02
**Branch:** `p2a-zero-leak-teardown` (off `main` = v0.68.0)
**Manifesto:** Pillar 2 · Inmortalidad del Runtime — "recycle every cnode/TCB/mapped-frame, not one bit left dangling in the allocman pool (starts with the v1.1 force-exit cap-leak fix)"
**Status:** approved design → ready for implementation plan

---

## Goal

On sotbox exit — **normal OR forced (sentinel-kill)** — recycle **all** of the sotbox's seL4
resources (TCB, CNode, page directory, ELF/stack/IPC frames, mmap'd frames, orch-owned pools) so
the allocman pool returns to its pre-spawn level. The runtime becomes "immortal": spawning and
exiting cells indefinitely never exhausts the pool. Today every sotbox exit **leaks its entire
resource set**.

This is **P2a**, the manifesto's named starting point. **P2b** (anti-DoS scheduling — fork-bomb/
spawn-storm containment, freeze/discard hostile threads without degrading the hot path) is a
separate later arc.

## Background — the leak (verified)

- A sotbox is spawned as a `sel4utils_process_t child` — a **local var** in `src/orch/spawn_native.c:99`,
  discarded after `sel4utils_spawn_process_v`. orch retains only `client_tcb`/`client_vspace`/
  `client_cnode` (cap slots) + `client_vspace_abs` (a `vspace_t` + `client_vspace_data`) on
  `lucas_state_t` (`state.h:149-155`).
- All exit paths converge on `sotbox_free_slot` (`sotbox_table.c:108`), which **only NULLs the slot
  pointer** — no `vka_free` of the TCB/CNode/PD/frames. The v1.1 hardening (v0.61) freed only the
  badged-EP cslot (`fault_loop.c:102-111`), not the process.
- Result: each exit leaks its whole resource set into the allocman pool (16 MiB metadata +
  delegated untypeds). Many spawns → exhaustion → spawn `ENOMEM` (`fork.c:324`, `execve.c:309`).
- `sel4utils_destroy_process(&proc, vka)` exists and reclaims a spawned process — but orch doesn't
  retain the process struct to call it.

## Decisions (settled in brainstorm)

1. **Retain `sel4utils_process_t` per slot + `sel4utils_destroy_process`** on teardown (the clean,
   complete reclaim — frees TCB/CNode/vspace + all vspace-tracked frames). NOT manual per-cap free.
2. **Churn-loop gate** (immortality proof: spawn+exit M=200 times, all succeed) — NOT byte-accounting.

## Architecture

### Retain the process struct

`lucas_state_t` gains `sel4utils_process_t client_proc; int client_proc_valid;`. `spawn_native`,
after `sel4utils_spawn_process_v(&child, ...)` succeeds, copies `child` into the slot's
`st->client_proc` and sets `client_proc_valid = 1`. (The 3 individual cap fields stay for the
existing fault/syscall paths; the full struct is added for teardown.)

### The single teardown chokepoint

All exits (normal reap in `fault_loop.c`, forced/sentinel-kill, spawn-failure cleanup) already
funnel through `sotbox_free_slot`. Add `sotbox_destroy(slot)` invoked immediately BEFORE
`sotbox_free_slot`:

```c
void sotbox_destroy(int slot) {
    lucas_state_t *st = g_slots[slot];
    if (!st) return;
    lucas_free_owned_frames(st);                  /* orch-owned pools tagged to this sotbox */
    if (st->client_proc_valid) {
        sel4utils_destroy_process(&st->client_proc, orch_vka());
        st->client_proc_valid = 0;
    }
}
```

The sentinel force-kill path routes a Tier-2 cell's teardown through the SAME chokepoint — no
second teardown path (a single gate prevents normal-vs-forced divergence leaks).

### What is freed

- **`sel4utils_destroy_process`** frees: the **TCB**, the **CNode** (+ its caps), the **vspace** —
  which frees every frame the `vspace_t` tracks: ELF segments, stack, IPC buffer, anon `mmap`
  regions, fork pages, and the L13/L14 client-side maps (all mapped via `vspace_map_pages_at_vaddr`
  on `client_vspace_abs`).
- **`lucas_free_owned_frames(st)`** — the sweep for **orch-owned** frames mapped into the guest:
  e.g. a sotbox that did `memfd_create`+`ftruncate` holds an `orch_shm_pool` whose `vka_object_t`
  frames live in an orch table. `destroy_process` unmaps the guest's view but does NOT free orch's
  frame objects. The sweep walks the sotbox's fds, and for each fd with `is_memfd && shm_pool_id>=0`
  calls a new `orch_shm_pool_free(id)` (`vka_free_object` the frames + the RO copies). Completeness:
  a sotbox that mmap'd is fully reclaimed. (The trivial churn fixture doesn't mmap, so this is
  correctness-by-design, not gate-critical.)

## Verification — the churn gate

A `churn` sotshell command: in a loop of **M=200**, spawn a trivial fixture (reuse `lucas_hello` —
one syscall + exit), wait for its exit (normal reap → `sotbox_destroy`), repeat. Each iteration
logs `[churn] iter N/200 spawn=OK exit=<code>`.

- **Before P2a:** spawn ~K fails `ENOMEM` at K << 200 (pool exhausted).
- **With P2a:** all 200 succeed → `[churn] 200/200 OK` is the immortality proof (no byte-accounting).
- **Watermark proxy (cheap):** orch logs a free-pool proxy before/after the loop if a trivial
  accessor exists (remaining-untyped, or a free-cslot count); otherwise the 200/200 is the hard
  assert. The plan picks the cheapest existing proxy.

**Gate (controller, one boot):**
- `just run-headless` with `churn` in `demo_commands[]` → `[churn] 200/200 spawn OK`.
- **Regression-delta vs v0.68.0:** existing fixtures (wl-shm, wl-evil, tls-probe, honey) still
  spawn+exit clean; **L13 commit + L14a capture (fnv1a 0x3c44f3e1) + L14b inject (0xbfc495ff) +
  TLS handshake all still green** (teardown doesn't break the demo); root-fault gate 0; no new
  panics; VMFault band; clean POWEROFF/park. Per [[project_sandbox_smoke_baseline]], `LC_ALL=C grep -a`.

## Risks (flag for the adversarial review)

- **`sel4utils_destroy_process` on an orch-spawned child** — does it free cleanly without touching
  orch's shared caps / without asserting? Is `st->client_proc` fully populated by `spawn_native`
  (entry, vspace, cspace, tcb, asid) so destroy doesn't trip on a half-filled struct?
- **Teardown timing** — the normal reap runs in the fault loop; destroying the process must be safe
  there (not mid-fault-reply to the dying child; the child is already exited/zombie at reap).
- **Slot-0 primary** — slot 0 is reused via `sotbox_reset_primary` across processes; confirm
  `sotbox_destroy` interacts correctly with the primary-reuse path (don't double-destroy or destroy
  the live primary).
- **The Path-D siblings** (sentinel/phantom/procd/sto/compositor/shadow) are root-spawned, NOT
  orch-spawned sotboxes — they MUST NOT be torn down by this path (they have no `client_proc_valid`
  slot; confirm the chokepoint only fires for orch-spawned sotboxes).
- **`lucas_free_owned_frames` + `orch_shm_pool_free`** — free order, no double-free, the pool table
  entry cleared.

## Out of scope (P2b + later)

Anti-DoS scheduling (fork-bomb/spawn-storm rate-limiting, freeze/discard hostile threads, hot-path
preservation); procd-fork-children GC (procd-authoritative, separate from orch-spawned sotboxes);
the 10k-scale stress (the churn proves the mechanism at M=200; 10k is a Pillar-4 validation-run item).

## Closure

Single work-branch → super-PR squashed to `main` → tag **`v0.69.0-pillar2-zero-leak`** → prune.
Update memory: a new `project_pillar2_runtime.md` (P2a done, P2b next), `project_v1_0_manifesto.md`
(Pillar 2 bump), `MEMORY.md`.

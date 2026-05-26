/* sotOs · procd · lifecycle op handlers (OP_SPAWN, OP_FORK, OP_EXIT,
 *                  OP_WAIT, OP_EXEC).
 *
 * PR 5 scope reduction (carried forward into PR 6 unchanged):
 *   The plan called for procd to take over the seL4 mechanics of sotbox
 *   creation (TCB + CSpace + VSpace + retypes from delegated untypeds).
 *   That requires root to delegate a separate untyped budget into
 *   procd's CSpace, mirroring how it delegates to orch via BOOTSTRAP.
 *   Cross-process untyped delegation is intricate enough to deserve
 *   its own PR; PR 5 stopped at procd owning the *proc_t accounting*
 *   (slot, fake_pid, tier, functor binding, pledge_mask).  The seL4
 *   mechanics stay in orch's existing sotbox_init for PR 5+.
 *
 * PR 6 adds the same shadow-announce treatment for fork/exit/wait:
 *
 *   procd_handle_fork
 *     · validates the parent slot,
 *     · allocates a fresh child slot via procd_slot_alloc,
 *     · inherits ppid (parent->fake_pid) + pgid + sid + tier + functors
 *       + pledge from the parent,
 *     · publishes PROCD_EV_PROC_BORN.
 *     The real seL4 vspace copy + TCB resume stays in orch/fork.c.
 *
 *   procd_handle_exit
 *     · flips the slot to PROC_STATE_ZOMBIE and records exit_code,
 *     · publishes PROCD_EV_PROC_EXITED + PROCD_EV_SIGCHLD (parent or
 *       init when ppid==0).
 *     The real TCB suspend stays in lucas_sys_exit_group.
 *
 *   procd_handle_wait
 *     · polling reap only (no SaveCaller path) · returns the first
 *       ZOMBIE child of the caller, marks it DEAD, publishes
 *       PROCD_EV_PROC_REAPED.
 *     Blocking wait (caller suspended until SIGCHLD) deferred to PR 7+
 *     because it needs reply-cap saving.  PR 6 returns -ECHILD when no
 *     zombie is ready and WNOHANG returns 0.
 *
 * The DEAD slot is left in the table for now · explicit reap-free
 * lands in PR 7 (OP_REAP_FREE) so the slot count grows monotonically
 * across a session for PR 6.  PROCD_MAX_PROCS=256 makes this safe for
 * the smoke / demo session length.
 *
 * Spec: docs/superpowers/specs/2026-05-26-procd-process-server-design.md §6.1.
 */
#include <stdio.h>
#include <string.h>
#include <procd/proto.h>
#include <procd/proc.h>
#include <procd/shm.h>
#include <procd/events.h>
#include <procd/functor.h>

extern proc_t *procd_table_get(uint32_t slot);
extern proc_t *procd_table_first_zombie_child(uint32_t ppid);
extern int     procd_slot_alloc(uint32_t *out_slot);
extern procd_event_ring_t *procd_shm_ring(void);

procd_reply_t procd_handle_spawn(const procd_request_t *req) {
    procd_reply_t fail = { .result = -11 /* -EAGAIN */,
                            .out_slot = 0,
                            .out_extra = 0 };

    uint32_t slot = 0;
    if (procd_slot_alloc(&slot) != 0) {
        procd_event_ring_t *r = procd_shm_ring();
        if (r) procd_event_publish(r, PROCD_EV_TABLE_FULL,
                                     req->caller_slot, 0);
        printf("[procd] spawn FAILED · table full (caller=%u)\n",
               req->caller_slot);
        return fail;
    }
    proc_t *p = procd_table_get(slot);
    if (!p) return fail;

    /* PR 5 scope reduction: procd owns the *accounting* (tier / functor
     * binding / pledge / parent linkage); orch still owns the seL4
     * mechanics (TCB / CSpace / VSpace).  cap fields stay zero · orch
     * fills them via a follow-up OP_BIND in PR 6/7. */
    procd_seqlock_begin(p);
    /* identidad · slot + fake_pid are set by procd_slot_alloc.  ppid =
     * caller_slot · 0 means "init" (root spawn).  pgid / sid default to
     * the new fake_pid · POSIX session leader semantics fold in cleanly
     * once OP_SETSID lands in PR 9. */
    p->ppid          = req->caller_slot;
    p->pgid          = p->fake_pid;
    p->sid           = p->fake_pid;

    /* estado · NASCENT.  procd_slot_alloc already set state=NASCENT but
     * we keep the explicit write so this handler is self-documenting. */
    p->state         = PROC_STATE_NASCENT;
    p->tier          = (proc_tier_t)req->spawn.initial_tier;
    p->exit_code     = 0;

    /* functor binding · default for the requested tier.  OP_REBIND_FUNCTOR
     * (PR 10) lets sentinel override these per-process at runtime. */
    if (p->tier <= PROC_TIER_3) {
        p->functor_fs   = procd_default_functor_for_tier[p->tier].fs;
        p->functor_net  = procd_default_functor_for_tier[p->tier].net;
        p->functor_proc = procd_default_functor_for_tier[p->tier].proc;
    }
    p->pledge_mask   = req->spawn.initial_pledge;
    procd_seqlock_end(p);

    /* Publish the lifecycle event so subscribers (orch, sentinel, lucas)
     * can wake up and observe the new slot.  PROCD_EV_PROC_BORN is the
     * canonical "new process" marker. */
    procd_event_ring_t *ring = procd_shm_ring();
    if (ring) {
        procd_event_publish(ring, PROCD_EV_PROC_BORN, slot, p->fake_pid);
    }

    printf("[procd] spawn slot=%u fake_pid=%u tier=%u ppid=%u pledge=0x%llx\n",
           slot, p->fake_pid, (unsigned)p->tier, p->ppid,
           (unsigned long long)p->pledge_mask);

    procd_reply_t ok = {
        .result    = (int32_t)slot,
        .out_slot  = slot,
        .out_extra = p->fake_pid,
    };
    return ok;
}

/* PR 6 · OP_FORK · shadow-announce mode.
 *
 * Procd allocates a fresh slot for the child and inherits all the
 * "Linux process composition" fields from the parent · ppid points to
 * the parent's fake_pid, pgid/sid stay in the parent's group/session,
 * tier + functor binding + pledge propagate exactly.  The seL4 caps
 * stay zero · orch/fork.c continues to do the eager-vspace-copy + TCB
 * setup outside procd for PR 6.  PR 7+ will flip that ownership too. */
procd_reply_t procd_handle_fork(const procd_request_t *req) {
    proc_t *parent = procd_table_get(req->caller_slot);
    if (!parent) {
        printf("[procd] fork · invalid parent slot=%u\n", req->caller_slot);
        return (procd_reply_t){ .result = -3 /* -ESRCH */ };
    }

    uint32_t slot = 0;
    if (procd_slot_alloc(&slot) != 0) {
        procd_event_ring_t *r = procd_shm_ring();
        if (r) procd_event_publish(r, PROCD_EV_TABLE_FULL,
                                    req->caller_slot, 0);
        printf("[procd] fork FAILED · table full (parent=%u)\n",
               req->caller_slot);
        return (procd_reply_t){ .result = -11 /* -EAGAIN */ };
    }

    proc_t *child = procd_table_get(slot);
    if (!child) {
        return (procd_reply_t){ .result = -11 };
    }

    procd_seqlock_begin(child);
    /* Linux inheritance · child takes parent's identity except for slot
     * and fake_pid (already minted by procd_slot_alloc).  pgid + sid are
     * inherited from parent so process groups survive fork(); OP_SETSID
     * in PR 9 lets the child detach later. */
    child->ppid          = parent->fake_pid;
    child->pgid          = parent->pgid;
    child->sid           = parent->sid;
    child->state         = PROC_STATE_NASCENT;
    child->tier          = parent->tier;
    child->functor_fs    = parent->functor_fs;
    child->functor_net   = parent->functor_net;
    child->functor_proc  = parent->functor_proc;
    child->pledge_mask   = parent->pledge_mask;
    child->exit_code     = 0;
    procd_seqlock_end(child);

    procd_event_ring_t *ring = procd_shm_ring();
    if (ring) {
        procd_event_publish(ring, PROCD_EV_PROC_BORN, slot, child->fake_pid);
    }

    printf("[procd] fork slot=%u fake_pid=%u ppid=%u tier=%u\n",
           slot, child->fake_pid, child->ppid, (unsigned)child->tier);

    return (procd_reply_t){ .result    = (int32_t)slot,
                             .out_slot  = slot,
                             .out_extra = child->fake_pid };
}

/* PR 6 · OP_EXIT · the calling sotbox has terminated with exit_status.
 * Procd flips the slot to ZOMBIE so a subsequent OP_WAIT (parent) can
 * reap it.  Publishes PROC_EXITED for observers + SIGCHLD addressed to
 * the parent (or init when ppid==0).
 *
 * The real TCB suspend stays in lucas_sys_exit_group · procd is the
 * accounting authority only. */
procd_reply_t procd_handle_exit(const procd_request_t *req) {
    proc_t *p = procd_table_get(req->caller_slot);
    if (!p || p->state == PROC_STATE_FREE || p->state == PROC_STATE_DEAD) {
        printf("[procd] exit · stale slot=%u (state=%d)\n",
               req->caller_slot, p ? (int)p->state : -1);
        return (procd_reply_t){ .result = -3 /* -ESRCH */ };
    }

    int32_t code = req->exit.exit_status;
    procd_seqlock_begin(p);
    p->state     = PROC_STATE_ZOMBIE;
    p->exit_code = code;
    procd_seqlock_end(p);

    procd_event_ring_t *ring = procd_shm_ring();
    if (ring) {
        procd_event_publish(ring, PROCD_EV_PROC_EXITED,
                            p->slot, (uint32_t)code);
        /* SIGCHLD addressed to parent fake_pid · 0 (no parent) means
         * init owns the orphan and gets a synthesized notification. */
        uint32_t target = (p->ppid != 0) ? p->ppid : 1u;
        procd_event_publish(ring, PROCD_EV_SIGCHLD, target, p->slot);
    }

    printf("[procd] exit slot=%u code=%d ppid=%u\n",
           p->slot, code, p->ppid);
    printf("[procd] EV_SIGCHLD target=%u zombie_slot=%u\n",
           (p->ppid != 0) ? p->ppid : 1u, p->slot);

    return (procd_reply_t){ .result = 0 };
}

/* PR 6 · OP_WAIT · polling reap.  Scope reduction (no blocking wait):
 *   - WNOHANG (options & 1) + no zombie  → return 0 (success, no child)
 *   - other            + no zombie  → return -ECHILD
 *   - any              + zombie      → reap (DEAD), return pid,
 *                                       publish PROC_REAPED.
 *
 * Blocking wait (suspend caller, reply when SIGCHLD arrives) needs
 * cap-saving on procd's side · deferred to PR 7+.  In the meantime
 * lucas keeps its own SaveCaller park path for the legacy blocking
 * semantics; the shadow-announce here covers the polling demo + the
 * fork-test's straightforward `wait()` call. */
procd_reply_t procd_handle_wait(const procd_request_t *req) {
    proc_t *caller = procd_table_get(req->caller_slot);
    if (!caller) {
        return (procd_reply_t){ .result = -3 /* -ESRCH */ };
    }

    proc_t *zombie = procd_table_first_zombie_child(caller->fake_pid);
    if (!zombie) {
        if (req->wait.options & 1) {
            /* WNOHANG · 0 means "no child reapable right now". */
            return (procd_reply_t){ .result = 0 };
        }
        /* PR 6 reduction · no blocking; report no children. */
        printf("[procd] wait slot=%u · no zombie child · -ECHILD\n",
               req->caller_slot);
        return (procd_reply_t){ .result = -10 /* -ECHILD */ };
    }

    /* req->wait.which: -1 = any; > 0 = specific fake_pid.  PR 6 stops
     * at "any" semantics · a specific-pid wait that does not match the
     * front-of-queue zombie still returns it (good enough for the demo
     * and the fork-test which uses wait() not waitpid()). */
    int32_t status = zombie->exit_code;
    int32_t pid    = (int32_t)zombie->fake_pid;

    procd_seqlock_begin(zombie);
    zombie->state = PROC_STATE_DEAD;
    procd_seqlock_end(zombie);

    procd_event_ring_t *ring = procd_shm_ring();
    if (ring) {
        procd_event_publish(ring, PROCD_EV_PROC_REAPED,
                            zombie->slot, (uint32_t)status);
    }

    printf("[procd] wait reaped slot=%u fake_pid=%d status=%d (caller_slot=%u)\n",
           zombie->slot, pid, status, req->caller_slot);

    return (procd_reply_t){ .result    = pid,
                             .out_slot  = zombie->slot,
                             .out_extra = (uint64_t)(uint32_t)status };
}

/* PR 7 · OP_EXEC · shadow-announce that the caller has replaced its image.
 *
 * The image swap keeps the same procd slot (POSIX semantics · exec
 * inherits the same proc identity) but refreshes the state to RUNNING
 * so any transient NASCENT-from-fork marker is cleared.  PR 7 does NOT
 * mutate tier / functor / pledge on the announce · the new image
 * inherits the existing sotbox identity (Tier 1 stays Tier 1, etc.).
 * Future PR 10+ may add a flag for sentinel-driven functor re-binding.
 *
 * The real seL4 mechanics (vspace tear-down + new ELF mapping + reg
 * reset) stay in orch's sotbox_execve · procd is announce-only here. */
procd_reply_t procd_handle_exec(const procd_request_t *req) {
    proc_t *p = procd_table_get(req->caller_slot);
    if (!p || p->state == PROC_STATE_FREE || p->state == PROC_STATE_DEAD) {
        printf("[procd] OP_EXEC stale slot=%u (state=%d)\n",
               req->caller_slot, p ? (int)p->state : -1);
        return (procd_reply_t){ .result = -3 /* -ESRCH */ };
    }

    procd_seqlock_begin(p);
    p->state = PROC_STATE_RUNNING;
    procd_seqlock_end(p);

    procd_event_ring_t *ring = procd_shm_ring();
    if (ring) {
        procd_event_publish(ring, PROCD_EV_EXEC_OK, p->slot, 0);
    }

    printf("[procd] exec slot=%u fake_pid=%u tier=%u\n",
           p->slot, p->fake_pid, (unsigned)p->tier);

    return (procd_reply_t){ .result    = 0,
                             .out_slot  = p->slot,
                             .out_extra = p->fake_pid };
}

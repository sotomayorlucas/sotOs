/* sotOs · procd · lifecycle op handlers (OP_SPAWN today · OP_FORK/EXIT
 *                  added in PR 6+, OP_EXEC in PR 7).
 *
 * PR 5 scope reduction (see plan PR 5 commit message):
 *   The plan called for procd to take over the seL4 mechanics of sotbox
 *   creation (TCB + CSpace + VSpace + retypes from delegated untypeds).
 *   That requires root to delegate a separate untyped budget into
 *   procd's CSpace, mirroring how it delegates to orch via BOOTSTRAP.
 *   Cross-process untyped delegation is intricate enough to deserve
 *   its own PR; PR 5 stops at procd owning the *proc_t accounting*
 *   (slot, fake_pid, tier, functor binding, pledge_mask).  The seL4
 *   mechanics stay in orch's existing sotbox_init for PR 5.  PR 6/7
 *   flips ownership fully once procd has the untyped budget.
 *
 * The OP_SPAWN handler therefore:
 *   - allocates a proc_t slot via procd_slot_alloc
 *   - fills the slot from the request (ppid, tier, functor defaults,
 *     pledge)
 *   - leaves the seL4 caps zero (orch fills them later via a follow-up
 *     OP_BIND in PR 6/7)
 *   - publishes PROCD_EV_PROC_BORN on the ring
 *   - replies with the allocated slot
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

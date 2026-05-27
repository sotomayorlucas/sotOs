/* sotOs · sotinit · operator query handlers.
 *
 * Backs the four operator-driven IPC verbs exposed on the sotinit listen
 * EP (PR 5 · spec §3 + §4.5):
 *
 *   SOTINIT_OP_LIST   · return the unit registry count.
 *   SOTINIT_OP_STATUS · return state + procd_slot for a single unit
 *                       (name lookup if req->name is non-empty, otherwise
 *                       index lookup via req->arg32).
 *   SOTINIT_OP_START  · service-only · activate a LOADED service via
 *                       sotinit_activate_service (re-uses the PR 3
 *                       procd OP_SPAWN client).  Idempotent on ACTIVE.
 *   SOTINIT_OP_STOP   · service-only · mark DISABLED.  PR 5 scope is
 *                       state-flip only · PR 6 wires the procd
 *                       OP_TERMINATE round-trip.
 *
 * The handlers are deliberately tiny pure functions: they read the
 * registry, optionally call sotinit_activate_service, and return a
 * sotinit_reply_t struct.  main.c's listen loop is responsible for the
 * MR pack/unpack (sotinit_request_t in, sotinit_reply_t out).
 *
 * Spec: docs/superpowers/specs/2026-05-27-init-cron-scheduler-design.md §3.
 */
#include <string.h>
#include <sotinit/proto.h>
#include <sotinit/unit.h>

extern int sotinit_activate_service(unit_t *u);

sotinit_reply_t sotinit_handle_list(const sotinit_request_t *req) {
    (void)req;
    sotinit_reply_t r = {0};
    r.result = (int32_t)sotinit_unit_count();
    return r;
}

sotinit_reply_t sotinit_handle_status(const sotinit_request_t *req) {
    sotinit_reply_t r = {0};
    unit_t *u = NULL;
    if (req->name[0]) u = sotinit_unit_by_name(req->name);
    else              u = sotinit_unit_by_index(req->arg32);
    if (!u) { r.result = -3; return r; }
    r.result      = 0;
    r.state       = (uint32_t)u->state;
    r.procd_slot  = u->procd_slot;
    return r;
}

sotinit_reply_t sotinit_handle_start(const sotinit_request_t *req) {
    unit_t *u = sotinit_unit_by_name(req->name);
    if (!u) {
        sotinit_reply_t r = {0};
        r.result = -3;
        return r;
    }
    if (u->kind != UNIT_KIND_SERVICE) {
        sotinit_reply_t r = {0};
        r.result = -22;
        return r;
    }
    if (u->state == UNIT_STATE_ACTIVE) {
        /* Idempotent · already running · echo state + slot. */
        sotinit_reply_t r = {0};
        r.result     = 0;
        r.state      = (uint32_t)u->state;
        r.procd_slot = u->procd_slot;
        return r;
    }
    int rc = sotinit_activate_service(u);
    sotinit_reply_t r = {0};
    r.result     = rc;
    r.state      = (uint32_t)u->state;
    r.procd_slot = u->procd_slot;
    return r;
}

sotinit_reply_t sotinit_handle_stop(const sotinit_request_t *req) {
    unit_t *u = sotinit_unit_by_name(req->name);
    if (!u) {
        sotinit_reply_t r = {0};
        r.result = -3;
        return r;
    }
    if (u->procd_slot == 0) {
        /* No procd slot bound · treat as already stopped. */
        sotinit_reply_t r = {0};
        r.result = 0;
        return r;
    }
    /* PR 5 scope: just mark DISABLED.  PR 6 wires procd OP_TERMINATE
     * round-trip so the actual proc_t is reaped and EV_PROC_EXITED is
     * published.  Today the unit is just hidden from operator-driven
     * START · the procd_slot stays populated so STATUS still resolves. */
    u->state = UNIT_STATE_DISABLED;
    sotinit_reply_t r = {0};
    r.result = 0;
    r.state  = UNIT_STATE_DISABLED;
    return r;
}

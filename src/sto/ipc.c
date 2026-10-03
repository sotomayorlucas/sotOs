#include "ipc.h"
#include <sot/ipc.h>
#include "registry.h"
#include <sto/protocol.h>
#include <sto/status.h>
#include <sto/cap_ext.h>
#include <stdio.h>
#include <mgmt/mgmt.h>
#include <mgmt/ro_wire.h>
#include <string.h>

static sto_registry_t g_registry;

static void reply_status(int status) {
    sot_msg_t r;
    sot_msg_init(&r, 0);
    sot_msg_put(&r, (uint64_t)status);
    sot_msg_reply(&r);
}

static void handle_begin(const sot_msg_t *req) {
    sto_transaction_t *tx = sto_registry_begin(&g_registry, req->badge);
    sot_msg_t r;
    sot_msg_init(&r, 0);
    sot_msg_put(&r, tx ? (uint64_t)tx->tx_id : 0);
    sot_msg_reply(&r);
}

static void handle_read(const sot_msg_t *req) {
    const uint64_t badge = req->badge;
    sot_word_t tx_id = (sot_word_t)sot_msg_get(req, 0);
    sot_word_t obj_id = (sot_word_t)sot_msg_get(req, 1);

    sto_transaction_t *tx = sto_registry_find(&g_registry,
                                              (uint64_t)tx_id,
                                              (uint64_t)badge);
    if (!tx) { reply_status(STO_INVALID_TX); return; }
    if (tx->phase != STO_PHASE_ACTIVE) { reply_status(STO_INVALID_STATE); return; }

    int rc = sto_registry_add_read(&g_registry, tx, (uint64_t)obj_id);
    reply_status(rc);
}

static void handle_stage(const sot_msg_t *req) {
    const uint64_t badge = req->badge;
    sot_word_t tx_id = (sot_word_t)sot_msg_get(req, 0);
    sot_word_t obj_id = (sot_word_t)sot_msg_get(req, 1);

    sto_transaction_t *tx = sto_registry_find(&g_registry,
                                              (uint64_t)tx_id,
                                              (uint64_t)badge);
    if (!tx) { reply_status(STO_INVALID_TX); return; }
    if (tx->phase != STO_PHASE_ACTIVE) { reply_status(STO_INVALID_STATE); return; }

    /* TODO(lucas): si la message info trae extra cap, mapearlo, copiar el
     * contenido a un staging buffer. Por ahora solo trackeamos obj_id. */

    int rc = sto_registry_add_write(&g_registry, tx, (uint64_t)obj_id);
    reply_status(rc);
}

static void handle_commit(const sot_msg_t *req) {
    const uint64_t badge = req->badge;
    sot_word_t tx_id = (sot_word_t)sot_msg_get(req, 0);

    sto_transaction_t *tx = sto_registry_find(&g_registry,
                                              (uint64_t)tx_id,
                                              (uint64_t)badge);
    if (!tx) { reply_status(STO_INVALID_TX); return; }
    if (tx->phase != STO_PHASE_ACTIVE) { reply_status(STO_INVALID_STATE); return; }

    if (!sto_registry_can_commit(&g_registry, tx)) {
        sto_registry_abort(&g_registry, tx);
        reply_status(STO_CONFLICT);
        return;
    }

    int rc = sto_registry_commit(&g_registry, tx);
    reply_status(rc);
}

static void handle_rollback(const sot_msg_t *req) {
    const uint64_t badge = req->badge;
    sot_word_t tx_id = (sot_word_t)sot_msg_get(req, 0);

    sto_transaction_t *tx = sto_registry_find(&g_registry,
                                              (uint64_t)tx_id,
                                              (uint64_t)badge);
    if (tx && tx->phase == STO_PHASE_ACTIVE) {
        sto_registry_abort(&g_registry, tx);
    }
    /* rollback has no reply per protocol; caller does sot_Send not sot_Call */
}

/* === cap_ext handlers (v3) === */

static void handle_wrap(const sot_msg_t *req) {
    const uint64_t badge = req->badge;
    sot_word_t tx_id = (sot_word_t)sot_msg_get(req, STO_MR_WRAP_TX_ID);
    sot_word_t obj_id = (sot_word_t)sot_msg_get(req, STO_MR_WRAP_OBJ_ID);
    sot_word_t mode_w = (sot_word_t)sot_msg_get(req, STO_MR_WRAP_MODE);

    sto_transaction_t *tx = sto_registry_find(&g_registry,
                                              (uint64_t)tx_id,
                                              (uint64_t)badge);
    if (!tx) { reply_status(STO_INVALID_TX); return; }
    if (tx->phase != STO_PHASE_ACTIVE) { reply_status(STO_INVALID_STATE); return; }

    enum sto_cap_mode mode;
    switch (mode_w) {
        case STO_CAP_COMMIT_ONLY: mode = STO_CAP_COMMIT_ONLY; break;
        case STO_CAP_ACTIVE_OK:   mode = STO_CAP_ACTIVE_OK;   break;
        default: reply_status(STO_PROTOCOL); return;
    }

    sto_wrapped_id_t wid = sto_registry_wrap(&g_registry, tx,
                                              (uint64_t)obj_id, mode);
    if (wid == 0) { reply_status(STO_QUOTA); return; }

    /* TODO(lucas): mint a kernel cap derived from the parent obj's cap,
     * badged with wid, deliver it via the reply cap slot. For v1 we
     * return only the wrapped_id token; the client uses it as the cap
     * argument to subsequent STO_OP_INVOKE calls over the session ep. */
    sot_msg_t r;
    sot_msg_init(&r, 0);
    sot_msg_set(&r, STO_MR_WRAP_OUT_STATUS, STO_OK);
    sot_msg_set(&r, STO_MR_WRAP_OUT_CAP_ID, (uint64_t)wid);
    sot_msg_reply(&r);
}

static void handle_invoke(const sot_msg_t *req) {
    sot_word_t wid = (sot_word_t)sot_msg_get(req, STO_MR_INVOKE_CAP_ID);
    (void)sot_msg_get(req, STO_MR_INVOKE_PAYLOAD);  /* not used in v1 */

    sto_wrapped_cap_t *wc = sto_registry_wrapped_find(&g_registry,
                                                       (sto_wrapped_id_t)wid);
    if (!wc) { reply_status(STO_INVALID_TX); return; }

    if (!sto_registry_wrapped_invocable(&g_registry, wc)) {
        reply_status(STO_INVALID_STATE);
        return;
    }

    /* TODO(lucas): real invoke would forward to whatever resource the cap
     * authorizes. For v1, success means we acknowledge the invocation. */
    reply_status(STO_OK);
}


/* ── el OBSERVADOR (mgmtd) ───────────────────────────────────────────────────────────────────────────────────────
 *
 * Un endpoint con el badge MGMT_BADGE_STO llega SOLO a esta funcion, antes del `switch` de las operaciones de
 * transaccion: no hay camino de un mensaje con ese badge a BEGIN/READ/STAGE/COMMIT/ROLLBACK/WRAP/INVOKE.  Tiene dos
 * ramas y las dos leen.  Todo lo demas se contesta DENIED porque aca no hay nada que ejecutar, no porque se compare. */
static void observer_stats(void) {
    uint64_t act = 0, com = 0, abo = 0, wl = 0, wr = 0;
    for (size_t i = 0; i < STO_MAX_TX; ++i) {
        switch (g_registry.active[i].phase) {
            case STO_PHASE_ACTIVE:    act++; break;
            case STO_PHASE_COMMITTED: com++; break;
            case STO_PHASE_ABORTED:   abo++; break;
            default: break;
        }
    }
    for (size_t i = 0; i < STO_MAX_WRAPPED_CAPS; ++i) {
        if (g_registry.wrapped_pool[i].id == 0) continue;
        if (g_registry.wrapped_pool[i].revoked) wr++; else wl++;
    }
    sot_msg_t r;
    memset(&r, 0, sizeof r);              /* ninguna palabra sin fijar: lo que sale es lo que se puso */
    sot_msg_init(&r, MGMT_OK);
    uint64_t v[RO_STO_STATS_WORDS] = {0};
    v[RO_STO_ACTIVE] = act;          v[RO_STO_COMMITTED] = com;      v[RO_STO_ABORTED] = abo;
    v[RO_STO_SLOTS] = STO_MAX_TX;    v[RO_STO_NEXT_TX_ID] = g_registry.next_tx_id;
    v[RO_STO_COMMIT_LOG] = g_registry.commit_log_count;              v[RO_STO_COMMIT_LOG_MAX] = STO_MAX_COMMIT_LOG;
    v[RO_STO_WRAPPED_LIVE] = wl;     v[RO_STO_WRAPPED_REVOKED] = wr; v[RO_STO_WRAPPED_MAX] = STO_MAX_WRAPPED_CAPS;
    for (unsigned i = 0; i < RO_STO_STATS_WORDS; ++i) sot_msg_set(&r, i, v[i]);
    sot_msg_reply(&r);
}

static void observer_list(const sot_msg_t *req) {
    uint64_t cursor = sot_msg_get(req, 0);
    const unsigned per_page = (SOT_MSG_WORDS - RO_PAGE_HDR) / RO_TX_ROW_WORDS;
    uint64_t total = 0, seen = 0;
    unsigned n = 0;
    sot_msg_t r;
    memset(&r, 0, sizeof r);
    sot_msg_init(&r, MGMT_OK);
    for (size_t i = 0; i < STO_MAX_TX; ++i) {
        const sto_transaction_t *t = &g_registry.active[i];
        if (t->phase == STO_PHASE_FREE) continue;
        total++;
        if (seen++ < cursor || n >= per_page) continue;
        unsigned b = RO_PAGE_HDR + n * RO_TX_ROW_WORDS;
        sot_msg_set(&r, b + RO_TX_ID, t->tx_id);
        sot_msg_set(&r, b + RO_TX_OWNER_BADGE, t->owner_badge);
        sot_msg_set(&r, b + RO_TX_PHASE, (uint64_t)t->phase);
        sot_msg_set(&r, b + RO_TX_READS, t->read_set.count);
        sot_msg_set(&r, b + RO_TX_WRITES, t->write_set.count);
        sot_msg_set(&r, b + RO_TX_WRAPPED, t->wrapped_count);
        n++;
    }
    sot_msg_set(&r, 0, total);
    sot_msg_set(&r, 1, cursor);
    sot_msg_set(&r, 2, n);
    sot_msg_reply(&r);
}

static void serve_observer(const sot_msg_t *req) {
    switch (req->label) {
        case STO_OP_OBS_STATS: observer_stats();     break;
        case STO_OP_OBS_LIST:  observer_list(req);   break;
        default: {
            sot_msg_t r;
            sot_msg_init(&r, MGMT_E_DENIED);
            sot_msg_reply(&r);
            break;
        }
    }
}

void sto_serve(sot_cap_t listen_ep)
{
    sto_registry_init(&g_registry);
    printf("[sto] server v3 listening on EP cap=%lu · OCC + cap_ext\n",
           (unsigned long)listen_ep);

    sot_msg_t req;
    sot_msg_recv(listen_ep, &req);

    while (1) {
        if (req.badge == MGMT_BADGE_STO) {            /* el observador de mgmtd: lee, nada mas */
            serve_observer(&req);
            sot_msg_recv(listen_ep, &req);
            continue;
        }
        switch (req.label) {
            case STO_OP_BEGIN:    handle_begin(&req);    break;
            case STO_OP_READ:     handle_read(&req);     break;
            case STO_OP_STAGE:    handle_stage(&req);    break;
            case STO_OP_COMMIT:   handle_commit(&req);   break;
            case STO_OP_ROLLBACK: handle_rollback(&req); break;
            case STO_OP_WRAP:     handle_wrap(&req);     break;
            case STO_OP_INVOKE:   handle_invoke(&req);   break;
            /* STO_OP_UNWRAP is, in v1, equivalent to invoke with COMMIT_ONLY
             * semantics — already covered by handle_invoke. */
            case STO_OP_BENCH_PING:
                /* Benchmark IPC-roundtrip ping · reply silently (no print) so
                 * the bench measures pure IPC and the serial isn't flooded. */
                reply_status(STO_OK);
                break;
            default:
                printf("[sto] unknown opcode %lu (badge=%lu)\n",
                       (unsigned long)req.label,
                       (unsigned long)req.badge);
                reply_status(STO_PROTOCOL);
                break;
        }

        sot_msg_recv(listen_ep, &req);
    }
}

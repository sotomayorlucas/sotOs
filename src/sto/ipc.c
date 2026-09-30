#include "ipc.h"
#include <sot/ipc.h>
#include "registry.h"
#include <sto/protocol.h>
#include <sto/status.h>
#include <sto/cap_ext.h>
#include <stdio.h>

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

void sto_serve(sot_cap_t listen_ep)
{
    sto_registry_init(&g_registry);
    printf("[sto] server v3 listening on EP cap=%lu · OCC + cap_ext\n",
           (unsigned long)listen_ep);

    sot_msg_t req;
    sot_msg_recv(listen_ep, &req);

    while (1) {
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

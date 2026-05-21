#include "ipc.h"
#include "registry.h"
#include <sto/protocol.h>
#include <sto/status.h>
#include <stdio.h>

static sto_registry_t g_registry;

static void reply_status(int status) {
    seL4_MessageInfo_t r = seL4_MessageInfo_new(0, 0, 0, 1);
    seL4_SetMR(0, (seL4_Word)status);
    seL4_Reply(r);
}

static void handle_begin(seL4_Word badge) {
    sto_transaction_t *tx = sto_registry_begin(&g_registry, (uint64_t)badge);
    seL4_MessageInfo_t r = seL4_MessageInfo_new(0, 0, 0, 1);
    if (!tx) {
        seL4_SetMR(0, 0);  /* tx_id == 0 signals failure */
    } else {
        seL4_SetMR(0, (seL4_Word)tx->tx_id);
    }
    seL4_Reply(r);
}

static void handle_read(seL4_Word badge) {
    seL4_Word tx_id  = seL4_GetMR(0);
    seL4_Word obj_id = seL4_GetMR(1);

    sto_transaction_t *tx = sto_registry_find(&g_registry,
                                              (uint64_t)tx_id,
                                              (uint64_t)badge);
    if (!tx) { reply_status(STO_INVALID_TX); return; }
    if (tx->phase != STO_PHASE_ACTIVE) { reply_status(STO_INVALID_STATE); return; }

    int rc = sto_registry_add_read(&g_registry, tx, (uint64_t)obj_id);
    reply_status(rc);
}

static void handle_stage(seL4_Word badge) {
    seL4_Word tx_id  = seL4_GetMR(0);
    seL4_Word obj_id = seL4_GetMR(1);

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

static void handle_commit(seL4_Word badge) {
    seL4_Word tx_id = seL4_GetMR(0);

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

static void handle_rollback(seL4_Word badge) {
    seL4_Word tx_id = seL4_GetMR(0);

    sto_transaction_t *tx = sto_registry_find(&g_registry,
                                              (uint64_t)tx_id,
                                              (uint64_t)badge);
    if (tx && tx->phase == STO_PHASE_ACTIVE) {
        sto_registry_abort(&g_registry, tx);
    }
    /* rollback has no reply per protocol; caller does seL4_Send not seL4_Call */
}

void sto_serve(seL4_CPtr listen_ep)
{
    sto_registry_init(&g_registry);
    printf("[sto] server v2 listening on EP cap=%lu · OCC enabled\n",
           (unsigned long)listen_ep);

    seL4_Word badge;
    seL4_MessageInfo_t info = seL4_Recv(listen_ep, &badge);

    while (1) {
        switch (seL4_MessageInfo_get_label(info)) {
            case STO_OP_BEGIN:    handle_begin(badge);    break;
            case STO_OP_READ:     handle_read(badge);     break;
            case STO_OP_STAGE:    handle_stage(badge);    break;
            case STO_OP_COMMIT:   handle_commit(badge);   break;
            case STO_OP_ROLLBACK: handle_rollback(badge); break;
            default:
                printf("[sto] unknown opcode %lu (badge=%lu)\n",
                       (unsigned long)seL4_MessageInfo_get_label(info),
                       (unsigned long)badge);
                /* Reply with PROTOCOL error so the client doesn't hang. */
                reply_status(STO_PROTOCOL);
                break;
        }

        info = seL4_Recv(listen_ep, &badge);
    }
}

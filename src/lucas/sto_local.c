/*
 * sotOs · sotFS--Phase-B · STO transaction wrapper
 *
 * When the STO server endpoint is delegated from root at orch bootstrap
 * (bs->sto_ep_slot != 0), uses real sot_Call IPC to the sotOs-sto server.
 * Falls back to the Phase-A in-process counter when ep == 0 (graceful
 * degradation if the STO server was not spawned or delegation failed).
 *
 * Protocol (include/sto/protocol.h):
 *   STO_OP_BEGIN    (1): in=[] → out=[tx_id]
 *   STO_OP_COMMIT   (4): in=[tx_id] → out=[status]
 *   STO_OP_ROLLBACK (5): in=[tx_id] → NO REPLY (sot_Send not sot_Call)
 *
 * Log format:
 *   [sto] tx=N BEGIN op=sotfs:<op> [extra] (real IPC)
 *   [sto] tx=N COMMIT (real IPC)
 *   [sto] tx=N ABORT (real IPC)
 *   ... or ...
 *   [sto] tx=N BEGIN op=sotfs:<op> [extra] (local · STO ep not delegated)
 */

#include "sto_local.h"
#include <sotfs/op_log.h>
#include <sto/protocol.h>
#include <sotapi/sotapi.h>
#include <sot/ipc.h>
#include <stdio.h>

/* Provided by src/orch/sotbox_table.c. */
extern sot_cap_t orch_get_sto_ep(void);

/* La identidad de la ultima tx abierta · su COMMIT/ABORT se calla
 * exactamente cuando se callo su BEGIN, nunca por separado. */
static uint64_t g_sto_last_ident;
/* Y la DECISION que se tomo sobre ella.  El COMMIT no vuelve a consultar la
 * racha: la consulta avanzaria el contador por su cuenta y podria imprimir
 * un COMMIT huerfano, sin el BEGIN que le corresponde.  Se imprime el cierre
 * exactamente cuando se imprimio la apertura. */
static int g_sto_last_say = 1;

static uint32_t g_local_tx = 0;

sto_local_tx_t sto_local_begin(const char *op_label, const char *extra)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
    sot_cap_t ep = orch_get_sto_ep();
    g_sto_last_ident = sot_burst_ident_str(op_label);
    const int say = g_sto_last_say = sot_burst_ok(SOT_BURST_STO_TX, g_sto_last_ident);
    if (ep != 0) {
        sot_msg_init(&_m, 0);
        _m.label = STO_OP_BEGIN;
        _m.len = 0;
        sot_msg_call(ep, &_m);
        _lbl_info = _m.label; _len_info = _m.len;
        uint32_t tx = (uint32_t)sot_msg_get(&_m, 0);
        if (tx == 0) {
            /* Server returned 0 = failure · fall back to local counter. */
            tx = ++g_local_tx;
            if (extra && extra[0] != '\0') {
                if (say) printf("[sto] tx=%u BEGIN op=%s %s (local fallback · no STO server reply)\n",
                       tx, op_label, extra);
            } else {
                if (say) printf("[sto] tx=%u BEGIN op=%s (local fallback · no STO server reply)\n",
                       tx, op_label);
            }
        } else {
            if (extra && extra[0] != '\0') {
                if (say) printf("[sto] tx=%u BEGIN op=%s %s (real IPC)\n",
                       tx, op_label, extra);
            } else {
                if (say) printf("[sto] tx=%u BEGIN op=%s (real IPC)\n", tx, op_label);
            }
        }
        return (sto_local_tx_t)tx;
    }

    /* Fallback · in-process counter (Phase A behavior). */
    uint32_t tx = ++g_local_tx;
    if (extra && extra[0] != '\0') {
        if (say) printf("[sto] tx=%u BEGIN op=%s %s (local · STO ep not delegated)\n",
               tx, op_label, extra);
    } else {
        if (say) printf("[sto] tx=%u BEGIN op=%s (local · STO ep not delegated)\n",
               tx, op_label);
    }
    return (sto_local_tx_t)tx;
}

void sto_local_commit(sto_local_tx_t tx)
{
    sot_msg_t _m = {0};
    sot_cap_t ep = orch_get_sto_ep();
    if (ep != 0) {
        sot_msg_init(&_m, 0);
        sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)tx));
        _m.label = STO_OP_COMMIT;
        _m.len = 1;
        sot_msg_call(ep, &_m);
        if (g_sto_last_say) printf("[sto] tx=%u COMMIT (real IPC)\n", (unsigned)tx);
        return;
    }
    if (g_sto_last_say) printf("[sto] tx=%u COMMIT\n", (unsigned)tx);
}

void sto_local_abort(sto_local_tx_t tx)
{
    sot_msg_t _m = {0};
    sot_cap_t ep = orch_get_sto_ep();
    if (ep != 0) {
        sot_msg_init(&_m, 0);
        sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)tx));
        _m.label = STO_OP_ROLLBACK;
        _m.len = 1;
        sot_msg_send(ep, &_m);
        if (g_sto_last_say) printf("[sto] tx=%u ABORT (real IPC)\n", (unsigned)tx);
        return;
    }
    if (g_sto_last_say) printf("[sto] tx=%u ABORT\n", (unsigned)tx);
}

/*
 * sotOs · sotFS-β · in-process STO transaction tracker
 *
 * Path B implementation: in-process tx counter with structured log
 * lines that mimic the real STO IPC log shape (spec §12.6).
 *
 * Real STO IPC integration is deferred to sotFS-β-Phase-B.
 * When the cap-delegation pattern (root→orch→backends_sotfs) is
 * settled, this file is replaced by:
 *
 *   extern seL4_CPtr g_sto_ep;   // set at orch bootstrap
 *
 *   sto_local_tx_t sto_local_begin(const char *op, const char *extra) {
 *       seL4_MessageInfo_t i = seL4_MessageInfo_new(STO_OP_BEGIN, 0,0,0);
 *       i = seL4_Call(g_sto_ep, i);
 *       return (sto_local_tx_t)seL4_GetMR(0);   // tx_id from server
 *   }
 *   // … commit/abort similarly via STO_OP_COMMIT / STO_OP_ROLLBACK
 *
 * Log format (matches real STO server output pattern):
 *   [sto] tx=N BEGIN op=sotfs:<op> [extra]
 *   [sto] tx=N COMMIT
 *   [sto] tx=N ABORT
 */

#include "sto_local.h"
#include <stdio.h>

static uint32_t g_tx_counter = 0;

sto_local_tx_t sto_local_begin(const char *op_label, const char *extra)
{
    uint32_t tx = ++g_tx_counter;
    if (extra && extra[0] != '\0') {
        printf("[sto] tx=%u BEGIN op=%s %s\n", tx, op_label, extra);
    } else {
        printf("[sto] tx=%u BEGIN op=%s\n", tx, op_label);
    }
    return (sto_local_tx_t)tx;
}

void sto_local_commit(sto_local_tx_t tx)
{
    printf("[sto] tx=%u COMMIT\n", (unsigned)tx);
}

void sto_local_abort(sto_local_tx_t tx)
{
    printf("[sto] tx=%u ABORT\n", (unsigned)tx);
}

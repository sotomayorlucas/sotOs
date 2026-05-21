/*
 * sotOs · STO IPC protocol
 *
 * Cada session STO es un seL4 endpoint capability badged con un session_id
 * único asignado por el server. El kernel enforce que el badge no es
 * forjable: un cliente solo puede invocar caps que él tiene legítimamente
 * en su CSpace.
 *
 * El opcode de la operación va en seL4_MessageInfo_get_label.
 * Los argumentos van en message registers (MRs).
 *
 * Mapeo a la spec formal (formal/tla/STO.tla):
 *
 *   STO_OP_BEGIN    ↔  action Begin
 *   STO_OP_READ     ↔  action Read
 *   STO_OP_STAGE    ↔  action Write
 *   STO_OP_COMMIT   ↔  action Commit ∨ AbortOnConflict
 *   STO_OP_ROLLBACK ↔  action Rollback
 */

#ifndef SOTOS_STO_PROTOCOL_H
#define SOTOS_STO_PROTOCOL_H

#include <stdint.h>
#include <sto/status.h>

/* IPC op codes (go in MessageInfo.label) */
enum sto_op {
    STO_OP_BEGIN    = 1,
    STO_OP_READ     = 2,
    STO_OP_STAGE    = 3,
    STO_OP_COMMIT   = 4,
    STO_OP_ROLLBACK = 5,
};

/*
 * Message register layouts.
 *
 *   begin
 *     in:  []
 *     out: [tx_id]                            on success
 *          [0]                                on failure (status in label)
 *
 *   read
 *     in:  [tx_id, obj_id]
 *     out: [status]
 *
 *   stage
 *     in:  [tx_id, obj_id]
 *     extra cap: dataspace frame (the server reads & buffers content)
 *     out: [status]
 *
 *   commit
 *     in:  [tx_id]
 *     out: [status]
 *
 *   rollback
 *     in:  [tx_id]
 *     out: [void]                              (no reply)
 *
 * Invariantes que el server debe mantener (matchean docs/architecture/02):
 *   I1. OnlyOwnerMutates: el badge del endpoint identifica al owner.
 *       Un client con badge B solo puede operar sobre tx que él creó.
 *   I2. CommittedIsTerminal: tx en estado COMMITTED no transita.
 *   I3. NoLostUpdate: commit valida read set contra el commit log.
 */

#endif /* SOTOS_STO_PROTOCOL_H */

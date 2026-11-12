/*
 * sotOs · STO IPC protocol
 *
 * Cada session STO es un seL4 endpoint capability badged con un session_id
 * único asignado por el server. El kernel enforce que el badge no es
 * forjable: un cliente solo puede invocar caps que él tiene legítimamente
 * en su CSpace.
 *
 * El opcode de la operación va en sot_MessageInfo_get_label.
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
    /* New in v3: cap_ext */
    STO_OP_WRAP     = 6,
    STO_OP_UNWRAP   = 7,
    STO_OP_INVOKE   = 8,
    /* New in v4: plano de DATOS.  READ y STAGE (1..3) siguen siendo el rastreo de conjuntos de lectura/escritura de siempre;
     * estos cuatro llevan CONTENIDO, versiones y deshacer.  Un cliente que no los usa ve exactamente el comportamiento de v3. */
    STO_OP_PUT      = 9,    /* deja en etapa el contenido de un objeto (la escritura es privada de la tx hasta COMMIT) */
    STO_OP_GET      = 10,   /* lee un objeto (el de la propia tx si lo escribio, si no el confirmado) y lo anota en el read set */
    STO_OP_UNDO     = 11,   /* deshace una tx YA confirmada: restaura sus imagenes anteriores, si nadie escribio despues */
    STO_OP_HIST     = 12,   /* historial de txs confirmadas con contenido (solo lectura) */
    STO_OP_HIST_OBJ = 13,   /* los objetos de una de ellas, con imagen anterior y posterior (solo lectura) */
    /* Benchmark ping · the micro_baseline harness sends this to measure pure
     * sot_Call→reply IPC roundtrip cost.  The server replies STO_OK
     * immediately and SILENTLY (no per-call print → no serial flood, and the
     * timed path is pure IPC, not IPC+printf).  Value matches the harness's
     * literal BASELINE_INVALID_OP (0xFFFF). */
    STO_OP_BENCH_PING = 0xFFFF,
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
 *   wrap
 *     in:  [tx_id, obj_id, mode]
 *     out: [status, wrapped_cap_id]
 *     extra cap out: the freshly minted derived cap (returned via reply
 *     cap slot in v1.1; for v1 only the wrapped_cap_id token is returned)
 *
 *   unwrap
 *     in:  [wrapped_cap_id]
 *     out: [status]
 *     precondition: cap_tx must be COMMITTED
 *
 *   invoke
 *     in:  [wrapped_cap_id, op_payload]
 *     out: [status, result]
 *     server checks Invocable(cap) predicate from TLA+ spec.
 *
 *   put (v4)
 *     in:  [tx_id, obj_id, n, w0..w(n-1)]        n = 1..STO_OBJ_WORDS
 *     out: [status]
 *
 *   get (v4)
 *     in:  [tx_id, obj_id]
 *     out: [status, exists, version, n, w0..w3]  version = la CONFIRMADA (0 si no existe); si la tx escribio el objeto,
 *                                                 devuelve LO SUYO (read-your-writes) y `version` sigue siendo la confirmada
 *
 *   commit (v4: ademas instala el contenido en etapa, todo o nada)
 *     in:  [tx_id]
 *     out: [status, commit_seq]                  commit_seq = 0 si la tx no llevaba contenido
 *
 *   undo (v4)
 *     in:  [target_tx_id]                        solo el dueno (badge) de esa tx puede deshacerla
 *     out: [status, new_seq]
 *
 *   hist (v4)
 *     in:  [cursor]
 *     out: [status, total, cursor, n, rows...]   fila = [tx_id, seq, owner_badge, flags, link, nobj]
 *                                                 flags: bit0 deshecha, bit1 ella misma es un deshacer; link = la tx
 *                                                 deshecha (si es un deshacer) o el deshacer que la deshizo (si esta deshecha)
 *   hist_obj (v4)
 *     in:  [tx_id, idx]
 *     out: [status, obj_id, had_before, bn, bw0..bw3, has_after, an, aw0..aw3]
 *
 * Invariantes que el server debe mantener (matchean docs/architecture/02):
 *   I1. OnlyOwnerMutates: el badge del endpoint identifica al owner.
 *       Un client con badge B solo puede operar sobre tx que él creó.
 *   I2. CommittedIsTerminal: tx en estado COMMITTED no transita.
 *   I3. NoLostUpdate: commit valida read set contra el commit log.
 *   I4. (v4) AtomicInstall: COMMIT instala TODO el contenido en etapa o nada.
 *   I5. (v4) UndoRestores / UndoCAS: UNDO restaura exactamente las imagenes anteriores de esa tx, y solo si ningun objeto
 *       cambio desde que ella lo escribio (compara la version): si cambio, STO_UNDO_CONFLICT y no se toca nada.
 *   Modelo formal del plano de datos: formal/tla/STOData.tla.
 */

#endif /* SOTOS_STO_PROTOCOL_H */

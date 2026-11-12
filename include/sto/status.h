/*
 * sotOs · STO status codes
 *
 * Compartido entre server y clients vía el header.
 */

#ifndef SOTOS_STO_STATUS_H
#define SOTOS_STO_STATUS_H

enum sto_status {
    STO_OK            = 0,
    STO_ABORTED       = 1,  /* explicit rollback or validation failure */
    STO_CONFLICT      = 2,  /* OCC validation failed */
    STO_INVALID_TX    = 3,  /* tx_id unknown or not owned by caller */
    STO_INVALID_STATE = 4,  /* op invalid for current tx state */
    STO_QUOTA         = 5,  /* server resource exhaustion */
    STO_PROTOCOL      = 6,  /* malformed message */
    /* v4 */
    STO_NOT_UNDOABLE  = 7,  /* UNDO: la tx no esta en el historial, ya se deshizo, o ella misma es un deshacer */
    STO_UNDO_CONFLICT = 8,  /* UNDO: alguien escribio el objeto DESPUES de esa tx; restaurar pisaria su escritura */
};

#endif /* SOTOS_STO_STATUS_H */

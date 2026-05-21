/*
 * sotOs · STO transaction registry · v2
 *
 * Backing store del STO server. Sin malloc · arrays de tamaño fijo.
 * Mapeo directo a la spec formal en formal/tla/STO.tla.
 *
 *   txs[t]        ↔ active[i].phase   (where active[i].tx_id == t)
 *   owners[t]     ↔ active[i].owner_badge
 *   reads[t]      ↔ active[i].read_set
 *   writes[t]     ↔ active[i].write_set
 *   commit_log    ↔ commit_log[]
 *
 * Invariantes que el código debe mantener:
 *   I1. OnlyOwnerMutates: toda operación valida owner_badge == caller_badge.
 *   I2. NoLostUpdate: sto_registry_can_commit chequea contra commit_log.
 *   I3. Bounded: si excedemos STO_MAX_TX o STO_MAX_OBJ_PER_TX o
 *               STO_MAX_COMMIT_LOG, retornamos STO_QUOTA.
 */

#ifndef SOTOS_STO_REGISTRY_H
#define SOTOS_STO_REGISTRY_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sto/limits.h>
#include <sto/status.h>

typedef enum {
    STO_PHASE_FREE      = 0,   /* slot is unused */
    STO_PHASE_ACTIVE    = 1,
    STO_PHASE_COMMITTED = 2,
    STO_PHASE_ABORTED   = 3,
} sto_phase_t;

typedef struct {
    uint64_t obj_ids[STO_MAX_OBJ_PER_TX];
    size_t   count;
} sto_obj_set_t;

typedef struct {
    uint64_t       tx_id;
    uint64_t       owner_badge;
    sto_phase_t    phase;
    sto_obj_set_t  read_set;
    sto_obj_set_t  write_set;
} sto_transaction_t;

typedef struct {
    uint64_t       tx_id;
    sto_obj_set_t  write_set;
} sto_commit_entry_t;

typedef struct sto_registry {
    sto_transaction_t   active[STO_MAX_TX];
    size_t              active_count;

    sto_commit_entry_t  commit_log[STO_MAX_COMMIT_LOG];
    size_t              commit_log_count;

    uint64_t            next_tx_id;
} sto_registry_t;

/* Initialize a registry in place. Caller provides storage. */
void sto_registry_init(sto_registry_t *r);

/* Begin a new transaction owned by owner_badge.
 * Returns pointer to slot on success, NULL if STO_MAX_TX reached. */
sto_transaction_t *sto_registry_begin(sto_registry_t *r, uint64_t owner_badge);

/* Find an ACTIVE transaction by tx_id AND owner_badge match.
 * Returns NULL if no match (whether absent or owned by someone else).
 * Defense in depth: the seL4 badge unforgeability is the primary check;
 * this lookup is the secondary check inside our trust boundary. */
sto_transaction_t *sto_registry_find(sto_registry_t *r,
                                      uint64_t tx_id,
                                      uint64_t owner_badge);

/* Append obj_id to tx's read set. Returns STO_QUOTA if set is full. */
int sto_registry_add_read(sto_registry_t *r,
                          sto_transaction_t *tx,
                          uint64_t obj_id);

/* Same for write set. */
int sto_registry_add_write(sto_registry_t *r,
                           sto_transaction_t *tx,
                           uint64_t obj_id);

/* OCC validation. Matches TLA+ CanCommit predicate exactly. */
bool sto_registry_can_commit(const sto_registry_t *r,
                              const sto_transaction_t *tx);

/* Commit (precondition: can_commit). Snapshots write_set into commit_log,
 * marks tx COMMITTED, frees the active slot semantically (FREE phase).
 * Returns STO_QUOTA if commit_log is full. */
int sto_registry_commit(sto_registry_t *r, sto_transaction_t *tx);

/* Abort. Marks the tx ABORTED and frees the active slot. */
void sto_registry_abort(sto_registry_t *r, sto_transaction_t *tx);

#endif /* SOTOS_STO_REGISTRY_H */

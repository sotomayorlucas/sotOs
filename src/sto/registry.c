#include "registry.h"
#include <string.h>

static bool obj_set_contains(const sto_obj_set_t *s, uint64_t obj_id)
{
    for (size_t i = 0; i < s->count; ++i) {
        if (s->obj_ids[i] == obj_id) return true;
    }
    return false;
}

static bool obj_sets_intersect(const sto_obj_set_t *a, const sto_obj_set_t *b)
{
    /* O(|a| * |b|); fine for small bounded sets. */
    for (size_t i = 0; i < a->count; ++i) {
        if (obj_set_contains(b, a->obj_ids[i])) return true;
    }
    return false;
}

static int obj_set_add(sto_obj_set_t *s, uint64_t obj_id)
{
    if (obj_set_contains(s, obj_id)) return STO_OK;  /* idempotent */
    if (s->count >= STO_MAX_OBJ_PER_TX) return STO_QUOTA;
    s->obj_ids[s->count++] = obj_id;
    return STO_OK;
}

void sto_registry_init(sto_registry_t *r)
{
    memset(r, 0, sizeof(*r));
    r->next_tx_id = 1;
    for (size_t i = 0; i < STO_MAX_TX; ++i) {
        r->active[i].phase = STO_PHASE_FREE;
    }
}

sto_transaction_t *sto_registry_begin(sto_registry_t *r, uint64_t owner_badge)
{
    for (size_t i = 0; i < STO_MAX_TX; ++i) {
        if (r->active[i].phase == STO_PHASE_FREE) {
            sto_transaction_t *tx = &r->active[i];
            memset(tx, 0, sizeof(*tx));
            tx->tx_id       = r->next_tx_id++;
            tx->owner_badge = owner_badge;
            tx->phase       = STO_PHASE_ACTIVE;
            if (i >= r->active_count) r->active_count = i + 1;
            return tx;
        }
    }
    return NULL;  /* STO_QUOTA semantics enforced by caller */
}

sto_transaction_t *sto_registry_find(sto_registry_t *r,
                                      uint64_t tx_id,
                                      uint64_t owner_badge)
{
    for (size_t i = 0; i < r->active_count; ++i) {
        sto_transaction_t *tx = &r->active[i];
        if (tx->phase == STO_PHASE_ACTIVE
            && tx->tx_id == tx_id
            && tx->owner_badge == owner_badge) {
            return tx;
        }
    }
    return NULL;
}

int sto_registry_add_read(sto_registry_t *r,
                          sto_transaction_t *tx,
                          uint64_t obj_id)
{
    (void)r;
    return obj_set_add(&tx->read_set, obj_id);
}

int sto_registry_add_write(sto_registry_t *r,
                           sto_transaction_t *tx,
                           uint64_t obj_id)
{
    (void)r;
    return obj_set_add(&tx->write_set, obj_id);
}

bool sto_registry_can_commit(const sto_registry_t *r,
                              const sto_transaction_t *tx)
{
    /* TLA+ CanCommit: ∀ ws ∈ CommittedAfter(t) : reads[t] ∩ ws = {} */
    for (size_t i = 0; i < r->commit_log_count; ++i) {
        if (obj_sets_intersect(&tx->read_set, &r->commit_log[i].write_set))
            return false;
    }
    return true;
}

int sto_registry_commit(sto_registry_t *r, sto_transaction_t *tx)
{
    if (r->commit_log_count >= STO_MAX_COMMIT_LOG) return STO_QUOTA;

    sto_commit_entry_t *entry = &r->commit_log[r->commit_log_count++];
    entry->tx_id     = tx->tx_id;
    entry->write_set = tx->write_set;  /* struct copy */

    tx->phase = STO_PHASE_COMMITTED;
    /* Mark slot reusable (FREE) after recording terminal state. */
    tx->phase = STO_PHASE_FREE;
    return STO_OK;
}

void sto_registry_abort(sto_registry_t *r, sto_transaction_t *tx)
{
    (void)r;
    tx->phase = STO_PHASE_FREE;
}

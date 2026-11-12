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
    for (size_t i = 0; i < a->count; ++i) {
        if (obj_set_contains(b, a->obj_ids[i])) return true;
    }
    return false;
}

static int obj_set_add(sto_obj_set_t *s, uint64_t obj_id)
{
    if (obj_set_contains(s, obj_id)) return STO_OK;
    if (s->count >= STO_MAX_OBJ_PER_TX) return STO_QUOTA;
    s->obj_ids[s->count++] = obj_id;
    return STO_OK;
}

void sto_registry_init(sto_registry_t *r)
{
    memset(r, 0, sizeof(*r));
    r->next_tx_id      = 1;
    r->next_wrapped_id = 1;
    for (size_t i = 0; i < STO_MAX_TX; ++i) {
        r->active[i].phase = STO_PHASE_FREE;
    }
    /* wrapped_pool[*].id == 0 means FREE; memset above already does that. */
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
    return NULL;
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
    for (size_t i = 0; i < r->commit_log_count; ++i) {
        if (obj_sets_intersect(&tx->read_set, &r->commit_log[i].write_set))
            return false;
    }
    return true;
}

/* Registry GC · reclaim bounded resources without weakening OCC.
 * Recomputes active_count to the non-FREE high-water (keeps find() scans
 * tight) and, when NO transaction is still ACTIVE, clears the commit_log:
 * its only consumer is sto_registry_can_commit for ACTIVE txs (I2), so with
 * none active no pending validation can need those records.  This bounds the
 * commit_log for sequential single-client workloads (the throughput bench and
 * orch's own sotfs commits), which otherwise hit STO_MAX_COMMIT_LOG. */
static void sto_registry_gc(sto_registry_t *r)
{
    size_t live_active = 0, high = 0;
    for (size_t i = 0; i < STO_MAX_TX; ++i) {
        if (r->active[i].phase == STO_PHASE_ACTIVE)  live_active++;
        if (r->active[i].phase != STO_PHASE_FREE)    high = i + 1;
    }
    r->active_count = high;
    if (live_active == 0) r->commit_log_count = 0;
}

static sto_obj_t *find_obj(sto_registry_t *r, uint64_t obj_id)
{
    for (size_t i = 0; i < STO_MAX_OBJECTS; ++i)
        if (r->objects[i].live && r->objects[i].obj_id == obj_id) return &r->objects[i];
    return NULL;
}

static sto_obj_t *alloc_obj(sto_registry_t *r, uint64_t obj_id)
{
    for (size_t i = 0; i < STO_MAX_OBJECTS; ++i) {
        if (!r->objects[i].live) {
            memset(&r->objects[i], 0, sizeof r->objects[i]);
            r->objects[i].obj_id = obj_id;
            r->objects[i].live   = true;
            return &r->objects[i];
        }
    }
    return NULL;
}

static size_t live_objects(const sto_registry_t *r)
{
    size_t n = 0;
    for (size_t i = 0; i < STO_MAX_OBJECTS; ++i) n += r->objects[i].live ? 1u : 0u;
    return n;
}

/* El anillo del historial: se reserva la proxima entrada, olvidando la mas vieja si esta llena. */
static sto_hist_t *hist_alloc(sto_registry_t *r)
{
    sto_hist_t *h = &r->history[r->hist_next];
    memset(h, 0, sizeof *h);
    r->hist_next = (r->hist_next + 1) % STO_MAX_HISTORY;
    if (r->hist_count < STO_MAX_HISTORY) r->hist_count++;
    return h;
}

int sto_registry_commit(sto_registry_t *r, sto_transaction_t *tx)
{
    return sto_registry_commit_ex(r, tx, NULL);
}

int sto_registry_commit_checked(sto_registry_t *r, sto_transaction_t *tx, uint64_t *out_seq)
{
    if (out_seq) *out_seq = 0;
    if (!sto_registry_can_commit(r, tx)) {
        sto_registry_abort(r, tx);
        return STO_CONFLICT;
    }
    return sto_registry_commit_ex(r, tx, out_seq);
}

int sto_registry_commit_ex(sto_registry_t *r, sto_transaction_t *tx, uint64_t *out_seq)
{
    if (out_seq) *out_seq = 0;
    if (r->commit_log_count >= STO_MAX_COMMIT_LOG) return STO_QUOTA;

    /* Todo o nada: se comprueba ANTES de tocar nada que el almacen tenga lugar para los objetos NUEVOS. */
    {
        size_t creates = 0;
        for (size_t i = 0; i < tx->staged_count; ++i)
            if (!find_obj(r, tx->staged[i].obj_id)) creates++;
#ifndef MUT_NO_QUOTA_PRECHECK
        if (creates && live_objects(r) + creates > STO_MAX_OBJECTS) return STO_QUOTA;
#else
        (void)creates; (void)live_objects;
#endif
    }

    sto_commit_entry_t *entry = &r->commit_log[r->commit_log_count++];
    entry->tx_id     = tx->tx_id;
    entry->write_set = tx->write_set;

    /* Instalacion del contenido en etapa: la tx deja la imagen ANTERIOR (para poder deshacerla) y la POSTERIOR en el historial. */
    if (tx->staged_count) {
        const uint64_t seq = ++r->commit_seq;
        sto_hist_t *h = hist_alloc(r);
        h->tx_id = tx->tx_id;
        h->seq = seq;
        h->owner_badge = tx->owner_badge;
        h->nobj = tx->staged_count;
        for (size_t i = 0; i < tx->staged_count; ++i) {
            const sto_staged_t *st = &tx->staged[i];
            sto_obj_t *o = find_obj(r, st->obj_id);
            sto_hist_obj_t *ho = &h->objs[i];
            ho->obj_id = st->obj_id;
#ifndef MUT_NO_BEFORE_IMAGE
            if (o) { ho->had_before = true; ho->bver = o->version; ho->bn = o->n; memcpy(ho->bw, o->w, sizeof ho->bw); }
#else
            if (o) { /* MUTANTE: no se guarda la imagen anterior */ }
#endif
            else   { o = alloc_obj(r, st->obj_id); }       /* no puede fallar: la comprobacion de arriba lo garantiza */
#ifdef MUT_NO_QUOTA_PRECHECK
            if (!o) continue;                                /* MUTANTE: sin la comprobacion previa, instala a medias y en silencio */
#endif
            o->version = seq;
            o->n = st->n;
            memcpy(o->w, st->w, sizeof o->w);
            ho->has_after = true; ho->an = st->n; memcpy(ho->aw, st->w, sizeof ho->aw);
        }
        if (out_seq) *out_seq = seq;
    }

    /* Sweep ACTIVE_OK caps only · COMMIT_ONLY caps become invocable
     * exactly here and must remain LIVE. A naive
     *     sto_registry_sweep_wrapped(r, tx);
     * would have revoked COMMIT_ONLY caps at the same moment they
     * became visible, violating CommitOnlyVisibility from the TLA+
     * spec (the model checker catches that). */
    sto_registry_sweep_wrapped_by_mode(r, tx, STO_CAP_ACTIVE_OK);

    /* Slot reclamation: free this tx's active slot UNLESS a COMMIT_ONLY
     * wrapped cap still depends on its COMMITTED phase for invocability
     * (I5 CommitOnlyVisibility · sto_registry_wrapped_invocable reads the
     * parent tx's phase).  The conflict record lives in the SEPARATE
     * commit_log, so freeing the active slot preserves NoLostUpdate (I2).
     * The common begin/read/stage/commit tx (no wrapped caps · the
     * throughput bench, orch's sotfs commits) is reclaimed immediately —
     * fixing the STO_MAX_TX leak that the old "keep COMMITTED forever"
     * TODO left behind. */
    bool has_live_commit_only = false;
    for (size_t i = 0; i < tx->wrapped_count; ++i) {
        sto_wrapped_cap_t *wc = sto_registry_wrapped_find(r, tx->wrapped_caps[i]);
        if (wc && wc->mode == STO_CAP_COMMIT_ONLY) { has_live_commit_only = true; break; }
    }
    tx->phase = has_live_commit_only ? STO_PHASE_COMMITTED : STO_PHASE_FREE;

    sto_registry_gc(r);
    return STO_OK;
}

void sto_registry_abort(sto_registry_t *r, sto_transaction_t *tx)
{
    /* On abort/rollback, revoke ALL wrapped caps regardless of mode.
     * Enforces NoEffectsFromAborted: once aborted, no further invocation
     * of any cap derived from this tx will succeed (the wrapped slot is
     * freed below · sto_registry_wrapped_find returns NULL). */
    sto_registry_sweep_wrapped(r, tx);
    tx->phase = STO_PHASE_FREE;
    sto_registry_gc(r);
}

/* === cap_ext === */

sto_wrapped_id_t sto_registry_wrap(sto_registry_t *r,
                                    sto_transaction_t *tx,
                                    uint64_t obj_id,
                                    enum sto_cap_mode mode)
{
    if (tx->wrapped_count >= STO_MAX_WRAPPED_PER_TX) return 0;

    for (size_t i = 0; i < STO_MAX_WRAPPED_CAPS; ++i) {
        if (r->wrapped_pool[i].id == 0) {
            sto_wrapped_id_t new_id = r->next_wrapped_id++;
            r->wrapped_pool[i] = (sto_wrapped_cap_t){
                .id      = new_id,
                .obj_id  = obj_id,
                .tx_id   = tx->tx_id,
                .mode    = mode,
                .revoked = false,
            };
            tx->wrapped_caps[tx->wrapped_count++] = new_id;
            return new_id;
        }
    }
    return 0;  /* pool exhausted */
}

sto_wrapped_cap_t *sto_registry_wrapped_find(sto_registry_t *r,
                                              sto_wrapped_id_t id)
{
    if (id == 0) return NULL;
    for (size_t i = 0; i < STO_MAX_WRAPPED_CAPS; ++i) {
        if (r->wrapped_pool[i].id == id) {
            return r->wrapped_pool[i].revoked ? NULL : &r->wrapped_pool[i];
        }
    }
    return NULL;
}

static const sto_transaction_t *find_tx_by_id(const sto_registry_t *r,
                                               uint64_t tx_id)
{
    for (size_t i = 0; i < r->active_count; ++i) {
        if (r->active[i].tx_id == tx_id) return &r->active[i];
    }
    return NULL;
}

bool sto_registry_wrapped_invocable(const sto_registry_t *r,
                                     const sto_wrapped_cap_t *wc)
{
    if (!wc || wc->revoked) return false;

    const sto_transaction_t *parent = find_tx_by_id(r, wc->tx_id);
    if (!parent) return false;

    if (wc->mode == STO_CAP_ACTIVE_OK)
        return parent->phase == STO_PHASE_ACTIVE
            || parent->phase == STO_PHASE_COMMITTED;
    /* COMMIT_ONLY */
    return parent->phase == STO_PHASE_COMMITTED;
}

void sto_registry_sweep_wrapped(sto_registry_t *r, sto_transaction_t *tx)
{
    for (size_t i = 0; i < tx->wrapped_count; ++i) {
        sto_wrapped_id_t target = tx->wrapped_caps[i];
        for (size_t j = 0; j < STO_MAX_WRAPPED_CAPS; ++j) {
            if (r->wrapped_pool[j].id == target) {
                /* Revoke AND reclaim the pool slot.  Externally equivalent to
                 * leaving it revoked (wrapped_find returns NULL → invocable
                 * false · I4 NoEffectsFromAborted holds) but frees the slot for
                 * reuse — fixing the STO_MAX_WRAPPED_CAPS leak that made the
                 * sweep_cost bench exhaust the pool.  Monotonic next_wrapped_id
                 * means a freed slot is reused only with a fresh id, so a stale
                 * id never collides. */
                r->wrapped_pool[j].revoked = true;
                r->wrapped_pool[j].id      = 0;   /* reclaim */
            }
        }
    }
    /* TODO(lucas): real implementation also calls sot_CNode_Revoke on
     * the kernel cap that backs each wrapped slot. For v1 model the
     * software revoke is sufficient to validate the spec. */
}

void sto_registry_sweep_wrapped_by_mode(sto_registry_t *r,
                                         sto_transaction_t *tx,
                                         enum sto_cap_mode mode)
{
    for (size_t i = 0; i < tx->wrapped_count; ++i) {
        sto_wrapped_id_t target = tx->wrapped_caps[i];
        for (size_t j = 0; j < STO_MAX_WRAPPED_CAPS; ++j) {
            if (r->wrapped_pool[j].id == target
                && r->wrapped_pool[j].mode == mode) {
                r->wrapped_pool[j].revoked = true;
                r->wrapped_pool[j].id      = 0;   /* reclaim (see sweep_wrapped) */
            }
        }
    }
}

/* === v4 · plano de datos === */

int sto_registry_put(sto_registry_t *r, sto_transaction_t *tx, uint64_t obj_id, unsigned n, const uint64_t *w)
{
    (void)r;
    if (n < 1 || n > STO_OBJ_WORDS || !w) return STO_PROTOCOL;
    sto_staged_t *slot = NULL;
    for (size_t i = 0; i < tx->staged_count; ++i)
        if (tx->staged[i].obj_id == obj_id) { slot = &tx->staged[i]; break; }
    if (!slot) {
        if (tx->staged_count >= STO_MAX_VAL_PER_TX) return STO_QUOTA;
        int rc = obj_set_add(&tx->write_set, obj_id);       /* el objeto entra al write set (lo ve la validacion OCC de los demas) */
        if (rc != STO_OK) return rc;
        slot = &tx->staged[tx->staged_count++];
        slot->obj_id = obj_id;
    }
    slot->n = (uint8_t)n;
    memset(slot->w, 0, sizeof slot->w);
    for (unsigned i = 0; i < n; ++i) slot->w[i] = w[i];
    return STO_OK;
}

int sto_registry_get(sto_registry_t *r, sto_transaction_t *tx, uint64_t obj_id, sto_obj_view_t *out)
{
    int rc = obj_set_add(&tx->read_set, obj_id);
    if (rc != STO_OK) return rc;
    memset(out, 0, sizeof *out);
    const sto_obj_t *o = find_obj(r, obj_id);
    if (o) out->version = o->version;
#ifndef MUT_RYW_OFF
    for (size_t i = 0; i < tx->staged_count; ++i) {
        if (tx->staged[i].obj_id == obj_id) {              /* read-your-writes */
            out->exists = true;
            out->n = tx->staged[i].n;
            memcpy(out->w, tx->staged[i].w, sizeof out->w);
            return STO_OK;
        }
    }
#endif
    if (o) { out->exists = true; out->n = o->n; memcpy(out->w, o->w, sizeof out->w); }
    return STO_OK;
}

const sto_obj_t *sto_registry_obj(const sto_registry_t *r, uint64_t obj_id)
{
    for (size_t i = 0; i < STO_MAX_OBJECTS; ++i)
        if (r->objects[i].live && r->objects[i].obj_id == obj_id) return &r->objects[i];
    return NULL;
}

const sto_hist_t *sto_registry_hist_nth(const sto_registry_t *r, size_t k)
{
    if (k >= r->hist_count) return NULL;
    return &r->history[(r->hist_next + STO_MAX_HISTORY - 1 - k) % STO_MAX_HISTORY];
}

const sto_hist_t *sto_registry_hist_find(const sto_registry_t *r, uint64_t tx_id)
{
    for (size_t k = 0; k < r->hist_count; ++k) {
        const sto_hist_t *h = sto_registry_hist_nth(r, k);
        if (h->tx_id == tx_id) return h;
    }
    return NULL;
}

int sto_registry_undo(sto_registry_t *r, uint64_t owner_badge, uint64_t target_tx, uint64_t *out_seq)
{
    if (out_seq) *out_seq = 0;
    const sto_hist_t *found = sto_registry_hist_find(r, target_tx);
    if (!found) return STO_NOT_UNDOABLE;                    /* nunca existio, o ya se olvido: no hay imagen anterior que restaurar */
#ifndef MUT_UNDO_NO_OWNER
    if (found->owner_badge != owner_badge) return STO_INVALID_TX;
#endif
#ifndef MUT_UNDO_REUSABLE
    if (found->undone || found->is_undo) return STO_NOT_UNDOABLE;
#else
    if (found->is_undo) return STO_NOT_UNDOABLE;
#endif

    /* Comparar-y-cambiar: cada objeto tiene que seguir en la version que ESA tx le dejo.  Si no, restaurar pisaria una escritura posterior. */
#ifdef MUT_UNDO_NO_CAS
    if (0)
#endif
    for (size_t i = 0; i < found->nobj; ++i) {
#ifdef MUT_UNDO_PARTIAL_CAS
        if (i > 0) break;                                   /* MUTANTE: solo comprueba el primer objeto */
#endif
        const sto_hist_obj_t *ho = &found->objs[i];
        const sto_obj_t *cur = sto_registry_obj(r, ho->obj_id);
        if (ho->has_after) {
            if (!cur || cur->version != found->seq) return STO_UNDO_CONFLICT;
        } else if (cur) {
            return STO_UNDO_CONFLICT;
        }
    }
    if (r->commit_log_count >= STO_MAX_COMMIT_LOG) return STO_QUOTA;

    const sto_hist_t target = *found;                       /* copia: reservar la entrada del deshacer puede olvidar a `found` */
    const uint64_t seq = ++r->commit_seq;
    sto_hist_t *u = hist_alloc(r);
    u->tx_id = r->next_tx_id++;
    u->seq = seq;
    u->owner_badge = owner_badge;
    u->is_undo = true;
    u->link = target.tx_id;
    u->nobj = target.nobj;

#ifndef MUT_UNDO_NO_LOG
    sto_commit_entry_t *entry = &r->commit_log[r->commit_log_count++];
    entry->tx_id = u->tx_id;
    entry->write_set.count = 0;
#endif

    for (size_t i = 0; i < target.nobj; ++i) {
        const sto_hist_obj_t *ho = &target.objs[i];
        sto_hist_obj_t *uo = &u->objs[i];
        uo->obj_id = ho->obj_id;
        /* lo que el deshacer ENCUENTRA es la imagen posterior de la tx, y lo que DEJA es su imagen anterior */
        uo->had_before = ho->has_after; uo->bver = target.seq; uo->bn = ho->an; memcpy(uo->bw, ho->aw, sizeof uo->bw);
        uo->has_after = ho->had_before; uo->an = ho->bn; memcpy(uo->aw, ho->bw, sizeof uo->aw);
        sto_obj_t *cur = find_obj(r, ho->obj_id);
        if (ho->had_before) {
            if (!cur) cur = alloc_obj(r, ho->obj_id);       /* solo si la tx habia BORRADO el objeto: no pasa con PUT, pero el invariante no depende de eso */
#ifndef MUT_UNDO_KEEP_VERSION
            if (cur) { cur->version = ho->bver; cur->n = ho->bn; memcpy(cur->w, ho->bw, sizeof cur->w); }
#else
            if (cur) { cur->version = seq; cur->n = ho->bn; memcpy(cur->w, ho->bw, sizeof cur->w); }   /* MUTANTE: la version no vuelve */
#endif
        } else if (cur) {
            cur->live = false;                              /* la tx lo habia creado: deshacerla es borrarlo */
        }
#ifndef MUT_UNDO_NO_LOG
        if (entry->write_set.count < STO_MAX_OBJ_PER_TX) entry->write_set.obj_ids[entry->write_set.count++] = ho->obj_id;
#endif
    }
    for (size_t k = 0; k < r->hist_count; ++k) {            /* marca a la deshecha, si todavia esta en el historial */
        sto_hist_t *t = &r->history[(r->hist_next + STO_MAX_HISTORY - 1 - k) % STO_MAX_HISTORY];
#ifndef MUT_UNDO_REUSABLE
        if (t->tx_id == target.tx_id) { t->undone = true; t->link = u->tx_id; break; }
#else
        (void)t;
#endif
    }
    if (out_seq) *out_seq = seq;
    sto_registry_gc(r);
    return STO_OK;
}

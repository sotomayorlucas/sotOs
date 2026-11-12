/*
 * sotOs · STO transaction registry · v3
 *
 * Backing store del STO server. Sin malloc · arrays de tamaño fijo.
 * Mapeo directo a la spec formal en formal/tla/STO.tla (v3 con cap_ext).
 *
 *   txs[t]        ↔ active[i].phase   (where active[i].tx_id == t)
 *   owners[t]     ↔ active[i].owner_badge
 *   reads[t]      ↔ active[i].read_set
 *   writes[t]     ↔ active[i].write_set
 *   commit_log    ↔ commit_log[]
 *   caps[k]       ↔ wrapped_pool[i] (where wrapped_pool[i].id == k)
 *   cap_tx[k]     ↔ wrapped_pool[i].tx_id
 *   cap_mode[k]   ↔ wrapped_pool[i].mode
 *
 * Invariantes que el código debe mantener:
 *   I1. OnlyOwnerMutates: toda operación valida owner_badge == caller_badge.
 *   I2. NoLostUpdate: sto_registry_can_commit chequea contra commit_log.
 *   I3. Bounded: STO_MAX_TX, STO_MAX_OBJ_PER_TX, STO_MAX_COMMIT_LOG,
 *               STO_MAX_WRAPPED_CAPS, STO_MAX_WRAPPED_PER_TX.
 *   I4. NoEffectsFromAborted: sweep_wrapped flags caps revoked on abort
 *               so subsequent sto_registry_wrapped_invocable returns false.
 *   I5. CommitOnlyVisibility: commit sweeps only ACTIVE_OK caps, not
 *               COMMIT_ONLY (those become invocable AT commit, not before).
 */

#ifndef SOTOS_STO_REGISTRY_H
#define SOTOS_STO_REGISTRY_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sto/limits.h>
#include <sto/status.h>
#include <sto/cap_ext.h>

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

/* v4 · contenido en ETAPA: la escritura es privada de la tx hasta COMMIT (ni otra tx ni el almacen la ven antes). */
typedef struct {
    uint64_t obj_id;
    uint8_t  n;                          /* palabras de contenido: 1..STO_OBJ_WORDS */
    uint64_t w[STO_OBJ_WORDS];
} sto_staged_t;

typedef struct {
    uint64_t          tx_id;
    uint64_t          owner_badge;
    sto_phase_t       phase;
    sto_obj_set_t     read_set;
    sto_obj_set_t     write_set;
    /* New in v3: wrapped caps owned by this tx, tracked for O(1)-ish sweep. */
    sto_wrapped_id_t  wrapped_caps[STO_MAX_WRAPPED_PER_TX];
    size_t            wrapped_count;
    /* New in v4 */
    sto_staged_t      staged[STO_MAX_VAL_PER_TX];
    size_t            staged_count;
} sto_transaction_t;

/* v4 · el almacen: lo CONFIRMADO.  `version` es el commit_seq de la tx que lo escribio por ultima vez (0 = nunca). */
typedef struct {
    uint64_t obj_id;
    uint64_t version;
    bool     live;                       /* false = slot libre (o un objeto que un UNDO borro) */
    uint8_t  n;
    uint64_t w[STO_OBJ_WORDS];
} sto_obj_t;

/* Una vista de un objeto, para GET. */
typedef struct {
    bool     exists;
    uint64_t version;                    /* la CONFIRMADA (0 si no existe) */
    uint8_t  n;
    uint64_t w[STO_OBJ_WORDS];
} sto_obj_view_t;

/* v4 · el historial de lo confirmado con contenido: la imagen ANTERIOR y la POSTERIOR de cada objeto.  Es lo que hace
 * posible deshacer: sin imagen anterior no hay a que volver. */
typedef struct {
    uint64_t obj_id;
    bool     had_before;
    uint64_t bver;                       /* la version que tenia la imagen anterior: deshacer la RESTAURA, para que deshacer en orden funcione */
    uint8_t  bn;
    uint64_t bw[STO_OBJ_WORDS];
    bool     has_after;
    uint8_t  an;
    uint64_t aw[STO_OBJ_WORDS];
} sto_hist_obj_t;

typedef struct {
    uint64_t       tx_id;
    uint64_t       seq;                  /* commit_seq que esta tx dejo en cada objeto que escribio */
    uint64_t       owner_badge;
    bool           undone;               /* otra tx la deshizo */
    bool           is_undo;              /* ella misma es un deshacer */
    uint64_t       link;                 /* is_undo: la tx que deshizo · undone: el deshacer que la deshizo */
    size_t         nobj;
    sto_hist_obj_t objs[STO_MAX_VAL_PER_TX];
} sto_hist_t;

typedef struct {
    uint64_t       tx_id;
    sto_obj_set_t  write_set;
} sto_commit_entry_t;

/* New in v3: wrapped cap pool entry. */
typedef struct {
    sto_wrapped_id_t   id;          /* server-assigned, 0 == FREE slot */
    uint64_t           obj_id;
    uint64_t           tx_id;       /* parent transaction */
    enum sto_cap_mode  mode;
    bool               revoked;     /* sweep flag */
} sto_wrapped_cap_t;

typedef struct sto_registry {
    sto_transaction_t   active[STO_MAX_TX];
    size_t              active_count;

    sto_commit_entry_t  commit_log[STO_MAX_COMMIT_LOG];
    size_t              commit_log_count;

    uint64_t            next_tx_id;

    /* New in v3 */
    sto_wrapped_cap_t   wrapped_pool[STO_MAX_WRAPPED_CAPS];
    sto_wrapped_id_t    next_wrapped_id;  /* monotone, starts at 1 */

    /* New in v4: el plano de datos */
    sto_obj_t           objects[STO_MAX_OBJECTS];
    uint64_t            commit_seq;       /* monotono; 0 = todavia no se confirmo nada con contenido */
    sto_hist_t          history[STO_MAX_HISTORY];   /* anillo: se olvida la mas vieja al llenarse */
    size_t              hist_next;        /* donde va la proxima */
    size_t              hist_count;
} sto_registry_t;

/* === Existing API (v2) === */

void sto_registry_init(sto_registry_t *r);
sto_transaction_t *sto_registry_begin(sto_registry_t *r, uint64_t owner_badge);
sto_transaction_t *sto_registry_find(sto_registry_t *r,
                                      uint64_t tx_id,
                                      uint64_t owner_badge);
int  sto_registry_add_read (sto_registry_t *r, sto_transaction_t *tx, uint64_t obj_id);
int  sto_registry_add_write(sto_registry_t *r, sto_transaction_t *tx, uint64_t obj_id);
bool sto_registry_can_commit(const sto_registry_t *r, const sto_transaction_t *tx);
int  sto_registry_commit   (sto_registry_t *r, sto_transaction_t *tx);
void sto_registry_abort    (sto_registry_t *r, sto_transaction_t *tx);

/* === cap_ext API (v3) === */

/* Wrap an obj_id under a tx. Allocates a wrapped cap slot, returns its id.
 * Returns 0 (invalid id) on STO_QUOTA. */
sto_wrapped_id_t sto_registry_wrap(sto_registry_t *r,
                                    sto_transaction_t *tx,
                                    uint64_t obj_id,
                                    enum sto_cap_mode mode);

/* Look up a wrapped cap by id. Returns NULL if not found or revoked. */
sto_wrapped_cap_t *sto_registry_wrapped_find(sto_registry_t *r,
                                              sto_wrapped_id_t id);

/* Check Invocable(k) from TLA+: cap is LIVE and tx state matches mode. */
bool sto_registry_wrapped_invocable(const sto_registry_t *r,
                                     const sto_wrapped_cap_t *wc);

/* Sweep: mark all wrapped caps of tx as revoked. Used on abort/rollback.
 * Idempotent. */
void sto_registry_sweep_wrapped(sto_registry_t *r, sto_transaction_t *tx);

/* Sweep only wrapped caps of `tx` matching `mode`. Used on commit to
 * revoke ACTIVE_OK caps while leaving COMMIT_ONLY caps LIVE (which is
 * exactly when those become invocable). This is the CommitOnlyVisibility
 * preservation in the implementation: a naive sweep_wrapped(r, tx) in
 * commit would have invalidated COMMIT_ONLY caps before they were
 * useful — the TLA+ spec catches that bug when ran against the model. */
void sto_registry_sweep_wrapped_by_mode(sto_registry_t *r,
                                         sto_transaction_t *tx,
                                         enum sto_cap_mode mode);

/* === v4 · plano de datos ===
 *
 * Es ADITIVO: READ/STAGE de v3 (rastreo de conjuntos, sin contenido) y la validacion OCC contra el commit_log no cambian.
 * Una tx que solo usa v3 no deja nada en el almacen ni en el historial. */

/* Deja en etapa `n` palabras (1..STO_OBJ_WORDS) para `obj_id`; escribir dos veces el mismo objeto reemplaza lo anterior.
 * STO_QUOTA si la tx ya tiene STO_MAX_VAL_PER_TX objetos con contenido (o 32 en su write set), STO_PROTOCOL si n es invalido. */
int  sto_registry_put(sto_registry_t *r, sto_transaction_t *tx, uint64_t obj_id, unsigned n, const uint64_t *w);

/* Lee `obj_id` y lo anota en el read set.  Si la tx lo escribio, devuelve LO SUYO (read-your-writes); `version` es siempre la confirmada. */
int  sto_registry_get(sto_registry_t *r, sto_transaction_t *tx, uint64_t obj_id, sto_obj_view_t *out);

/* Como sto_registry_commit, pero devuelve el commit_seq (0 si la tx no llevaba contenido).  Instala TODO el contenido en etapa o nada:
 * si el almacen no tiene lugar para los objetos nuevos devuelve STO_QUOTA sin tocar nada. */
int  sto_registry_commit_ex(sto_registry_t *r, sto_transaction_t *tx, uint64_t *out_seq);

/* El camino que sigue un COMMIT del servidor, en una sola funcion para que las pruebas ejerciten lo mismo: valida contra el commit_log
 * (si falla, ABORTA la tx y devuelve STO_CONFLICT) y, si pasa, instala (sto_registry_commit_ex). */
int  sto_registry_commit_checked(sto_registry_t *r, sto_transaction_t *tx, uint64_t *out_seq);

/* Deshace una tx YA confirmada (compensacion): restaura la imagen anterior de cada objeto que escribio.  Exige que sea del mismo dueno
 * (STO_INVALID_TX si no), que este en el historial y no haya sido deshecha ni sea ella un deshacer (STO_NOT_UNDOABLE), y que NINGUN objeto
 * haya cambiado desde entonces (compara la version; si cambio, STO_UNDO_CONFLICT y no se toca nada).  Restaura TAMBIEN la version anterior: tras deshacer la tx 2, la 1 vuelve a ser
 * deshacible.  El deshacer es a su vez una tx
 * confirmada: entra al commit_log (una tx activa que leyo esos objetos conflictua) y al historial. */
int  sto_registry_undo(sto_registry_t *r, uint64_t owner_badge, uint64_t target_tx, uint64_t *out_seq);

/* Historial, de la mas nueva (k = 0) a la mas vieja.  NULL fuera de rango. */
const sto_hist_t *sto_registry_hist_nth(const sto_registry_t *r, size_t k);
const sto_hist_t *sto_registry_hist_find(const sto_registry_t *r, uint64_t tx_id);

/* El objeto confirmado, o NULL si no existe. */
const sto_obj_t *sto_registry_obj(const sto_registry_t *r, uint64_t obj_id);

#endif /* SOTOS_STO_REGISTRY_H */

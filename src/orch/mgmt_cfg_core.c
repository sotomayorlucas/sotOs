/*
 * mgmt_cfg_core.c -- ver mgmt_cfg_core.h.  C puro; se prueba en el host contra el registro STO real (src/test/mgmt_cfg_unit).
 *
 * Los MUTANTES (-DMUT_*) reintroducen un defecto cada uno; la prueba tiene que fallar con todos.
 */
#include <string.h>
#include <mgmt/mgmt.h>
#include <sto/status.h>
#include "mgmt_cfg_core.h"

void cfg_init(cfg_t *c, const cfg_backend_t *be, const cfg_sto_t *sto, cfg_journal_fn journal, void *journal_ctx)
{
	memset(c, 0, sizeof *c);
	c->be = *be;
	c->sto = *sto;
	c->journal = journal;
	c->journal_ctx = journal_ctx;
	c->pending = -1;
	c->next_id = 1;
}

/* ── el anillo del ledger ─────────────────────────────────────────────────────────────────────────────────────── */

static unsigned slot_of(const cfg_t *c, unsigned k) { return (c->head + CFG_LEDGER - 1u - k) % CFG_LEDGER; }

const cfg_txn_t *cfg_nth(const cfg_t *c, unsigned k)
{
	return k < c->count ? &c->ledger[slot_of(c, k)] : NULL;
}

static cfg_txn_t *find_mut(cfg_t *c, uint64_t id)
{
	for (unsigned k = 0; k < c->count; ++k) {
		cfg_txn_t *t = &c->ledger[slot_of(c, k)];
		if (t->id == id) return t;
	}
	return NULL;
}

const cfg_txn_t *cfg_find(const cfg_t *c, uint64_t id)
{
	return find_mut((cfg_t *)c, id);
}

static int push(cfg_t *c, const cfg_txn_t *t)
{
	const unsigned slot = c->head;
	c->ledger[slot] = *t;
	c->head = (c->head + 1u) % CFG_LEDGER;
	if (c->count < CFG_LEDGER) c->count++;
	return (int)slot;
}

/* ── restaurar lo vivo ────────────────────────────────────────────────────────────────────────────────────────── */

/* Devuelve a su valor anterior los items [0, upto) de `t`, de atras para adelante, pero SOLO los que siguen valiendo lo que esta txn dejo: si otro
 * (el motor de anomalias que sube un nivel, un `sotctl persona set` del operador) lo cambio mientras tanto, pisarlo seria deshacer ESE cambio.
 * Devuelve el bitmask de los que no se restauraron. */
static uint32_t restore_live(cfg_t *c, cfg_txn_t *t, unsigned upto)
{
	uint32_t skipped = 0;
	for (unsigned i = upto; i-- > 0; ) {
		uint64_t v = 0;
		const int r = c->be.read(c->be.ctx, t->item[i].param, t->item[i].key, &v);
#ifndef MUT_RESTORE_NO_CAS
		if (r < 0 || v != t->item[i].new_v) { skipped |= 1u << i; continue; }
#else
		(void)r; (void)v;
#endif
		if (c->be.apply(c->be.ctx, t->item[i].param, t->item[i].key, t->item[i].old_v) != 0) skipped |= 1u << i;
	}
	return skipped;
}

/* ── STO: alinear con lo vivo ─────────────────────────────────────────────────────────────────────────────────── */

/* La imagen anterior que el STO guarda tiene que ser lo que estaba VIVO, o deshacer restauraria algo que nunca estuvo asi.  Si un objeto no existe en
 * el STO o vale otra cosa (alguien cambio algo por fuera del motor), se lo alinea con una tx de base ANTES de abrir la del cambio. */
static int sync_sto(cfg_t *c, const cfg_item_t *it, unsigned n, uint32_t *warn)
{
	const uint64_t btx = c->sto.begin(c->sto.ctx);
	if (!btx) return MGMT_E_INTERNAL;
	int need = 0;
	for (unsigned i = 0; i < n; ++i) {
		int ex = 0; uint64_t ver = 0, val = 0;
		const uint64_t obj = cfg_obj_of(it[i].param, it[i].key);
		if (c->sto.get(c->sto.ctx, btx, obj, &ex, &ver, &val) != STO_OK) { c->sto.rollback(c->sto.ctx, btx); return MGMT_E_INTERNAL; }
		if (!ex || val != it[i].old_v) {
			if (c->sto.put(c->sto.ctx, btx, obj, it[i].old_v) != STO_OK) { c->sto.rollback(c->sto.ctx, btx); return MGMT_E_INTERNAL; }
			need = 1;
			if (ex && warn) *warn |= CFG_W_BASELINE;
		}
	}
	if (!need) { c->sto.rollback(c->sto.ctx, btx); return MGMT_OK; }
	uint64_t seq = 0;
	if (c->sto.commit(c->sto.ctx, btx, &seq) != STO_OK) { c->sto.rollback(c->sto.ctx, btx); return MGMT_E_INTERNAL; }
	return MGMT_OK;
}

int cfg_seed(cfg_t *c, uint32_t param, uint64_t key, uint64_t value)
{
	cfg_item_t it = { param, key, value, value };
	return sync_sto(c, &it, 1, NULL);
}

/* ── vencer ───────────────────────────────────────────────────────────────────────────────────────────────────── */

/* Si el UNDO del STO no se puede hacer (el historial lo olvido, o alguien escribio el objeto despues), se compensa con una escritura nueva: cada objeto
 * que SIGUE valiendo lo que esta txn dejo vuelve a su valor anterior.  Lo que otro escribio no se pisa. */
static void compensate_sto(cfg_t *c, const cfg_txn_t *t)
{
	const uint64_t tx = c->sto.begin(c->sto.ctx);
	if (!tx) return;
	int need = 0;
	for (unsigned i = 0; i < t->n; ++i) {
		int ex = 0; uint64_t ver = 0, val = 0;
		const uint64_t obj = cfg_obj_of(t->item[i].param, t->item[i].key);
		if (c->sto.get(c->sto.ctx, tx, obj, &ex, &ver, &val) != STO_OK) continue;
		if (ex && val == t->item[i].new_v) { if (c->sto.put(c->sto.ctx, tx, obj, t->item[i].old_v) == STO_OK) need = 1; }
	}
	uint64_t seq = 0;
	if (!need || c->sto.commit(c->sto.ctx, tx, &seq) != STO_OK) c->sto.rollback(c->sto.ctx, tx);
}

/* Deshace en el STO lo que PREPARE confirmo (el STO ya tiene el valor nuevo: la tx NO se deja abierta durante el plazo, o el commit_log del STO no
 * podria vaciarse y las confirmaciones de sotfs, que comparten el servidor, terminarian en STO_QUOTA). */
static void undo_sto(cfg_t *c, const cfg_txn_t *t)
{
	uint64_t useq = 0;
	if (c->sto.undo(c->sto.ctx, t->sto_tx, &useq) != STO_OK) compensate_sto(c, t);
}

static void finish_pending(cfg_t *c, cfg_txn_t *t, uint32_t state)
{
	t->skipped = restore_live(c, t, t->n);
#ifndef MUT_ROLLBACK_KEEPS_STO
	undo_sto(c, t);
#endif
	t->state = state;
	c->pending = -1;
}

void cfg_tick(cfg_t *c, uint64_t now_ms)
{
	if (c->pending < 0) return;
	cfg_txn_t *t = &c->ledger[c->pending];
#ifndef MUT_NO_EXPIRY
	if (now_ms >= t->deadline_ms) finish_pending(c, t, CFG_ST_EXPIRED);
#else
	(void)t; (void)now_ms;
#endif
}

/* ── PREPARE ──────────────────────────────────────────────────────────────────────────────────────────────────── */

int cfg_prepare(cfg_t *c, const cfg_change_t *ch, unsigned n, unsigned flags, uint64_t ttl_ms, uint64_t now_ms, const cfg_txn_t **out)
{
	cfg_tick(c, now_ms);
	if (out) *out = NULL;
	if (c->pending >= 0) return MGMT_E_BUSY;
	if (n == 0 || n > CFG_MAX_PARAMS) return MGMT_E_BADARGS;
	for (unsigned i = 0; i < n; ++i)
		for (unsigned j = i + 1; j < n; ++j)
			if (ch[i].param == ch[j].param && ch[i].key == ch[j].key) return MGMT_E_BADARGS;	/* el mismo parametro dos veces en una tx */
	if (ttl_ms == 0) ttl_ms = CFG_TTL_DEFAULT_MS;
	if (ttl_ms < CFG_TTL_MIN_MS) ttl_ms = CFG_TTL_MIN_MS;
	if (ttl_ms > CFG_TTL_MAX_MS) ttl_ms = CFG_TTL_MAX_MS;

	/* 1 · VALIDAR todo, sin tocar nada */
	cfg_txn_t t;
	memset(&t, 0, sizeof t);
	c->last_warn = 0;
	for (unsigned i = 0; i < n; ++i) {
		const int rc = c->be.validate(c->be.ctx, &ch[i], flags, 0, &t.warn);
		c->last_warn = t.warn;
		if (rc != MGMT_OK) return rc;
	}
	/* 2 · leer lo vivo y comparar-y-cambiar */
	t.n = n;
	for (unsigned i = 0; i < n; ++i) {
		uint64_t old = 0;
		t.item[i].param = ch[i].param; t.item[i].key = ch[i].key; t.item[i].new_v = ch[i].value;
		if (c->be.read(c->be.ctx, ch[i].param, ch[i].key, &old) < 0) return MGMT_E_NOTFOUND;
		t.item[i].old_v = old;
		if (ch[i].has_expect && old != ch[i].expect) return MGMT_E_CONFLICT;
	}
	/* 3 · el STO tiene que coincidir con lo vivo antes de abrir la tx del cambio */
#ifndef MUT_NO_BASELINE
	{
		const int rc = sync_sto(c, t.item, n, &t.warn);
		if (rc != MGMT_OK) return rc;
	}
#endif
	/* 4 · la tx STO: lee (entra al read set: el OCC ve a otro que escriba lo mismo) y deja los valores nuevos en etapa */
	const uint64_t tx = c->sto.begin(c->sto.ctx);
	if (!tx) return MGMT_E_INTERNAL;
	for (unsigned i = 0; i < n; ++i) {
		int ex = 0; uint64_t ver = 0, val = 0;
		const uint64_t obj = cfg_obj_of(t.item[i].param, t.item[i].key);
		if (c->sto.get(c->sto.ctx, tx, obj, &ex, &ver, &val) != STO_OK || c->sto.put(c->sto.ctx, tx, obj, t.item[i].new_v) != STO_OK) {
			c->sto.rollback(c->sto.ctx, tx);
			return MGMT_E_INTERNAL;
		}
	}
	/* 5 · APLICAR a lo vivo */
	unsigned applied = 0;
	for (; applied < n; ++applied)
		if (c->be.apply(c->be.ctx, t.item[applied].param, t.item[applied].key, t.item[applied].new_v) != 0) break;
	if (applied < n) {
#ifndef MUT_NO_ROLLBACK_ON_APPLY_FAIL
		restore_live(c, &t, applied);
#endif
		c->sto.rollback(c->sto.ctx, tx);
		return MGMT_E_INTERNAL;
	}
	/* 6 · VERIFICAR: releer lo vivo */
	for (unsigned i = 0; i < n; ++i) {
		uint64_t v = 0;
#ifndef MUT_NO_VERIFY
		if (c->be.read(c->be.ctx, t.item[i].param, t.item[i].key, &v) < 0 || v != t.item[i].new_v) {
			restore_live(c, &t, n);
			c->sto.rollback(c->sto.ctx, tx);
			return MGMT_E_INTERNAL;
		}
#else
		(void)v;
#endif
	}
	/* 7 · CONFIRMAR en el STO (OCC + instalacion todo-o-nada).  Queda confirmado y deshacible; lo que falta es la confirmacion del HOST, que journalea. */
	{
		uint64_t seq = 0;
		int sr = c->sto.commit(c->sto.ctx, tx, &seq);
#ifdef MUT_COMMIT_IGNORES_STO
		sr = STO_OK;						/* MUTANTE: se da por confirmado aunque el STO no confirmo */
#endif
		if (sr != STO_OK) {
			restore_live(c, &t, n);
			c->sto.rollback(c->sto.ctx, tx);		/* STO_QUOTA deja la tx abierta; un conflicto ya la aborto (rollback sobre una abortada no hace nada) */
			return sr == STO_CONFLICT ? MGMT_E_CONFLICT : MGMT_E_INTERNAL;
		}
		t.sto_seq = seq;
	}
	t.id = c->next_id++;
	t.sto_tx = tx;
	t.state = CFG_ST_PENDING;
	t.kind = CFG_KIND_CHANGE;
	t.t_ms = now_ms;
	t.deadline_ms = now_ms + ttl_ms;
	c->pending = push(c, &t);
	if (out) *out = &c->ledger[c->pending];
	return MGMT_OK;
}

/* ── COMMIT ───────────────────────────────────────────────────────────────────────────────────────────────────── */

static unsigned journal_items(const cfg_t *c, const cfg_txn_t *t, cfg_journal_rec_t *rec)
{
	rec->id = t->id; rec->sto_tx = t->sto_tx; rec->sto_seq = t->sto_seq; rec->kind = t->kind; rec->n = 0;
	for (unsigned i = 0; i < t->n; ++i)
		if (c->be.persistent(c->be.ctx, t->item[i].param)) rec->item[rec->n++] = t->item[i];
	return rec->n;
}

int cfg_commit(cfg_t *c, uint64_t id, uint64_t now_ms, const cfg_txn_t **out)
{
	cfg_tick(c, now_ms);
	if (out) *out = NULL;
	cfg_txn_t *t = find_mut(c, id);
	if (!t) return MGMT_E_NOTFOUND;
	if (out) *out = t;
	if (t->state != CFG_ST_PENDING) return MGMT_E_STATE;

	/* El STO ya confirmo en PREPARE; confirmar aca es dejarlo REGISTRADO (journal) y cerrar el plazo. */
	if (c->journal) {
		cfg_journal_rec_t rec;
		int jr = journal_items(c, t, &rec) > 0 ? c->journal(c->journal_ctx, &rec) : 0;
#ifdef MUT_JOURNAL_IGNORED
		jr = 0;								/* MUTANTE: un journal que falla se da por bueno */
#endif
		if (jr != 0) {
			/* No quedo registrado: no se puede dejar confirmado algo que un reinicio olvidaria.  Se compensa: se deshace en el STO y en lo vivo. */
			t->skipped = restore_live(c, t, t->n);
			undo_sto(c, t);
			t->state = CFG_ST_FAILED;
			c->pending = -1;
			return MGMT_E_INTERNAL;
		}
	}
	t->state = CFG_ST_COMMITTED;
	c->pending = -1;
	return MGMT_OK;
}

/* ── ROLLBACK ─────────────────────────────────────────────────────────────────────────────────────────────────── */

int cfg_rollback(cfg_t *c, uint64_t id, uint64_t now_ms, const cfg_txn_t **out)
{
	cfg_tick(c, now_ms);
	if (out) *out = NULL;
	cfg_txn_t *t = find_mut(c, id);
	if (!t) return MGMT_E_NOTFOUND;
	if (out) *out = t;
	if (t->state == CFG_ST_ROLLED_BACK || t->state == CFG_ST_EXPIRED || t->state == CFG_ST_FAILED) return MGMT_OK;	/* idempotente: ya no esta aplicada */
	if (t->state != CFG_ST_PENDING) return MGMT_E_STATE;
	finish_pending(c, t, CFG_ST_ROLLED_BACK);
	return MGMT_OK;
}

/* ── REVERT ───────────────────────────────────────────────────────────────────────────────────────────────────── */

int cfg_revert(cfg_t *c, uint64_t id, uint64_t now_ms, const cfg_txn_t **out)
{
	cfg_tick(c, now_ms);
	if (out) *out = NULL;
	if (c->pending >= 0) return MGMT_E_BUSY;
	cfg_txn_t *t = find_mut(c, id);
	if (!t) return MGMT_E_NOTFOUND;
	if (out) *out = t;
	if (t->kind != CFG_KIND_CHANGE || t->state != CFG_ST_COMMITTED) return MGMT_E_STATE;

	/* lo vivo tiene que seguir siendo lo que ESTA txn dejo: si no, algo cambio por fuera y revertir pisaria ese cambio */
	uint32_t gone = 0;
#ifndef MUT_REVERT_NO_DRIFT_CHECK
	for (unsigned i = 0; i < t->n; ++i) {
		uint64_t v = 0;
		if (c->be.read(c->be.ctx, t->item[i].param, t->item[i].key, &v) < 0) { gone |= 1u << i; continue; }	/* el objetivo ya no existe (un proceso que murio) */
		if (v != t->item[i].new_v) return MGMT_E_CONFLICT;
	}
#endif
	/* el deshacer del STO compara versiones: si hay un cambio MAS NUEVO sobre el mismo parametro, no se toca nada */
	uint64_t useq = 0;
#ifndef MUT_REVERT_SKIP_UNDO
	const int ur = c->sto.undo(c->sto.ctx, t->sto_tx, &useq);
#else
	const int ur = STO_OK;						/* MUTANTE: revierte lo vivo sin deshacer en el STO */
#endif
	if (ur == STO_UNDO_CONFLICT) return MGMT_E_CONFLICT;
	if (ur == STO_NOT_UNDOABLE || ur == STO_INVALID_TX) return MGMT_E_STATE;	/* ya no esta en el historial del STO (se olvido) */
	if (ur != STO_OK) return MGMT_E_INTERNAL;

	cfg_txn_t r;
	memset(&r, 0, sizeof r);
	r.n = t->n;
	for (unsigned i = 0; i < t->n; ++i) {
		r.item[i].param = t->item[i].param; r.item[i].key = t->item[i].key;
		r.item[i].old_v = t->item[i].new_v; r.item[i].new_v = t->item[i].old_v;
		if (gone & (1u << i)) { r.skipped |= 1u << i; continue; }
		const int ar = c->be.apply(c->be.ctx, r.item[i].param, r.item[i].key, r.item[i].new_v);
		if (ar != 0) r.skipped |= 1u << i;						/* 1 = el objetivo desaparecio entre la lectura y ahora */
	}
	r.id = c->next_id++;
	r.sto_tx = t->sto_tx; r.sto_seq = useq;
	r.kind = CFG_KIND_REVERT; r.link = t->id; r.state = CFG_ST_COMMITTED; r.t_ms = now_ms;
	t->state = CFG_ST_REVERTED; t->link = r.id;
	if (c->journal) {
		cfg_journal_rec_t rec;
		if (journal_items(c, &r, &rec) > 0) (void)c->journal(c->journal_ctx, &rec);	/* el STO y lo vivo ya estan restaurados; si el WAL falla no hay vuelta atras util */
	}
	const unsigned slot = (unsigned)push(c, &r);
	if (out) *out = &c->ledger[slot];
	return MGMT_OK;
}

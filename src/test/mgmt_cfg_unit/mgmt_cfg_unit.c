/*
 * mgmt_cfg_unit -- el motor de transacciones de configuracion (src/orch/mgmt_cfg_core.c) contra el REGISTRO STO REAL (src/sto/registry.c), en el host.
 *
 * Lo que corre aca es el mismo codigo que corre en el guest: el motor, y el servidor STO por su API.  Lo unico falso es el backend (la persona, el
 * egreso y los niveles son un struct) y el journal (una lista).  Dos clases de prueba:
 *
 *   dirigidas   el ciclo (validar/aplicar/verificar/commit/rollback), el plazo, comparar-y-cambiar, el alineado del STO con lo vivo, deshacer EN ORDEN,
 *               el caso ABA que solo detecta la VERSION del STO, que un rollback no pise un cambio ajeno, y los fallos (apply, journal, STO).
 *   aleatoria   miles de operaciones al azar con fallas inyectadas; tras CADA una se comprueban invariantes: a lo sumo un pendiente; en reposo lo vivo
 *               es EXACTAMENTE lo que dice el STO; con un pendiente, lo vivo es lo nuevo y el STO todavia lo viejo; y reproducir el journal da el estado
 *               persistente vivo.
 *
 * Los MUTANTES (-DMUT_*, ver mgmt_cfg_core.c) reintroducen un defecto cada uno: este programa tiene que fallar con TODOS.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <mgmt/mgmt.h>
#include <sto/status.h>
#include "../../orch/mgmt_cfg_core.h"
#include "../../sto/registry.h"

static int g_fail, g_pass;
#define CHECK(cond, ...) do { if (cond) { g_pass++; } else { g_fail++; printf("FAIL · "); printf(__VA_ARGS__); printf("   [%s:%d]\n", __FILE__, __LINE__); } } while (0)

/* ── el STO real, por la misma API que usa ipc.c ── */
static sto_registry_t R;
#define OWNER 0xA0A0u
static uint64_t s_begin(void *x) { (void)x; sto_transaction_t *t = sto_registry_begin(&R, OWNER); return t ? t->tx_id : 0; }
static int s_get(void *x, uint64_t tx, uint64_t obj, int *ex, uint64_t *ver, uint64_t *val)
{
	(void)x; sto_transaction_t *t = sto_registry_find(&R, tx, OWNER); sto_obj_view_t v;
	if (!t) return STO_INVALID_TX;
	int rc = sto_registry_get(&R, t, obj, &v);
	*ex = v.exists; *ver = v.version; *val = v.w[0];
	return rc;
}
static int s_put(void *x, uint64_t tx, uint64_t obj, uint64_t val)
{
	(void)x; sto_transaction_t *t = sto_registry_find(&R, tx, OWNER);
	return t ? sto_registry_put(&R, t, obj, 1, &val) : STO_INVALID_TX;
}
static int g_inject_conflict;              /* un escritor ajeno confirma el objeto justo antes del commit del motor */
static int s_commit(void *x, uint64_t tx, uint64_t *seq)
{
	(void)x; sto_transaction_t *t = sto_registry_find(&R, tx, OWNER);
	if (t && g_inject_conflict) {
		sto_transaction_t *o = sto_registry_begin(&R, 0xB0B0); uint64_t v = 9, s2;
		sto_registry_put(&R, o, cfg_obj_of(CFG_PARAM_PERSONA, 0), 1, &v);
		sto_registry_commit_checked(&R, o, &s2);
	}
	return t ? sto_registry_commit_checked(&R, t, seq) : STO_INVALID_TX;
}
static void s_rollback(void *x, uint64_t tx) { (void)x; sto_transaction_t *t = sto_registry_find(&R, tx, OWNER); if (t) sto_registry_abort(&R, t); }
static int s_undo(void *x, uint64_t target, uint64_t *seq) { (void)x; return sto_registry_undo(&R, OWNER, target, seq); }

/* ── el backend falso ── */
typedef struct {
	uint64_t persona, egress;
	int tier_exists[17]; uint64_t tier[17];
	int live_sessions;
	int fail_apply_nth, apply_calls;       /* falla la apply numero N desde el ultimo reset (1-based); 0 = nunca */
	int lying;                             /* apply de persona no hace nada: el verify tiene que notarlo */
	int gone_key;                          /* apply sobre este tier devuelve 1 (el proceso murio) */
} Fake;
static Fake F;

static int b_validate(void *x, const cfg_change_t *c, unsigned flags, int restore, uint32_t *warn)
{
	(void)x;
	const int force = (flags & CFG_F_FORCE) != 0;
	switch (c->param) {
	case CFG_PARAM_PERSONA:
		if (c->value > 3 && c->value != 0xFFFF) return MGMT_E_BADARGS;
		if (F.live_sessions) { *warn |= CFG_W_LIVE_SESSIONS; if (!force && !restore) return MGMT_E_REFUSED; }
		return MGMT_OK;
	case CFG_PARAM_EGRESS:
		if (c->value == 1) return restore ? MGMT_OK : MGMT_E_REFUSED;       /* abrir el egreso total NUNCA desde el plano de gestion */
		if (c->value != 0 && c->value != 3) return MGMT_E_BADARGS;
		if (c->value == 3) { *warn |= CFG_W_REAL_EGRESS; if (!force && !restore) return MGMT_E_REFUSED; }
		return MGMT_OK;
	case CFG_PARAM_TIER:
		if (c->key < 1 || c->key > 16 || !F.tier_exists[c->key]) return MGMT_E_NOTFOUND;
		if (c->value > 2) return MGMT_E_BADARGS;
		if (c->value < F.tier[c->key]) { *warn |= CFG_W_DOWNGRADE; if (!force && !restore) return MGMT_E_REFUSED; }
		return MGMT_OK;
	}
	return MGMT_E_BADARGS;
}
static int b_read(void *x, uint32_t p, uint64_t k, uint64_t *v)
{
	(void)x;
	if (p == CFG_PARAM_PERSONA) { *v = F.persona; return 0; }
	if (p == CFG_PARAM_EGRESS) { *v = F.egress; return 0; }
	if (p == CFG_PARAM_TIER && k >= 1 && k <= 16 && F.tier_exists[k]) { *v = F.tier[k]; return 0; }
	return -1;
}
static int b_apply(void *x, uint32_t p, uint64_t k, uint64_t v)
{
	(void)x;
	F.apply_calls++;
	if (F.fail_apply_nth && F.apply_calls == F.fail_apply_nth) return -1;
	if (p == CFG_PARAM_PERSONA) { if (!F.lying) F.persona = v; return 0; }
	if (p == CFG_PARAM_EGRESS) { F.egress = v; return 0; }
	if (p == CFG_PARAM_TIER) {
		if ((int)k == F.gone_key || !F.tier_exists[k]) return 1;
		F.tier[k] = v; return 0;
	}
	return -1;
}
static int b_persistent(void *x, uint32_t p) { (void)x; return p == CFG_PARAM_PERSONA || p == CFG_PARAM_EGRESS; }

/* ── el journal falso ── */
static cfg_journal_rec_t J[256];
static unsigned nJ;
static int j_fail;
static int j_write(void *x, const cfg_journal_rec_t *r) { (void)x; if (j_fail) return -1; if (nJ < 256) J[nJ++] = *r; return 0; }

static cfg_t C;
static uint64_t NOW;

static void setup(int seed_sto)
{
	memset(&F, 0, sizeof F);
	for (int k = 1; k <= 8; ++k) { F.tier_exists[k] = 1; F.tier[k] = 0; }
	F.persona = 0;
	nJ = 0; j_fail = 0; NOW = 1000;
	sto_registry_init(&R);
	const cfg_backend_t be = { NULL, b_validate, b_read, b_apply, b_persistent };
	const cfg_sto_t st = { NULL, s_begin, s_get, s_put, s_commit, s_rollback, s_undo };
	cfg_init(&C, &be, &st, j_write, NULL);
	if (seed_sto) { cfg_seed(&C, CFG_PARAM_PERSONA, 0, F.persona); cfg_seed(&C, CFG_PARAM_EGRESS, 0, F.egress); }
}

static uint64_t sto_value(uint32_t p, uint64_t k, int *ex)
{
	const sto_obj_t *o = sto_registry_obj(&R, cfg_obj_of(p, k));
	*ex = o != NULL;
	return o ? o->w[0] : 0;
}
static cfg_change_t CH(uint32_t p, uint64_t k, uint64_t v) { cfg_change_t c; memset(&c, 0, sizeof c); c.param = p; c.key = k; c.value = v; return c; }
static uint64_t g_last_id;
static int prep(const cfg_change_t *ch, unsigned n, unsigned flags, uint64_t ttl, const cfg_txn_t **out)
{
	const int rc = cfg_prepare(&C, ch, n, flags, ttl, NOW, out);
	if (rc == MGMT_OK && out && *out) g_last_id = (*out)->id;
	return rc;
}

/* ───────────────────────────── dirigidas ───────────────────────────── */

static void test_ciclo_basico(void)
{
	setup(1);
	const cfg_change_t ch[1] = { CH(CFG_PARAM_PERSONA, 0, 2) };
	const cfg_txn_t *t = NULL; int ex;
	CHECK(prep(ch, 1, 0, 0, &t) == MGMT_OK && t->state == CFG_ST_PENDING && t->item[0].old_v == 0 && t->item[0].new_v == 2, "prepare deja una txn PENDIENTE con el valor viejo y el nuevo");
	CHECK(F.persona == 2, "prepare APLICA al sistema vivo (antes del commit)");
	CHECK(sto_value(CFG_PARAM_PERSONA, 0, &ex) == 2 && ex && t->sto_seq != 0, "el STO ya CONFIRMO el valor nuevo (commit_seq %llu): la tx STO no queda abierta durante el plazo", (unsigned long long)t->sto_seq);
	unsigned act = 0; for (size_t i = 0; i < STO_MAX_TX; ++i) act += R.active[i].phase == STO_PHASE_ACTIVE ? 1u : 0u;
	CHECK(act == 0, "y no hay NINGUNA tx STO activa (%u): el commit_log del STO puede vaciarse mientras corre el plazo", act);
	CHECK(t->deadline_ms == NOW + CFG_TTL_DEFAULT_MS, "el plazo por defecto son %u ms", CFG_TTL_DEFAULT_MS);
	const uint64_t id = t->id;
	CHECK(nJ == 0, "mientras esta PENDIENTE no se journalea nada (un reinicio no recordaria algo que el host no confirmo)");
	CHECK(cfg_commit(&C, id, NOW + 10, &t) == MGMT_OK && t->state == CFG_ST_COMMITTED && t->sto_seq != 0, "commit (del host) confirma y deja el commit_seq del STO");
	CHECK(sto_value(CFG_PARAM_PERSONA, 0, &ex) == 2 && ex, "el STO sigue con el valor nuevo");
	CHECK(nJ == 1 && J[0].n == 1 && J[0].item[0].new_v == 2 && J[0].kind == CFG_KIND_CHANGE, "un parametro persistente confirmado deja UN registro de journal con lo que queda vivo");
	CHECK(cfg_commit(&C, id, NOW + 20, &t) == MGMT_E_STATE, "confirmar dos veces: MGMT_E_STATE");
	CHECK(cfg_commit(&C, 999, NOW, &t) == MGMT_E_NOTFOUND, "una txn que no existe: MGMT_E_NOTFOUND");
}

static void test_rollback_y_plazo(void)
{
	setup(1);
	const cfg_change_t ch[2] = { CH(CFG_PARAM_PERSONA, 0, 3), CH(CFG_PARAM_TIER, 2, 1) };
	const cfg_txn_t *t = NULL; int ex;
	prep(ch, 2, 0, 0, &t);
	CHECK(F.persona == 3 && F.tier[2] == 1, "aplicadas las dos");
	CHECK(cfg_rollback(&C, g_last_id, NOW + 1, &t) == MGMT_OK && t->state == CFG_ST_ROLLED_BACK && t->skipped == 0, "rollback explicito");
	CHECK(F.persona == 0 && F.tier[2] == 0, "lo vivo vuelve a lo de antes");
	CHECK(sto_value(CFG_PARAM_PERSONA, 0, &ex) == 0 && ex && nJ == 0, "el STO vuelve a lo de antes (UNDO) y NO se journaleo nada");
	{ const sto_hist_t *h = sto_registry_hist_nth(&R, 0); CHECK(h && h->is_undo, "la entrada mas nueva del historial del STO es el deshacer"); }
	CHECK(cfg_rollback(&C, g_last_id, NOW + 2, &t) == MGMT_OK, "el rollback es idempotente");
	/* el plazo */
	prep(ch, 2, 0, 5000, &t);
	const uint64_t id = g_last_id;
	cfg_tick(&C, NOW + 4999);
	CHECK(F.persona == 3, "antes del plazo sigue aplicado");
	cfg_tick(&C, NOW + 5000);
	CHECK(F.persona == 0 && F.tier[2] == 0, "VENCIDO el plazo, orch revierte SOLO (commit-confirmed): el daemon pudo caer a mitad de un cambio");
	CHECK(cfg_find(&C, id)->state == CFG_ST_EXPIRED, "la txn queda EXPIRED");
	CHECK(sto_value(CFG_PARAM_PERSONA, 0, &ex) == 0, "y el STO tambien vuelve a lo anterior");
	CHECK(cfg_commit(&C, id, NOW + 6000, &t) == MGMT_E_STATE, "confirmar una vencida: MGMT_E_STATE (no se aplica lo que ya no esta)");
	/* limites del plazo */
	prep(ch, 1, 0, 10, &t);
	CHECK(t->deadline_ms == NOW + CFG_TTL_MIN_MS, "un plazo menor al minimo se sube a %u ms", CFG_TTL_MIN_MS);
	cfg_rollback(&C, g_last_id, NOW, &t);
	prep(ch, 1, 0, 999999, &t);
	CHECK(t->deadline_ms == NOW + CFG_TTL_MAX_MS, "un plazo mayor al maximo se baja a %u ms", CFG_TTL_MAX_MS);
}

static void test_validacion(void)
{
	setup(1);
	const cfg_txn_t *t = NULL;
	cfg_change_t a[2] = { CH(CFG_PARAM_PERSONA, 0, 1), CH(CFG_PARAM_PERSONA, 0, 2) };
	CHECK(prep(a, 2, 0, 0, &t) == MGMT_E_BADARGS && F.persona == 0, "el mismo parametro dos veces: BADARGS y nada aplicado");
	cfg_change_t b[2] = { CH(CFG_PARAM_PERSONA, 0, 2), CH(CFG_PARAM_EGRESS, 0, 1) };
	CHECK(prep(b, 2, CFG_F_FORCE, 0, &t) == MGMT_E_REFUSED && F.persona == 0 && F.egress == 0, "abrir el egreso total (1) se REFUSA siempre; y como valida TODO antes de aplicar, la persona de la misma txn tampoco se toco");
	cfg_change_t c1 = CH(CFG_PARAM_EGRESS, 0, 3);
	CHECK(prep(&c1, 1, 0, 0, &t) == MGMT_E_REFUSED && F.egress == 0, "egreso guarded sin confirmacion: REFUSED");
	CHECK(prep(&c1, 1, CFG_F_FORCE, 0, &t) == MGMT_OK && (t->warn & CFG_W_REAL_EGRESS) && F.egress == 3, "con CFG_F_FORCE se aplica y avisa que sale trafico real");
	cfg_rollback(&C, g_last_id, NOW, &t);
	F.live_sessions = 2;
	cfg_change_t d = CH(CFG_PARAM_PERSONA, 0, 2);
	CHECK(prep(&d, 1, 0, 0, &t) == MGMT_E_REFUSED, "cambiar la persona con sesiones de atacante vivas pide confirmacion");
	CHECK(prep(&d, 1, CFG_F_FORCE, 0, &t) == MGMT_OK && (t->warn & CFG_W_LIVE_SESSIONS), "con CFG_F_FORCE se aplica y advierte");
	cfg_rollback(&C, g_last_id, NOW, &t);
	cfg_change_t e = CH(CFG_PARAM_PERSONA, 0, 77);
	CHECK(prep(&e, 1, CFG_F_FORCE, 0, &t) == MGMT_E_BADARGS, "una persona fuera del catalogo es BADARGS");
	cfg_change_t f = CH(CFG_PARAM_TIER, 99, 1);
	CHECK(prep(&f, 1, 0, 0, &t) == MGMT_E_NOTFOUND, "un pid que no existe es NOTFOUND");
	cfg_change_t g[CFG_MAX_PARAMS + 1];
	for (unsigned i = 0; i < CFG_MAX_PARAMS + 1; ++i) g[i] = CH(CFG_PARAM_TIER, 1 + i, 1);
	CHECK(prep(g, 0, 0, 0, &t) == MGMT_E_BADARGS && prep(g, CFG_MAX_PARAMS + 1, 0, 0, &t) == MGMT_E_BADARGS, "0 o mas de %u cambios: BADARGS", CFG_MAX_PARAMS);
}

static void test_ocupado(void)
{
	setup(1);
	const cfg_txn_t *t = NULL;
	cfg_change_t a = CH(CFG_PARAM_PERSONA, 0, 1), b = CH(CFG_PARAM_EGRESS, 0, 0);
	prep(&a, 1, 0, 0, &t);
	CHECK(prep(&b, 1, 0, 0, &t) == MGMT_E_BUSY, "con una txn pendiente otra es MGMT_E_BUSY (una a la vez: no hay entrelazados que razonar)");
	CHECK(cfg_revert(&C, 1, NOW, &t) == MGMT_E_BUSY, "y revertir tambien");
}

static void test_cas(void)
{
	setup(1);
	const cfg_txn_t *t = NULL;
	cfg_change_t a = CH(CFG_PARAM_PERSONA, 0, 2); a.has_expect = 1; a.expect = 1;
	CHECK(prep(&a, 1, 0, 0, &t) == MGMT_E_CONFLICT && F.persona == 0, "comparar-y-cambiar: el valor vivo NO es el esperado -> MGMT_E_CONFLICT y nada cambia");
	a.expect = 0;
	CHECK(prep(&a, 1, 0, 0, &t) == MGMT_OK && F.persona == 2, "con el valor esperado correcto se aplica");
}

static void test_fallo_a_mitad_de_apply(void)
{
	setup(1);
	const cfg_txn_t *t = NULL; int ex;
	cfg_change_t ch[3] = { CH(CFG_PARAM_PERSONA, 0, 2), CH(CFG_PARAM_TIER, 1, 2), CH(CFG_PARAM_TIER, 2, 2) };
	F.fail_apply_nth = 3;                                  /* falla la tercera */
	CHECK(prep(ch, 3, 0, 0, &t) == MGMT_E_INTERNAL, "un apply que falla a mitad de la txn: MGMT_E_INTERNAL");
	CHECK(F.persona == 0 && F.tier[1] == 0 && F.tier[2] == 0, "TODO lo ya aplicado se restauro (ni una a medias)");
	unsigned act = 0; for (size_t i = 0; i < STO_MAX_TX; ++i) act += R.active[i].phase == STO_PHASE_ACTIVE ? 1u : 0u;
	CHECK(sto_value(CFG_PARAM_PERSONA, 0, &ex) == 0 && C.pending == -1 && act == 0 && cfg_nth(&C, 0) == NULL, "no queda pendiente, ni entrada en el ledger, ni UNA tx STO activa (%u)", act);
	F.fail_apply_nth = 0;
	CHECK(prep(ch, 3, 0, 0, &t) == MGMT_OK, "y una txn posterior funciona (el STO no quedo con una tx colgada)");
}

static void test_verificacion(void)
{
	setup(1);
	const cfg_txn_t *t = NULL;
	cfg_change_t a = CH(CFG_PARAM_PERSONA, 0, 2);
	F.lying = 1;                                           /* apply dice que si pero no cambia nada */
	CHECK(prep(&a, 1, 0, 0, &t) == MGMT_E_INTERNAL && C.pending == -1, "si lo releido NO es lo aplicado, prepare falla: un apply que miente no deja una txn «aplicada»");
}

static void test_alineado_con_lo_vivo(void)
{
	setup(1);
	const cfg_txn_t *t = NULL; int ex;
	F.persona = 3;                                          /* alguien (un `sotctl persona set`) cambio lo vivo POR FUERA del motor */
	cfg_change_t a = CH(CFG_PARAM_PERSONA, 0, 1);
	CHECK(prep(&a, 1, 0, 0, &t) == MGMT_OK && (t->warn & CFG_W_BASELINE), "el STO no coincidia con lo vivo: prepare lo ALINEA antes y avisa (CFG_W_BASELINE)");
	CHECK(t->item[0].old_v == 3, "el valor anterior que se registra es el VIVO (3), no el que el STO creia (0)");
	cfg_commit(&C, g_last_id, NOW, &t);
	const uint64_t id = g_last_id;
	CHECK(cfg_revert(&C, id, NOW + 1, &t) == MGMT_OK && F.persona == 3, "revertir devuelve lo que estaba VIVO (3), no un valor viejo del STO");
	CHECK(sto_value(CFG_PARAM_PERSONA, 0, &ex) == 3, "y el STO coincide con lo vivo");
}

static void test_revert_en_orden_y_conflictos(void)
{
	setup(1);
	const cfg_txn_t *t = NULL; int ex;
	cfg_change_t a = CH(CFG_PARAM_PERSONA, 0, 1), b = CH(CFG_PARAM_PERSONA, 0, 2), c = CH(CFG_PARAM_PERSONA, 0, 1);
	prep(&a, 1, 0, 0, &t); const uint64_t id1 = g_last_id; cfg_commit(&C, id1, NOW, &t);
	prep(&b, 1, 0, 0, &t); const uint64_t id2 = g_last_id; cfg_commit(&C, id2, NOW, &t);
	CHECK(F.persona == 2, "estado: 0 -> 1 -> 2");
	CHECK(cfg_revert(&C, id1, NOW, &t) == MGMT_E_CONFLICT && F.persona == 2, "revertir la 1 con la 2 encima: MGMT_E_CONFLICT y NO se toca nada (lo vivo no es lo que la 1 dejo)");
	CHECK(cfg_revert(&C, id2, NOW, &t) == MGMT_OK && F.persona == 1 && t->kind == CFG_KIND_REVERT && t->link == id2, "revertir la 2 -> persona 1; el ledger lo registra como un REVERT que apunta a la 2");
	CHECK(cfg_find(&C, id2)->state == CFG_ST_REVERTED, "y la 2 queda REVERTIDA");
	CHECK(cfg_revert(&C, id2, NOW, &t) == MGMT_E_STATE, "revertir dos veces: MGMT_E_STATE");
	CHECK(cfg_revert(&C, id1, NOW, &t) == MGMT_OK && F.persona == 0, "DESHACER EN ORDEN: tras revertir la 2, la 1 vuelve a poder revertirse (el deshacer restaura la VERSION)");
	CHECK(sto_value(CFG_PARAM_PERSONA, 0, &ex) == 0, "el STO coincide con lo vivo (0)");
	/* ABA: lo vivo vuelve a valer lo mismo que una txn vieja dejo, pero HUBO un cambio mas nuevo en el medio: solo la version del STO lo ve */
	setup(1);
	prep(&a, 1, 0, 0, &t); const uint64_t i1 = g_last_id; cfg_commit(&C, i1, NOW, &t);   /* 0 -> 1 */
	prep(&b, 1, 0, 0, &t); cfg_commit(&C, g_last_id, NOW, &t);                            /* 1 -> 2 */
	prep(&c, 1, 0, 0, &t); cfg_commit(&C, g_last_id, NOW, &t);                            /* 2 -> 1 */
	CHECK(F.persona == 1, "ABA: lo vivo vale 1, lo mismo que dejo la txn 1");
	CHECK(cfg_revert(&C, i1, NOW, &t) == MGMT_E_CONFLICT && F.persona == 1, "revertir la 1 es MGMT_E_CONFLICT: la comparacion de valores pasaria, pero el STO sabe que hubo cambios despues (version)");
	/* un cambio ajeno (por fuera del motor) tambien frena el revert */
	setup(1);
	prep(&a, 1, 0, 0, &t); const uint64_t j1 = g_last_id; cfg_commit(&C, j1, NOW, &t);
	F.persona = 3;
	CHECK(cfg_revert(&C, j1, NOW, &t) == MGMT_E_CONFLICT && F.persona == 3, "un cambio de lo vivo por fuera: el revert NO lo pisa");
}

static void test_rollback_no_pisa_lo_ajeno(void)
{
	setup(1);
	const cfg_txn_t *t = NULL;
	cfg_change_t ch[2] = { CH(CFG_PARAM_TIER, 1, 1), CH(CFG_PARAM_TIER, 2, 1) };
	prep(ch, 2, 0, 0, &t);
	F.tier[1] = 2;                                          /* el motor de anomalias sube el tier 1 mientras la txn esta pendiente */
	CHECK(cfg_rollback(&C, g_last_id, NOW, &t) == MGMT_OK && t->skipped == 1u, "el item cuyo valor cambio por fuera queda marcado como NO restaurado");
	CHECK(F.tier[1] == 2 && F.tier[2] == 0, "el rollback NO pisa el cambio ajeno (tier 1 sigue en 2) y SI restaura el otro (tier 2 vuelve a 0)");
}

static void test_fallos_del_commit(void)
{
	setup(1);
	const cfg_txn_t *t = NULL; int ex;
	cfg_change_t a = CH(CFG_PARAM_PERSONA, 0, 2);
	/* el journal falla: no se puede dejar confirmado algo que un reinicio olvidaria */
	prep(&a, 1, 0, 0, &t); const uint64_t id = g_last_id;
	j_fail = 1;
	CHECK(cfg_commit(&C, id, NOW, &t) == MGMT_E_INTERNAL && t->state == CFG_ST_FAILED, "si el journal falla, el commit falla");
	CHECK(F.persona == 0, "y lo vivo se restaura");
	CHECK(sto_value(CFG_PARAM_PERSONA, 0, &ex) == 0 && ex, "y el STO tambien: se DESHIZO la tx que PREPARE habia confirmado (compensacion)");
	j_fail = 0;
	CHECK(prep(&a, 1, 0, 0, &t) == MGMT_OK, "y se puede volver a intentar");
	cfg_rollback(&C, g_last_id, NOW, &t);
	/* otro cliente del STO escribe el mismo objeto ENTRE la lectura y la confirmacion de PREPARE: el OCC lo detecta */
	g_inject_conflict = 1;
	CHECK(prep(&a, 1, 0, 0, &t) == MGMT_E_CONFLICT && F.persona == 0 && C.pending == -1, "otro cliente del STO escribe ese objeto antes de que PREPARE confirme: MGMT_E_CONFLICT (OCC) y lo vivo se restaura");
	g_inject_conflict = 0;
	{ unsigned act = 0; for (size_t i = 0; i < STO_MAX_TX; ++i) act += R.active[i].phase == STO_PHASE_ACTIVE ? 1u : 0u; CHECK(act == 0, "y no queda una tx STO colgada (%u)", act); }
	/* otro cliente cambia el objeto mientras la txn esta PENDIENTE: el rollback no pisa su valor en el STO */
	setup(1);
	prep(&a, 1, 0, 0, &t); const uint64_t id2 = g_last_id;
	{ sto_transaction_t *o = sto_registry_begin(&R, 0xB0B0); uint64_t v = 9; sto_registry_put(&R, o, cfg_obj_of(CFG_PARAM_PERSONA, 0), 1, &v); uint64_t seq; sto_registry_commit_checked(&R, o, &seq); }
	CHECK(cfg_rollback(&C, id2, NOW, &t) == MGMT_OK && F.persona == 0, "rollback con un escritor ajeno en el STO: lo vivo se restaura");
	CHECK(sto_value(CFG_PARAM_PERSONA, 0, &ex) == 9, "y el valor que el otro cliente escribio en el STO NO se pisa (el UNDO falla por version; la compensacion solo toca lo que sigue valiendo lo de esta txn)");
}

static void test_objetivo_desaparece(void)
{
	setup(1);
	const cfg_txn_t *t = NULL;
	cfg_change_t a = CH(CFG_PARAM_TIER, 3, 2);
	prep(&a, 1, 0, 0, &t); const uint64_t id = g_last_id; cfg_commit(&C, id, NOW, &t);
	F.tier_exists[3] = 0;                                    /* el proceso murio */
	CHECK(cfg_revert(&C, id, NOW, &t) == MGMT_OK && (t->skipped & 1u), "revertir cuando el proceso ya no existe: se deshace en el STO y el item queda marcado como omitido");
}

static void test_anillo_del_ledger(void)
{
	setup(1);
	const cfg_txn_t *t = NULL;
	for (unsigned i = 0; i < CFG_LEDGER + 5; ++i) {
		cfg_change_t a = CH(CFG_PARAM_PERSONA, 0, i % 4);
		if (F.persona == (uint64_t)(i % 4)) a.value = (i + 1) % 4;
		prep(&a, 1, 0, 0, &t); cfg_commit(&C, g_last_id, NOW, &t);
	}
	CHECK(C.count == CFG_LEDGER && cfg_nth(&C, 0)->id == CFG_LEDGER + 5, "el ledger es un anillo de %u: la mas nueva es la ultima (id %u)", CFG_LEDGER, CFG_LEDGER + 5);
	CHECK(cfg_find(&C, 1) == NULL, "la mas vieja se olvido");
}

static void test_seed(void)
{
	setup(0);
	const cfg_txn_t *t = NULL;
	F.persona = 2;
	CHECK(cfg_seed(&C, CFG_PARAM_PERSONA, 0, 2) == MGMT_OK, "seed alinea el STO con el valor vivo (arranque)");
	cfg_change_t a = CH(CFG_PARAM_PERSONA, 0, 1);
	CHECK(prep(&a, 1, 0, 0, &t) == MGMT_OK && !(t->warn & CFG_W_BASELINE) && cfg_nth(&C, 0)->id == 1, "tras el seed no hay aviso de alineado, y el seed no consumio un id del ledger");
}

/* ───────────────────────────── aleatoria ───────────────────────────── */

static uint64_t g_rng;
static uint32_t rnd(void) { g_rng = g_rng * 6364136223846793005ULL + 1442695040888963407ULL; return (uint32_t)(g_rng >> 33); }

static void invariants(int step, uint64_t seed, uint64_t init_persona, uint64_t init_egress)
{
	unsigned pend = 0;
	for (unsigned k = 0; k < C.count; ++k) if (cfg_nth(&C, k)->state == CFG_ST_PENDING) pend++;
	CHECK(pend <= 1 && ((C.pending >= 0) == (pend == 1)), "seed %llu paso %d: a lo sumo UN pendiente y c->pending lo refleja (%u, %d)", (unsigned long long)seed, step, pend, C.pending);
	if (C.pending < 0) {
		/* en reposo lo vivo es EXACTAMENTE lo que dice el STO */
		int ex; uint64_t v;
		v = sto_value(CFG_PARAM_PERSONA, 0, &ex); CHECK(!ex || v == F.persona, "seed %llu paso %d: reposo, persona STO %llu != vivo %llu", (unsigned long long)seed, step, (unsigned long long)v, (unsigned long long)F.persona);
		v = sto_value(CFG_PARAM_EGRESS, 0, &ex);  CHECK(!ex || v == F.egress, "seed %llu paso %d: reposo, egreso STO %llu != vivo %llu", (unsigned long long)seed, step, (unsigned long long)v, (unsigned long long)F.egress);
		for (uint64_t k = 1; k <= 4; ++k) { v = sto_value(CFG_PARAM_TIER, k, &ex); CHECK(!ex || v == F.tier[k], "seed %llu paso %d: reposo, tier %llu STO %llu != vivo %llu", (unsigned long long)seed, step, (unsigned long long)k, (unsigned long long)v, (unsigned long long)F.tier[k]); }
		/* reproducir el journal da el estado persistente vivo */
		uint64_t p = init_persona, e = init_egress;
		for (unsigned i = 0; i < nJ; ++i) for (unsigned j = 0; j < J[i].n; ++j) { if (J[i].item[j].param == CFG_PARAM_PERSONA) p = J[i].item[j].new_v; if (J[i].item[j].param == CFG_PARAM_EGRESS) e = J[i].item[j].new_v; }
		CHECK(p == F.persona && e == F.egress, "seed %llu paso %d: el journal reproduce persona %llu/%llu egreso %llu/%llu", (unsigned long long)seed, step, (unsigned long long)p, (unsigned long long)F.persona, (unsigned long long)e, (unsigned long long)F.egress);
	} else {
		const cfg_txn_t *t = &C.ledger[C.pending];
		for (unsigned i = 0; i < t->n; ++i) {
			uint64_t v = 0; b_read(NULL, t->item[i].param, t->item[i].key, &v);
			CHECK(v == t->item[i].new_v, "seed %llu paso %d: con un pendiente, lo vivo es lo NUEVO", (unsigned long long)seed, step);
			int ex; uint64_t sv = sto_value(t->item[i].param, t->item[i].key, &ex);
			CHECK(ex && sv == t->item[i].new_v, "seed %llu paso %d: con un pendiente, el STO ya tiene lo CONFIRMADO en PREPARE (%llu vs %llu)", (unsigned long long)seed, step, (unsigned long long)sv, (unsigned long long)t->item[i].new_v);
		}
	}
	for (unsigned k = 0; k < C.count; ++k) {
		const cfg_txn_t *t = cfg_nth(&C, k);
		if (t->kind == CFG_KIND_REVERT) { const cfg_txn_t *o = cfg_find(&C, t->link); CHECK(!o || (o->state == CFG_ST_REVERTED && o->link == t->id), "seed %llu paso %d: un REVERT apunta a una txn REVERTIDA que lo apunta", (unsigned long long)seed, step); }
	}
}

static void random_run(uint64_t seed, int steps)
{
	setup(1);
	g_rng = seed * 0x9E3779B97F4A7C15ULL + 7;
	const uint64_t ip = F.persona, ie = F.egress;
	for (int step = 0; step < steps; ++step) {
		const unsigned op = rnd() % 100;
		const cfg_txn_t *t = NULL;
		F.live_sessions = (rnd() % 3) == 0;
		if (op < 38) {
			cfg_change_t ch[3]; unsigned n = 1 + rnd() % 3, m = 0;
			for (unsigned i = 0; i < n; ++i) {
				const unsigned which = rnd() % 3;
				if (which == 0) ch[m++] = CH(CFG_PARAM_PERSONA, 0, (rnd() % 8 == 0) ? 77 : rnd() % 4);
				else if (which == 1) ch[m++] = CH(CFG_PARAM_EGRESS, 0, (uint64_t[]){0, 3, 1, 0}[rnd() % 4]);
				else ch[m++] = CH(CFG_PARAM_TIER, 1 + rnd() % 5, rnd() % 4);
				if (rnd() % 6 == 0) { ch[m - 1].has_expect = 1; ch[m - 1].expect = rnd() % 3; }
			}
			F.fail_apply_nth = (rnd() % 10 == 0) ? (int)(F.apply_calls + 1 + rnd() % 3) : 0;
			F.lying = (rnd() % 25 == 0);
			(void)prep(ch, m, (rnd() & 1) ? CFG_F_FORCE : 0, (rnd() % 3) ? 0 : 1000 + rnd() % 4000, &t);
			F.fail_apply_nth = 0; F.lying = 0;
		} else if (op < 62) {
			j_fail = (rnd() % 8 == 0);
			(void)cfg_commit(&C, C.pending >= 0 ? C.ledger[C.pending].id : 1 + rnd() % 10, NOW, &t);
			j_fail = 0;
		} else if (op < 72) {
			(void)cfg_rollback(&C, C.pending >= 0 ? C.ledger[C.pending].id : 1 + rnd() % 10, NOW, &t);
		} else if (op < 82) {
			NOW += rnd() % 9000;
			cfg_tick(&C, NOW);
		} else {
			const cfg_txn_t *pick = C.count ? cfg_nth(&C, rnd() % C.count) : NULL;
			(void)cfg_revert(&C, pick ? pick->id : 1, NOW, &t);
		}
		invariants(step, seed, ip, ie);
		if (g_fail > 30) return;
	}
}

int main(void)
{
	test_ciclo_basico();
	test_rollback_y_plazo();
	test_validacion();
	test_ocupado();
	test_cas();
	test_fallo_a_mitad_de_apply();
	test_verificacion();
	test_alineado_con_lo_vivo();
	test_revert_en_orden_y_conflictos();
	test_rollback_no_pisa_lo_ajeno();
	test_fallos_del_commit();
	test_objetivo_desaparece();
	test_anillo_del_ledger();
	test_seed();
	for (uint64_t seed = 1; seed <= 40; ++seed) random_run(seed, 1200);
	printf("mgmt_cfg_unit: %d comprobaciones · %d fallas\n", g_pass + g_fail, g_fail);
	return g_fail ? 1 : 0;
}

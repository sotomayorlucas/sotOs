/*
 * mgmt_cfg.c -- el lado de orch de las transacciones de configuracion del engano (Fase 6): el backend REAL del motor (src/orch/mgmt_cfg_core.c), su cliente
 * del servidor STO por IPC, y el despachador de las operaciones CFG_* del canal de gestion.
 *
 * El motor es C puro y esta probado en el host contra el registro STO real (tools/mgmt-cfg-gate.sh).  Aca esta lo que NO se puede probar en el host: el sistema
 * vivo (persona, politica de egreso, nivel de un sotbox) y el IPC.  Por eso esto es deliberadamente delgado: traduce, no decide.
 *
 *   - Las LECTURAS (CFG_GET, CFG_HISTORY, CFG_TXN) llegan con el badge de solo lectura de mgmtd.
 *   - Las ESCRITURAS (PREPARE, COMMIT, ROLLBACK, REVERT) solo se atienden si llegan con MGMT_BADGE_ORCH_W, que el kernel estampa y que existe unicamente si el despliegue
 *     pidio la escritura (fw_cfg `opt/sotos/mgmt_write`).  Con el badge de lectura devuelven DENIED, igual que las operaciones CONTROL de sotabi.
 *   - No imprime en el camino de atencion: es un camino que el atacante podria medir (T5 de docs/management-plane.md).  Los cambios de nivel SI imprimen, como cualquier
 *     cambio de nivel (lucas_set_tier es el unico punto de paso); son decisiones del operador, poco frecuentes.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sot/ipc.h>
#include <sot/types.h>
#include <lucas/clock.h>
#include <lucas/persona_session.h>
#include <libsot/sot_session.h>
#include <sotfs/wal.h>
#include <sto/protocol.h>
#include <sto/status.h>
#include <mgmt/mgmt.h>
#include <mgmt/ro_wire.h>
#include <mgmt/cfg_wire.h>
#include "mgmt_cfg_core.h"

extern sot_cap_t orch_get_sto_ep(void);
extern int  orch_persona_pin_get(void);
extern void lucas_net_policy_set(int);
extern int  lucas_net_policy_get(void);
extern void lucas_egress_guarded_set(int);
extern int  lucas_egress_enforce(void);
extern int  lucas_egress_guarded_get(void);
extern int  orch_tier_lookup(uint32_t display_pid, int *tier, int *operator_owned);
extern int  orch_tier_set_operator(uint32_t display_pid, int tier);
extern int  fwcfg_read_file(const char *name, char *buf, unsigned long cap);
extern void backends_sotfs_ensure_init(void);	/* src/lucas/backends_sotfs.c */

#define PERSONA_AUTO 0xFFFFu

_Static_assert(CFG_MAX_PARAMS == CW_MAX_ITEMS, "el cable y el motor tienen que coincidir en cuantos cambios entran en una transaccion");

static cfg_t     g_cfg;
static int       g_ready;			/* 1 = el motor existe (escritura habilitada y el STO responde) */
static uint64_t  g_journaled;
static uint32_t  g_boot_drift;

static uint64_t now_ms(void)
{
	int64_t s = 0, n = 0;
	lucas_now_monotonic(&s, &n);
	return (uint64_t)s * 1000u + (uint64_t)n / 1000000u;
}

static unsigned live_sessions(void)
{
	static struct sot_session ses[SOT_SESSION_MAX];
	const int n = sot_session_list(ses, SOT_SESSION_MAX);
	return n > 0 ? (unsigned)n : 0u;
}

/* ── el cliente del servidor STO (include/sto/protocol.h) ─────────────────────────────────────────────────────────── */

static uint64_t x_begin(void *ctx)
{
	(void)ctx;
	const sot_cap_t ep = orch_get_sto_ep();
	sot_msg_t m;
	if (ep == 0) return 0;
	sot_msg_init(&m, STO_OP_BEGIN);
	sot_msg_call(ep, &m);
	return sot_msg_get(&m, 0);
}

static int x_get(void *ctx, uint64_t tx, uint64_t obj, int *ex, uint64_t *ver, uint64_t *val)
{
	(void)ctx;
	const sot_cap_t ep = orch_get_sto_ep();
	sot_msg_t m;
	if (ep == 0) return STO_PROTOCOL;
	sot_msg_init(&m, STO_OP_GET);
	sot_msg_put(&m, tx);
	sot_msg_put(&m, obj);
	sot_msg_call(ep, &m);
	const int st = (int)sot_msg_get(&m, 0);
	if (st != STO_OK) return st;
	*ex = sot_msg_get(&m, 1) != 0;
	*ver = sot_msg_get(&m, 2);
	*val = sot_msg_get(&m, 4);
	return STO_OK;
}

static int x_put(void *ctx, uint64_t tx, uint64_t obj, uint64_t val)
{
	(void)ctx;
	const sot_cap_t ep = orch_get_sto_ep();
	sot_msg_t m;
	if (ep == 0) return STO_PROTOCOL;
	sot_msg_init(&m, STO_OP_PUT);
	sot_msg_put(&m, tx);
	sot_msg_put(&m, obj);
	sot_msg_put(&m, 1);
	sot_msg_put(&m, val);
	sot_msg_call(ep, &m);
	return (int)sot_msg_get(&m, 0);
}

static int x_commit(void *ctx, uint64_t tx, uint64_t *seq)
{
	(void)ctx;
	const sot_cap_t ep = orch_get_sto_ep();
	sot_msg_t m;
	if (ep == 0) return STO_PROTOCOL;
	sot_msg_init(&m, STO_OP_COMMIT);
	sot_msg_put(&m, tx);
	sot_msg_call(ep, &m);
	*seq = m.len > 1 ? sot_msg_get(&m, 1) : 0;		/* un servidor v3 no devuelve commit_seq: no sirve para esto, pero no se rompe */
	return (int)sot_msg_get(&m, 0);
}

static void x_rollback(void *ctx, uint64_t tx)
{
	(void)ctx;
	const sot_cap_t ep = orch_get_sto_ep();
	sot_msg_t m;
	if (ep == 0) return;
	sot_msg_init(&m, STO_OP_ROLLBACK);			/* sin respuesta: se envia, no se llama */
	sot_msg_put(&m, tx);
	sot_msg_send(ep, &m);
}

static int x_undo(void *ctx, uint64_t target, uint64_t *seq)
{
	(void)ctx;
	const sot_cap_t ep = orch_get_sto_ep();
	sot_msg_t m;
	if (ep == 0) return STO_PROTOCOL;
	sot_msg_init(&m, STO_OP_UNDO);
	sot_msg_put(&m, target);
	sot_msg_call(ep, &m);
	*seq = m.len > 1 ? sot_msg_get(&m, 1) : 0;
	return (int)sot_msg_get(&m, 0);
}

/* ── el backend: el sistema VIVO ──────────────────────────────────────────────────────────────────────────────────── */

static uint64_t egress_live(void)
{
	if (!lucas_net_policy_get()) return 0;
	return lucas_egress_guarded_get() ? 3 : 1;
}

static int b_validate(void *ctx, const cfg_change_t *c, unsigned flags, int restore, uint32_t *warn)
{
	(void)ctx;
	const int force = (flags & CFG_F_FORCE) != 0;
	switch (c->param) {
	case CFG_PARAM_PERSONA: {
		if (c->key != 0) return MGMT_E_BADARGS;
		if (c->value != PERSONA_AUTO && c->value >= (uint64_t)lucas_persona_count()) return MGMT_E_BADARGS;	/* el tope sale del catalogo, no de un numero escrito aca */
		if (live_sessions() > 0) {
			/* Cambiar la persona mueve los HECHOS globales al instante (/etc/hosts, el desfase de reloj...), y una sesion viva que ya vio otra cosa lo nota. */
			*warn |= CFG_W_LIVE_SESSIONS;
			if (!force && !restore) return MGMT_E_REFUSED;
		}
		return MGMT_OK;
	}
	case CFG_PARAM_EGRESS:
		if (c->key != 0) return MGMT_E_BADARGS;
		/* Abrir el egreso TOTAL (1) no se puede desde el plano de gestion: «dev only · not engagement-safe». Devolver un valor que YA estaba (un revert) si. */
		if (c->value == 1) return restore ? MGMT_OK : MGMT_E_REFUSED;
		if (c->value != 0 && c->value != 3) return MGMT_E_BADARGS;
		if (c->value == 3) {
			*warn |= CFG_W_REAL_EGRESS;		/* guarded deja salir DNS REAL (puerto 53, a los resolvedores de sotOs) */
			if (!force && !restore) return MGMT_E_REFUSED;
		}
		return MGMT_OK;
	case CFG_PARAM_TIER: {
		int tier = 0, op = 0;
		if (c->key == 0 || c->key > 0xFFFFFFFFu) return MGMT_E_BADARGS;
		if (orch_tier_lookup((uint32_t)c->key, &tier, &op) != 0) return MGMT_E_NOTFOUND;
		if (op) return MGMT_E_REFUSED;		/* las shells del operador y los procesos de sistema no se tocan */
		if (c->value > 2) return MGMT_E_BADARGS;	/* el nivel 3 es el egreso real de ESA caja: no se da desde aca */
		if (c->value < (uint64_t)tier) {
			*warn |= CFG_W_DOWNGRADE;
			if (!force && !restore) return MGMT_E_REFUSED;
		}
		return MGMT_OK;
	}
	}
	return MGMT_E_BADARGS;
}

static int b_read(void *ctx, uint32_t param, uint64_t key, uint64_t *value)
{
	(void)ctx;
	switch (param) {
	case CFG_PARAM_PERSONA: { const int pin = orch_persona_pin_get(); *value = pin < 0 ? PERSONA_AUTO : (uint64_t)pin; return 0; }
	case CFG_PARAM_EGRESS:  *value = egress_live(); return 0;
	case CFG_PARAM_TIER: {
		int tier = 0, op = 0;
		if (key == 0 || key > 0xFFFFFFFFu || orch_tier_lookup((uint32_t)key, &tier, &op) != 0) return -1;
		*value = (uint64_t)tier;
		return 0;
	}
	}
	return -1;
}

static int b_apply(void *ctx, uint32_t param, uint64_t key, uint64_t value)
{
	(void)ctx;
	switch (param) {
	case CFG_PARAM_PERSONA:
		/* sot_persona_apply mueve el pin y los hechos (una sola definicion, la de `sotctl persona set`).  1 = pin puesto pero sin hechos declarativos: no es un fallo. */
		return sot_persona_apply(value == PERSONA_AUTO ? -1 : (int)value) < 0 ? -1 : 0;
	case CFG_PARAM_EGRESS:
		if (value != 0 && value != 1 && value != 3) return -1;	/* 1 (abierta) solo llega por un revert */
		lucas_net_policy_set(value != 0);
		lucas_egress_guarded_set(value == 3);
		(void)lucas_egress_enforce();				/* y corta lo que ya estaba abierto y ahora no podria */
		return 0;
	case CFG_PARAM_TIER:
		return orch_tier_set_operator((uint32_t)key, (int)value) == 0 ? 0 : 1;
	}
	return -1;
}

static int b_persistent(void *ctx, uint32_t param) { (void)ctx; return param == CFG_PARAM_PERSONA || param == CFG_PARAM_EGRESS; }

/* El journal: un registro CONFIG en el WAL de sotfs por cada transaccion CONFIRMADA (o revertida) que toco un parametro persistente.  Lleva el estado ENTERO de lo
 * persistente (persona y egreso, leidos VIVOS en este instante), no el delta de la transaccion: el mas nuevo basta para restaurar y la compactacion del WAL solo tiene que
 * conservar los ultimos.  Si el WAL no lo acepta, el motor DESHACE la transaccion (no se deja confirmado algo que un reinicio olvidaria). */
static int j_write(void *ctx, const cfg_journal_rec_t *rec)
{
	(void)ctx;
	sotfs_wal_payload_config_t p;
	uint64_t v = 0;
	memset(&p, 0, sizeof p);
	p.cfg_id = rec->id; p.sto_seq = rec->sto_seq; p.kind = rec->kind;
	if (b_read(NULL, CFG_PARAM_PERSONA, 0, &v) == 0) p.persona = v;
	if (b_read(NULL, CFG_PARAM_EGRESS, 0, &v) == 0) p.egress = v;
	if (sotfs_wal_log_config(&p) != 0) return -1;
	g_journaled++;
	return 0;
}

/* Al arrancar con la escritura habilitada: la persona que se dejo confirmada vuelve a aplicarse (es parte del despliegue GESTIONADO: el operador la fijo y la confirmo).
 * El EGRESO NO: es una decision de despliegue (fw_cfg, o apagado por defecto) y nada que se haya persistido la cambia en silencio; si difiere, se avisa y se expone
 * en CFG_GET (`boot_drift`).  Con la escritura DESHABILITADA este codigo no corre: lo persistido se ignora. */
static void restore_from_wal(void)
{
	sotfs_wal_payload_config_t last;
	uint32_t n = 0;
	if (sotfs_wal_last_config(&last, &n) != 0) {
		printf("[orch] mgmt: no hay configuracion persistida en el WAL · se arranca con lo del despliegue\n");
		return;
	}
	if (last.persona == PERSONA_AUTO || last.persona < (uint64_t)lucas_persona_count()) {
		const int rc = sot_persona_apply(last.persona == PERSONA_AUTO ? -1 : (int)last.persona);
		printf("[orch] mgmt: persona RESTAURADA del WAL (transaccion #%lu de un arranque anterior, %u registro(s)): %s%lu%s\n", (unsigned long)last.cfg_id, n,
		       last.persona == PERSONA_AUTO ? "round-robin" : "indice ", last.persona == PERSONA_AUTO ? 0ul : (unsigned long)last.persona,
		       rc > 0 ? " (sin hechos declarativos)" : "");
	} else {
		printf("[orch] mgmt: la persona persistida (%lu) ya no esta en el catalogo · IGNORADA\n", (unsigned long)last.persona);
	}
	const uint64_t cur = egress_live();
	if (last.egress != cur) {
		g_boot_drift |= 1u;
		printf("[orch] mgmt: el egreso persistido en el WAL (%lu) difiere del de este arranque (%lu) y NO se aplica · el despliegue manda\n", (unsigned long)last.egress, (unsigned long)cur);
	}
}

/* ── arranque ─────────────────────────────────────────────────────────────────────────────────────────────────────── */

int orch_cfg_enabled(void) { return g_ready; }

/* Habilita la escritura: crea el motor y alinea el STO con lo vivo.  -1 si no hay servidor STO (entonces no hay escritura: falla cerrada). */
int orch_cfg_start(void)
{
	if (g_ready) return 0;
	if (orch_get_sto_ep() == 0) return -1;
	/* El WAL se inicializa perezosamente (al primer acceso al FS del senuelo).  La configuracion persistente necesita que este arriba YA: para restaurarla ahora y para
	 * journalear cada confirmacion (con el WAL sin inicializar el journal falla y el motor, con razon, deshace el cambio). */
	backends_sotfs_ensure_init();
	const cfg_backend_t be = { NULL, b_validate, b_read, b_apply, b_persistent };
	const cfg_sto_t st = { NULL, x_begin, x_get, x_put, x_commit, x_rollback, x_undo };
	cfg_init(&g_cfg, &be, &st, j_write, NULL);
	restore_from_wal();
	uint64_t v = 0;
	if (b_read(NULL, CFG_PARAM_PERSONA, 0, &v) == 0 && cfg_seed(&g_cfg, CFG_PARAM_PERSONA, 0, v) != MGMT_OK) return -1;
	if (b_read(NULL, CFG_PARAM_EGRESS, 0, &v) == 0 && cfg_seed(&g_cfg, CFG_PARAM_EGRESS, 0, v) != MGMT_OK) return -1;
	g_ready = 1;
	return 0;
}

/* Lo llama orch_mgmt_poll en cada pasada que atiende: vence el pendiente que el host no confirmo. */
void orch_cfg_tick(void)
{
	if (g_ready && g_cfg.pending >= 0) cfg_tick(&g_cfg, now_ms());
}

/* ── armado de respuestas ─────────────────────────────────────────────────────────────────────────────────────────── */

static void rsp_begin(sot_msg_t *r, uint32_t status)
{
	memset(r, 0, sizeof *r);			/* ninguna palabra queda sin fijar: no se filtra la pila de orch */
	sot_msg_init(r, status);
}

static void fill_view(sot_msg_t *r, const cfg_txn_t *t, uint32_t warn)
{
	sot_msg_set(r, CW_TX_WARN, t ? t->warn : warn);
	if (!t) { sot_msg_set(r, CW_TX_N, 0); return; }
	sot_msg_set(r, CW_TX_ID, t->id);
	sot_msg_set(r, CW_TX_STATE, t->state);
	sot_msg_set(r, CW_TX_KIND, t->kind);
	sot_msg_set(r, CW_TX_LINK, t->link);
	sot_msg_set(r, CW_TX_STO_TX, t->sto_tx);
	sot_msg_set(r, CW_TX_STO_SEQ, t->sto_seq);
	sot_msg_set(r, CW_TX_T_MS, t->t_ms);
	sot_msg_set(r, CW_TX_DEADLINE_MS, t->state == CFG_ST_PENDING ? t->deadline_ms : 0);
	sot_msg_set(r, CW_TX_SKIPPED, t->skipped);
	sot_msg_set(r, CW_TX_N, t->n);
	for (unsigned i = 0; i < t->n; ++i) {
		const unsigned b = CW_TX_ITEMS + i * CW_TX_ITEM_WORDS;
		sot_msg_set(r, b + 0, t->item[i].param);
		sot_msg_set(r, b + 1, t->item[i].key);
		sot_msg_set(r, b + 2, t->item[i].old_v);
		sot_msg_set(r, b + 3, t->item[i].new_v);
	}
}

static void do_get(sot_msg_t *r)
{
	uint64_t v = 0;
	rsp_begin(r, MGMT_OK);
	(void)b_read(NULL, CFG_PARAM_PERSONA, 0, &v);
	sot_msg_set(r, CW_GET_PERSONA, v);
	sot_msg_set(r, CW_GET_PERSONA_COUNT, (uint64_t)lucas_persona_count());
	sot_msg_set(r, CW_GET_EGRESS, egress_live());
	sot_msg_set(r, CW_GET_SESSIONS, live_sessions());
	sot_msg_set(r, CW_GET_PENDING, (g_ready && g_cfg.pending >= 0) ? g_cfg.ledger[g_cfg.pending].id : 0);
	sot_msg_set(r, CW_GET_BOOT_DRIFT, g_boot_drift);
	sot_msg_set(r, CW_GET_WRITE_ENABLED, g_ready ? 1u : 0u);
	sot_msg_set(r, CW_GET_LEDGER, g_ready ? g_cfg.count : 0u);
	sot_msg_set(r, CW_GET_JOURNALED, g_journaled);
}

static void do_history(sot_msg_t *r, uint64_t cursor)
{
	const unsigned per_page = (SOT_MSG_WORDS - RO_PAGE_HDR) / CW_H_ROW_WORDS;
	const unsigned total = g_ready ? g_cfg.count : 0u;
	unsigned n = 0;
	if (cursor > total) cursor = total;
	rsp_begin(r, MGMT_OK);
	for (unsigned k = (unsigned)cursor; k < total && n < per_page; ++k, ++n) {
		const cfg_txn_t *t = cfg_nth(&g_cfg, k);
		const unsigned b = RO_PAGE_HDR + n * CW_H_ROW_WORDS;
		sot_msg_set(r, b + CW_H_ID, t->id);
		sot_msg_set(r, b + CW_H_STATE, t->state);
		sot_msg_set(r, b + CW_H_KIND, t->kind);
		sot_msg_set(r, b + CW_H_LINK, t->link);
		sot_msg_set(r, b + CW_H_STO_SEQ, t->sto_seq);
		sot_msg_set(r, b + CW_H_T_MS, t->t_ms);
		sot_msg_set(r, b + CW_H_WARN, t->warn);
		sot_msg_set(r, b + CW_H_SKIPPED, t->skipped);
		sot_msg_set(r, b + CW_H_N, t->n);
	}
	sot_msg_set(r, 0, total);
	sot_msg_set(r, 1, cursor);
	sot_msg_set(r, 2, n);
}

static void do_prepare(const sot_msg_t *m, sot_msg_t *r)
{
	const uint64_t n = sot_msg_get(m, CW_PREP_N);
	cfg_change_t ch[CFG_MAX_PARAMS];
	const cfg_txn_t *t = NULL;
	if (n == 0 || n > CFG_MAX_PARAMS || m->len < CW_PREP_ITEMS + n * CW_PREP_ITEM_WORDS) { rsp_begin(r, MGMT_E_BADARGS); fill_view(r, NULL, 0); return; }
	for (unsigned i = 0; i < n; ++i) {
		const unsigned b = CW_PREP_ITEMS + i * CW_PREP_ITEM_WORDS;
		const uint64_t param = sot_msg_get(m, b);
		memset(&ch[i], 0, sizeof ch[i]);
		if (param > 0xFFu) { rsp_begin(r, MGMT_E_BADARGS); fill_view(r, NULL, 0); return; }
		ch[i].param = (uint32_t)param;
		ch[i].key = sot_msg_get(m, b + 1);
		ch[i].value = sot_msg_get(m, b + 2);
		ch[i].has_expect = sot_msg_get(m, b + 3) != 0;
		ch[i].expect = sot_msg_get(m, b + 4);
	}
	const int rc = cfg_prepare(&g_cfg, ch, (unsigned)n, (unsigned)(sot_msg_get(m, CW_PREP_FLAGS) & CFG_F_FORCE), sot_msg_get(m, CW_PREP_TTL), now_ms(), &t);
	rsp_begin(r, (uint32_t)rc);
	fill_view(r, rc == MGMT_OK ? t : NULL, g_cfg.last_warn);
}

/* Atiende una operacion CFG_*.  Devuelve 1 si `m->label` era una (y `r` esta lista para responder), 0 si no es de este modulo.
 * `can_write` = el mensaje llego con MGMT_BADGE_ORCH_W. */
int orch_cfg_handle(const sot_msg_t *m, sot_msg_t *r, int can_write)
{
	const uint64_t op = m->label;
	const int is_write = MGMT_OP_IS_WRITE(op);
	if (!is_write && op != MGMT_OP_CFG_GET && op != MGMT_OP_CFG_HISTORY && op != MGMT_OP_CFG_TXN) return 0;
	if (is_write && !can_write) { rsp_begin(r, MGMT_E_DENIED); return 1; }	/* falta la CAPACIDAD, no un permiso */
	switch (op) {
	case MGMT_OP_CFG_GET:     do_get(r); return 1;
	case MGMT_OP_CFG_HISTORY: do_history(r, sot_msg_get(m, 0)); return 1;
	case MGMT_OP_CFG_TXN: {
		const cfg_txn_t *t = g_ready ? cfg_find(&g_cfg, sot_msg_get(m, 0)) : NULL;
		rsp_begin(r, t ? MGMT_OK : MGMT_E_NOTFOUND);
		fill_view(r, t, 0);
		return 1;
	}
	}
	if (!g_ready) { rsp_begin(r, MGMT_E_DENIED); fill_view(r, NULL, 0); return 1; }	/* con el badge de escritura pero sin motor (el STO no responde): falla cerrada */
	const cfg_txn_t *t = NULL;
	int rc = MGMT_E_BADOP;
	switch (op) {
	case MGMT_OP_CFG_PREPARE:  do_prepare(m, r); return 1;
	case MGMT_OP_CFG_COMMIT:   rc = cfg_commit(&g_cfg, sot_msg_get(m, 0), now_ms(), &t);   break;
	case MGMT_OP_CFG_ROLLBACK: rc = cfg_rollback(&g_cfg, sot_msg_get(m, 0), now_ms(), &t); break;
	case MGMT_OP_CFG_REVERT:   rc = cfg_revert(&g_cfg, sot_msg_get(m, 0), now_ms(), &t);   break;
	}
	rsp_begin(r, (uint32_t)rc);
	fill_view(r, t, g_cfg.last_warn);
	return 1;
}

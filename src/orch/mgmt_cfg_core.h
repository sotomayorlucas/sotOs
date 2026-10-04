/*
 * mgmt_cfg_core.h -- el MOTOR de transacciones de configuracion del engano (Fase 6).
 *
 * C puro: sin libc mas alla de <string.h>, sin asignacion, sin E/S, sin IPC.  Lo que toca el mundo entra por tres interfaces:
 *
 *   cfg_backend_t   el sistema VIVO (persona, politica de egreso, nivel de un sotbox): validar, leer, aplicar.
 *   cfg_sto_t       el servidor STO (begin/get/put/commit/rollback/undo): la fuente de verdad de lo CONFIRMADO, con imagen anterior y deshacer.
 *   cfg_journal_fn  la persistencia (un registro WAL por transaccion confirmada que toque un parametro persistente).
 *
 * En orch las tres son reales (src/orch/mgmt_cfg.c); en src/test/mgmt_cfg_unit son el REGISTRO STO REAL (src/sto/registry.c, enlazado tal cual)
 * y un backend falso.  Por eso lo que se prueba aca es el mismo codigo que corre en el guest.
 *
 * El ciclo, que es el que pide el roadmap (validar -> aplicar -> commit o rollback):
 *
 *   PREPARE   valida TODO sin tocar nada; lee los valores vivos; si el STO no coincide con lo vivo lo alinea (una tx de base); abre una tx STO,
 *             deja los valores nuevos en etapa, los APLICA al sistema vivo, los RELEE para verificar y CONFIRMA la tx en el STO (OCC + instalacion
 *             todo-o-nada).  Queda PENDIENTE de la confirmacion del host, con un plazo.  La tx STO NO se deja abierta durante el plazo: una tx activa
 *             impide vaciar el commit_log del STO, y las confirmaciones de sotfs (que comparten el servidor) terminarian en STO_QUOTA.
 *   COMMIT    la confirmacion del HOST: journalea los parametros persistentes (un reinicio los recuerda) y pasa a CONFIRMADA.
 *   ROLLBACK  restaura lo vivo (solo lo que sigue siendo lo que PREPARE dejo: si otro lo cambio, no se pisa) y DESHACE la tx en el STO (STO_OP_UNDO).
 *   plazo     un PENDIENTE que el host no confirma antes de vencer se revierte SOLO (como un «commit confirmed»): si el daemon cae a mitad de un
 *             cambio, el engano no se queda a medias, y como nunca se journaleo, un reinicio tampoco lo recuerda.
 *   REVERT    deshace una CONFIRMADA: comprueba que lo vivo siga siendo lo que ella dejo, hace STO_OP_UNDO (compara versiones: si hay un cambio MAS NUEVO
 *             sobre el mismo parametro, conflicto) y recien entonces restaura lo vivo.
 */
#ifndef MGMT_CFG_CORE_H
#define MGMT_CFG_CORE_H

#include <stdint.h>
#include <stddef.h>

#define CFG_MAX_PARAMS		8u
#define CFG_LEDGER		16u
#define CFG_TTL_DEFAULT_MS	15000u
#define CFG_TTL_MIN_MS		1000u
#define CFG_TTL_MAX_MS		60000u

enum cfg_param { CFG_PARAM_PERSONA = 1, CFG_PARAM_EGRESS = 2, CFG_PARAM_TIER = 3 };

#define CFG_F_FORCE		1u	/* el llamador confirmo de forma explicita lo que la politica marca como riesgoso */

/* Advertencias que PREPARE devuelve (y que la politica del backend puede convertir en REFUSED si no viene CFG_F_FORCE). */
#define CFG_W_LIVE_SESSIONS	(1u << 0)	/* hay sesiones de atacante vivas */
#define CFG_W_REAL_EGRESS	(1u << 1)	/* el cambio deja salir trafico REAL (DNS, en guarded) */
#define CFG_W_DOWNGRADE		(1u << 2)	/* baja la contencion de un sotbox */
#define CFG_W_BASELINE		(1u << 3)	/* el STO no coincidia con lo vivo (alguien cambio algo por fuera, p. ej. `sotctl`): se alineo antes */

typedef struct {
	uint32_t param;
	uint64_t key;			/* persona/egreso: 0 · tier: el pid que muestra `sotctl process` */
	uint64_t value;
	int      has_expect;		/* comparar-y-cambiar: si esta, el valor VIVO tiene que ser `expect` o es MGMT_E_CONFLICT */
	uint64_t expect;
} cfg_change_t;

typedef struct { uint32_t param; uint64_t key; uint64_t old_v, new_v; } cfg_item_t;

enum cfg_state { CFG_ST_NONE = 0, CFG_ST_PENDING, CFG_ST_COMMITTED, CFG_ST_ROLLED_BACK, CFG_ST_EXPIRED, CFG_ST_FAILED, CFG_ST_REVERTED };
enum cfg_kind  { CFG_KIND_CHANGE = 0, CFG_KIND_REVERT = 1 };

typedef struct {
	uint64_t id;			/* numeracion propia de las transacciones de configuracion, monotona */
	uint64_t sto_tx;		/* la tx STO que la sostiene */
	uint64_t sto_seq;		/* commit_seq de STO (0 si no confirmo) */
	uint32_t state, kind;
	uint64_t link;			/* un REVERT: la txn que revirtio · una REVERTIDA: la txn que la revirtio */
	uint64_t t_ms;			/* cuando se preparo (reloj monotonico del guest) */
	uint64_t deadline_ms;		/* PENDIENTE: cuando vence */
	uint32_t warn;
	uint32_t skipped;		/* bit i = el item i NO se restauro (lo vivo ya no era lo que esta txn dejo, o el objetivo ya no existe) */
	unsigned n;
	cfg_item_t item[CFG_MAX_PARAMS];
} cfg_txn_t;

typedef struct {
	void *ctx;
	/* MGMT_OK, o MGMT_E_BADARGS / NOTFOUND / REFUSED.  `is_restore` = el valor es el que el parametro YA tenia (un revert): la politica «nunca se abre
	 * el egreso total desde el plano de gestion» no se aplica a devolver lo que ya estaba. */
	int  (*validate)(void *ctx, const cfg_change_t *c, unsigned flags, int is_restore, uint32_t *warn);
	int  (*read)(void *ctx, uint32_t param, uint64_t key, uint64_t *value);	/* 0 = ok; <0 = no existe */
	int  (*apply)(void *ctx, uint32_t param, uint64_t key, uint64_t value);	/* 0 = ok; 1 = el objetivo ya no existe (se omite); <0 = fallo */
	int  (*persistent)(void *ctx, uint32_t param);				/* 1 = se journalea (sobrevive al reinicio) */
} cfg_backend_t;

/* Los codigos de retorno de `get/put/commit/undo` son los de enum sto_status (include/sto/status.h). */
typedef struct {
	void *ctx;
	uint64_t (*begin)(void *ctx);						/* id de tx, o 0 */
	int  (*get)(void *ctx, uint64_t tx, uint64_t obj, int *exists, uint64_t *ver, uint64_t *val);
	int  (*put)(void *ctx, uint64_t tx, uint64_t obj, uint64_t val);
	int  (*commit)(void *ctx, uint64_t tx, uint64_t *seq);
	void (*rollback)(void *ctx, uint64_t tx);
	int  (*undo)(void *ctx, uint64_t target_tx, uint64_t *seq);
} cfg_sto_t;

typedef struct {
	uint64_t id, sto_tx, sto_seq;
	uint32_t kind;
	unsigned n;
	cfg_item_t item[CFG_MAX_PARAMS];	/* solo los parametros PERSISTENTES; new_v es lo que queda vivo tras esta transaccion */
} cfg_journal_rec_t;
typedef int (*cfg_journal_fn)(void *ctx, const cfg_journal_rec_t *rec);	/* 0 = ok */

typedef struct {
	cfg_backend_t be;
	cfg_sto_t     sto;
	cfg_journal_fn journal;
	void         *journal_ctx;
	cfg_txn_t     ledger[CFG_LEDGER];	/* anillo; la mas nueva esta en head-1 */
	unsigned      head, count;
	int           pending;			/* indice en `ledger` del pendiente, o -1 */
	uint64_t      next_id;
	uint32_t      last_warn;		/* las advertencias del ULTIMO prepare, tambien si fue rechazado: asi se explica un REFUSED */
} cfg_t;

void cfg_init(cfg_t *c, const cfg_backend_t *be, const cfg_sto_t *sto, cfg_journal_fn journal, void *journal_ctx);

/* Todas devuelven MGMT_OK o un MGMT_E_* (include/mgmt/mgmt.h).  `now_ms` es el reloj MONOTONICO del guest; cada llamada primero vence lo que haya vencido. */
int  cfg_prepare(cfg_t *c, const cfg_change_t *ch, unsigned n, unsigned flags, uint64_t ttl_ms, uint64_t now_ms, const cfg_txn_t **out);
int  cfg_commit(cfg_t *c, uint64_t id, uint64_t now_ms, const cfg_txn_t **out);
int  cfg_rollback(cfg_t *c, uint64_t id, uint64_t now_ms, const cfg_txn_t **out);	/* idempotente: ya revertida o vencida es MGMT_OK */
int  cfg_revert(cfg_t *c, uint64_t id, uint64_t now_ms, const cfg_txn_t **out);
void cfg_tick(cfg_t *c, uint64_t now_ms);						/* vence el pendiente cuyo plazo paso */

/* Arranque: alinea el STO con un valor ya vivo (o restaurado del WAL) con una tx de base; no deja entrada en el ledger. */
int  cfg_seed(cfg_t *c, uint32_t param, uint64_t key, uint64_t value);

const cfg_txn_t *cfg_nth(const cfg_t *c, unsigned k);		/* 0 = la mas nueva */
const cfg_txn_t *cfg_find(const cfg_t *c, uint64_t id);

/* El objeto STO de un parametro (la forma en que el motor y las pruebas se ponen de acuerdo). */
static inline uint64_t cfg_obj_of(uint32_t param, uint64_t key) { return ((uint64_t)param << 32) | (key & 0xFFFFFFFFu); }

#endif /* MGMT_CFG_CORE_H */

/*
 * cfg_wire.h -- el cable de la Fase 6 (escritura transaccional) entre mgmtd y orch.  Mismo estilo que ro_wire.h: palabras de 64 bits en un sot_msg_t.
 *
 * Peticion:  label = MGMT_OP_CFG_* ; las palabras segun la op (abajo).
 * Respuesta: label = enum mgmt_status ; las palabras segun la op.
 *
 * Capacidades: MGMT_BADGE_ORCH (solo lectura, la de siempre) llega a CFG_GET / CFG_HISTORY / CFG_TXN.  Las operaciones de ESCRITURA (PREPARE, COMMIT,
 * ROLLBACK, REVERT) solo las atiende orch si llegan con MGMT_BADGE_ORCH_W, un badge que existe unicamente si el despliegue pidio la escritura
 * (fw_cfg `opt/sotos/mgmt_write`): sin esa capacidad mgmtd no tiene como enviarlas y orch las contesta DENIED.  El kernel estampa el badge; no se forja.
 */
#ifndef MGMT_CFG_WIRE_H
#define MGMT_CFG_WIRE_H

#include <stdint.h>

#define MGMT_BADGE_ORCH_W	0xA012u		/* 0xA010 es el de solo lectura, 0xA011 el observador del STO */

#define CW_MAX_ITEMS		8u		/* cambios por transaccion (= CFG_MAX_PARAMS de src/orch/mgmt_cfg_core.h; mgmt_cfg.c lo comprueba al compilar) */

/* ── CFG_PREPARE ─ w[0]=flags (bit0 = force) · w[1]=ttl_ms (0 = por defecto) · w[2]=n · luego n items de CW_PREP_ITEM_WORDS ──────────────────────────── */
enum { CW_PREP_FLAGS = 0, CW_PREP_TTL = 1, CW_PREP_N = 2, CW_PREP_ITEMS = 3 };
#define CW_PREP_ITEM_WORDS	5u		/* param, key, value, has_expect, expect */

/* ── CFG_COMMIT / CFG_ROLLBACK / CFG_REVERT / CFG_TXN ─ w[0]=id de la transaccion de configuracion ───────────────────────────────────────────────────── */

/* ── la VISTA de una transaccion (respuesta de PREPARE, COMMIT, ROLLBACK, REVERT y TXN) ───────────────────────────────────────────────────────────── */
enum {
	CW_TX_ID = 0, CW_TX_STATE, CW_TX_KIND, CW_TX_LINK, CW_TX_STO_TX, CW_TX_STO_SEQ, CW_TX_T_MS, CW_TX_DEADLINE_MS, CW_TX_WARN, CW_TX_SKIPPED,
	CW_TX_N,
	CW_TX_ITEMS				/* desde aca, n items de CW_TX_ITEM_WORDS */
};
#define CW_TX_ITEM_WORDS	4u		/* param, key, old, new */

/* ── CFG_GET ─ el estado VIVO ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────── */
enum {
	CW_GET_PERSONA = 0,			/* el pin: indice del catalogo, o 0xFFFF = round-robin */
	CW_GET_PERSONA_COUNT,
	CW_GET_EGRESS,				/* 0 off · 3 guarded · 1 abierto (solo se puede LEER: el plano de gestion no lo fija) */
	CW_GET_SESSIONS,			/* sesiones de atacante vivas */
	CW_GET_PENDING,				/* id de la transaccion pendiente, 0 = ninguna */
	CW_GET_BOOT_DRIFT,			/* bit0: el egreso persistido en el WAL difiere del de este arranque y NO se aplico (el despliegue manda) */
	CW_GET_WRITE_ENABLED,
	CW_GET_LEDGER,				/* transacciones en el ledger */
	CW_GET_JOURNALED,			/* registros de configuracion escritos al WAL desde el arranque */
	CW_GET_WORDS
};

/* ── CFG_HISTORY ─ pagina: w[0]=total w[1]=cursor w[2]=filas · filas de CW_H_ROW_WORDS (cabecera de la txn; los items, con CFG_TXN) ─────────────────── */
enum { CW_H_ID = 0, CW_H_STATE, CW_H_KIND, CW_H_LINK, CW_H_STO_SEQ, CW_H_T_MS, CW_H_WARN, CW_H_SKIPPED, CW_H_N, CW_H_ROW_WORDS };

/* Los estados y tipos viajan con los numeros de enum cfg_state / enum cfg_kind (src/orch/mgmt_cfg_core.h): 1 pendiente · 2 confirmada · 3 revertida (rollback) ·
 * 4 vencida · 5 fallida · 6 deshecha por un revert. */

#endif /* MGMT_CFG_WIRE_H */

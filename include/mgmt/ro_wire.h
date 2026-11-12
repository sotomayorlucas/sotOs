/*
 * ro_wire.h -- el cable de SOLO LECTURA entre mgmtd y los servidores que le contestan (orch y el servidor STO).
 *
 * mgmtd no lee estado del guest: lo PIDE, por un endpoint que orch (o el servidor STO) le dio con un badge propio.  Del
 * otro lado de ese endpoint hay un despachador que solo contiene ramas de lectura: lo que no tiene rama no se puede pedir,
 * y lo contesta DENIED.  Esa es la forma de "lectura por capacidad": la ausencia del codigo es lo que impide la escritura.
 *
 * Peticion:  label = MGMT_OP_* ; w[0] = cursor (primera fila que se pide) ; w[1] = reservado.
 * Respuesta: label = enum mgmt_status ; w[...] = el contenido, en palabras de 64 bits, segun la op (abajo).
 * Las cadenas viajan empaquetadas 8 bytes por palabra, little-endian, con relleno de ceros; el largo es el de la palabra
 * que las precede o el del campo (nunca se confia en un NUL: la cadena puede venir de un atacante).
 *
 * Una respuesta cabe en SOT_MSG_WORDS (120).  Las listas se paginan: w[0]=total de filas, w[1]=cursor de esta pagina,
 * w[2]=filas en esta pagina; y siguen las filas, de ROW_WORDS palabras cada una.
 */
#ifndef MGMT_RO_WIRE_H
#define MGMT_RO_WIRE_H

#include <stdint.h>

/* El principal de mgmtd ante orch.  0xA00C..0xA00F son procd/sotinit/sotcron/root. */
#define MGMT_BADGE_ORCH		0xA010u
/* Su badge ante el servidor STO: un OBSERVADOR.  No puede abrir, leer, escribir ni confirmar una transaccion. */
#define MGMT_BADGE_STO		0xA011u

/* Operaciones del servidor STO que solo ve el observador (0xFFFF es el ping de benchmark, 1..8 las de transaccion). */
#define STO_OP_OBS_STATS	0x40u
#define STO_OP_OBS_LIST		0x41u

/* ── HEALTH (MGMT_OP_HEALTH) ──────────────────────────────────────────────────────────────────────────────────── */
enum {
	RO_HEALTH_RAM_TOTAL = 0,	/* bytes de RAM fisica que vio orch */
	RO_HEALTH_RAM_IN_USE,		/* bytes en arenas asignadas a sotboxes */
	RO_HEALTH_RAM_COMMITTED,
	RO_HEALTH_ARENAS_FREE,
	RO_HEALTH_SOTBOXES,		/* sotboxes vivos */
	RO_HEALTH_UPTIME_MS,		/* tiempo REAL desde el arranque (no el de la persona) */
	RO_HEALTH_TRACE_EMITTED,	/* eventos emitidos por todos los rings de sottrace */
	RO_HEALTH_TRACE_RETAINED,	/* los que siguen en los rings */
	RO_HEALTH_TRACE_CHAIN_BREAKS,	/* cadenas de conexion cortadas por colision de ranura */
	RO_HEALTH_WAL_SEQ,
	RO_HEALTH_SESSIONS,		/* sesiones de atacante vivas */
	RO_HEALTH_WORDS
};

/* ── SESSIONS ─────────────────────────────────────────────────────────────────────────────────────────────────── */
#define RO_PAGE_HDR		3u
enum {
	RO_SES_ID = 0, RO_SES_TIER, RO_SES_OVERLAY_BYTES, RO_SES_NPIDS,
	RO_SES_PERSONA,			/* 2 palabras: 16 bytes */
	RO_SES_SHELL = RO_SES_PERSONA + 2,	/* 2 palabras */
	RO_SES_PIDS = RO_SES_SHELL + 2,		/* 8 palabras: hasta 16 pids de 32 bits, de a dos por palabra */
	RO_SES_ROW_WORDS = RO_SES_PIDS + 8
};

/* ── PROCESSES ────────────────────────────────────────────────────────────────────────────────────────────────── */
enum {
	RO_PROC_PID = 0, RO_PROC_PPID, RO_PROC_STATE, RO_PROC_TIER, RO_PROC_SESSION,
	RO_PROC_COMM,			/* 2 palabras: 16 bytes */
	RO_PROC_ROW_WORDS = RO_PROC_COMM + 2
};

/* ── CHAIN: el functor de cada sotbox vivo ──────────────────────────────────────────────────────────────────────── */
enum {
	RO_CHAIN_SLOT = 0, RO_CHAIN_PID, RO_CHAIN_DISPLAY_PID, RO_CHAIN_STATE,
	RO_CHAIN_TIER,			/* tier de lucAs: 0 F_0 · 1 F_1 · 2 F_2 · 3 F_0e (egreso real) */
	RO_CHAIN_SILENCED_WRITES, RO_CHAIN_CANARY_READS, RO_CHAIN_ANOMALIES, RO_CHAIN_PLEDGE_VIOLATIONS,
	RO_CHAIN_CURVATURE_ALERTS,
	RO_CHAIN_ROW_WORDS
};

/* ── CHAIN_DAVE: la cadena de engaño de daVE (dave_policy_t), por categoria de hook ─────────────────────────────── */
#define RO_DAVE_CATS		7	/* DAVE_HOOK_MAX (dave/nt_table.h): none, timing, sysinfo, procinfo, handles, registry, filesys */
#define RO_DAVE_BOX_TOTAL	0xFFFFu	/* RO_DAVE_BOX de la fila ACUMULADA: lo que mintieron todas las cajas que ya terminaron */
enum {
	RO_DAVE_BOX = 0,		/* indice de la caja en el pool, o RO_DAVE_BOX_TOTAL */
	RO_DAVE_POLICY,			/* 0 ninguna · 1 limpia · 2 honey (en la fila acumulada: cuantas cajas terminaron) */
	RO_DAVE_FUNCTORS,		/* funtores instalados (suma de n[cat]) */
	RO_DAVE_OVERFLOW,		/* funtores rechazados por falta de lugar */
	RO_DAVE_APPLIED,		/* RO_DAVE_CATS palabras: cuantas veces se aplico la categoria */
	RO_DAVE_MUTATED = RO_DAVE_APPLIED + RO_DAVE_CATS,	/* RO_DAVE_CATS palabras: cuantas veces un funtor CAMBIO algo */
	RO_DAVE_ROW_WORDS = RO_DAVE_MUTATED + RO_DAVE_CATS
};

/* ── STOS (las atiende el servidor STO, no orch) ───────────────────────────────────────────────────────────────── */
enum {
	RO_STO_ACTIVE = 0,		/* transacciones en fase ACTIVE */
	RO_STO_COMMITTED,		/* ranuras en fase COMMITTED (todavia no recicladas) */
	RO_STO_ABORTED,
	RO_STO_SLOTS,			/* STO_MAX_TX */
	RO_STO_NEXT_TX_ID,		/* ids entregados + 1: cuantas transacciones se abrieron en total */
	RO_STO_COMMIT_LOG,		/* entradas del log de confirmaciones */
	RO_STO_COMMIT_LOG_MAX,
	RO_STO_WRAPPED_LIVE,
	RO_STO_WRAPPED_REVOKED,
	RO_STO_WRAPPED_MAX,
	RO_STO_STATS_WORDS
};
enum {
	RO_TX_ID = 0, RO_TX_OWNER_BADGE, RO_TX_PHASE, RO_TX_READS, RO_TX_WRITES, RO_TX_WRAPPED,
	RO_TX_ROW_WORDS
};

#endif /* MGMT_RO_WIRE_H */

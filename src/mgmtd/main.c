/*
 * mgmtd -- el agente del plano de gestion DENTRO del guest.
 *
 * Habla el protocolo de include/mgmt/mgmt.h por una UART dedicada (COM4, 0x2E8..0x2EF) con el daemon del host
 * (host/sothostd), y le contesta preguntas de SOLO LECTURA.  No genera datos propios: los PIDE, por dos endpoints, a quienes
 * ya los tienen (orch y el servidor STO), que tienen del otro lado un despachador sin ninguna rama que escriba.
 *
 * Lo que mgmtd tiene (src/orch/spawn_native.c, orch_spawn_mgmtd) y NADA mas:
 *   argv[1]  un endpoint hacia orch, con badge MGMT_BADGE_ORCH
 *   argv[2]  un IOPort cuyo rango es 0x2E8..0x2EF
 *   argv[3]  un endpoint al servidor STO, con badge MGMT_BADGE_STO (observador)
 *   argv[4]  el identificador de este arranque
 *   argv[5]  (opcional, Fase 6) un endpoint hacia orch con badge MGMT_BADGE_ORCH_W: la capacidad de ESCRITURA transaccional.  Solo esta si el despliegue la pidio
 *            (fw_cfg opt/sotos/mgmt_write); sin ella, este agente no tiene como pedir una escritura y orch contesta DENIED.
 *
 * No tiene el endpoint de sotinit ni el de sotcron, ni los puertos de COM1, ni los de PCI/ACPI.  Una orden de escritura
 * (las operaciones CONTROL de sotabi, 9..16) se REENVIA igual a orch y vuelve DENIED porque ese despachador no tiene rama
 * para ella: la negativa no la decide este archivo.
 *
 * Este proceso es el unico parser de bytes del host dentro del guest: vive con 64 KiB de pila, no reserva memoria, y el
 * decodificador esta fuzzeado (src/test/mgmt_fuzz).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>
#include <sot/ipc.h>
#include <sot/io.h>
#include <sot/types.h>
#include <mgmt/mgmt.h>
#include <mgmt/ro_wire.h>
#include <mgmt/cfg_wire.h>
#include "cfg_parse.h"
#include "uart.h"

#define MGMTD_BUILD	"mgmtd/1"
#ifndef MGMTD_IDLE_MAX_MS
#define MGMTD_IDLE_MAX_MS 16	/* espera maxima (ms) entre lecturas de la UART cuando no hay trafico */
#endif

static uart_t    g_u;
static mgmt_rx_t g_rx;			/* 8 KiB: estatico, no en la pila */
static uint8_t   g_pay[MGMT_PAYLOAD_MAX];
static uint8_t   g_frm[MGMT_FRAME_MAX];
static sot_cap_t g_orch, g_orch_w, g_sto;	/* g_orch_w = la capacidad de ESCRITURA; 0 si el despliegue no la pidio */
static uint64_t  g_boot_id;
static uint64_t  g_ver;			/* version negociada; 0 = todavia no hubo HELLO */
static struct { uint32_t served, errors, ro_denied; } g_st;
static struct { unsigned probes, denied; } g_auth;

/* ── salida ─────────────────────────────────────────────────────────────────────────────────────────────────────── */

static void send_payload(const mgmt_cw_t *w)
{
	size_t n = mgmt_frame_build(g_frm, sizeof g_frm, w->buf, w->len);
	if (n) (void)uart_write(&g_u, g_frm, n);
}

static void send_err(uint64_t id, uint32_t status)
{
	mgmt_cw_t w;
	mgmt_cw_init(&w, g_pay, sizeof g_pay);
	mgmt_msg_begin(&w, g_ver ? g_ver : MGMT_PROTO_VER, MGMT_T_ERR, id, 0, status, 0);
	send_payload(&w);
	g_st.errors++;
}

/* Cierra una respuesta: si el cuerpo no cupo, se contesta TOO_LARGE en lugar de una trama truncada. */
static void send_rsp(mgmt_cw_t *w, uint64_t id, uint32_t op)
{
	if (w->overflow) {
		mgmt_cw_init(w, g_pay, sizeof g_pay);
		mgmt_msg_begin(w, g_ver, MGMT_T_RSP, id, op, MGMT_E_TOO_LARGE, 0);
	}
	send_payload(w);
}

static void rsp_status_only(uint64_t id, uint32_t op, uint32_t status)
{
	mgmt_cw_t w;
	mgmt_cw_init(&w, g_pay, sizeof g_pay);
	mgmt_msg_begin(&w, g_ver, MGMT_T_RSP, id, op, status, 0);
	send_rsp(&w, id, op);
}

/* ── lectura de un reply de orch / STO ──────────────────────────────────────────────────────────────────────────── */

/* Un campo de texto empaquetado en `words` palabras desde w[at], hasta el primer NUL. */
static void put_text_words(mgmt_cw_t *w, const sot_msg_t *r, unsigned at, unsigned words)
{
	char buf[32];
	unsigned n = 0;
	if (words > 4) words = 4;
	for (unsigned i = 0; i < words; ++i) memcpy(buf + i * 8u, &r->w[at + i], 8);
	while (n < words * 8u && buf[n]) ++n;
	mgmt_cw_text(w, buf, n);		/* saneado por el escritor: bytes de un atacante no llegan crudos al host */
}

static int ro_call(sot_cap_t ep, uint64_t label, uint64_t cursor, sot_msg_t *r)
{
	if (ep == 0) return MGMT_E_INTERNAL;
	sot_msg_init(r, label);
	sot_msg_put(r, cursor);
	sot_msg_put(r, 0);
	sot_msg_call(ep, r);
	return (int)r->label;
}

/* Cantidad de filas de una pagina, validada contra lo que cupo en el mensaje y contra el tope por pagina. */
static unsigned page_rows(const sot_msg_t *r, unsigned row_words)
{
	const unsigned max = (SOT_MSG_WORDS - RO_PAGE_HDR) / row_words;
	unsigned n = (unsigned)r->w[2];
	if (n > max) n = max;
	while (n && RO_PAGE_HDR + n * row_words > r->len) --n;
	return n;
}

static void kv_uint(mgmt_cw_t *w, uint64_t k, uint64_t v) { mgmt_cw_uint(w, k); mgmt_cw_uint(w, v); }

/* ── los cuerpos ────────────────────────────────────────────────────────────────────────────────────────────────── */

static void body_health(mgmt_cw_t *w, const sot_msg_t *r)
{
	mgmt_cw_map(w, RO_HEALTH_WORDS);
	for (unsigned i = 0; i < RO_HEALTH_WORDS; ++i) kv_uint(w, i, r->w[i]);
}

static void body_sessions(mgmt_cw_t *w, const sot_msg_t *r)
{
	const unsigned n = page_rows(r, RO_SES_ROW_WORDS);
	mgmt_cw_map(w, 3);
	kv_uint(w, 0, r->w[0]);
	kv_uint(w, 1, r->w[1]);
	mgmt_cw_uint(w, 2);
	mgmt_cw_array(w, n);
	for (unsigned i = 0; i < n; ++i) {
		const unsigned b = RO_PAGE_HDR + i * RO_SES_ROW_WORDS;
		unsigned np = (unsigned)r->w[b + RO_SES_NPIDS];
		if (np > 16) np = 16;
		mgmt_cw_map(w, 6);
		kv_uint(w, 0, r->w[b + RO_SES_ID]);
		kv_uint(w, 1, r->w[b + RO_SES_TIER]);
		kv_uint(w, 2, r->w[b + RO_SES_OVERLAY_BYTES]);
		mgmt_cw_uint(w, 3); put_text_words(w, r, b + RO_SES_PERSONA, 2);
		mgmt_cw_uint(w, 4); put_text_words(w, r, b + RO_SES_SHELL, 2);
		mgmt_cw_uint(w, 5);
		mgmt_cw_array(w, np);
		for (unsigned k = 0; k < np; ++k) {
			const uint64_t pw = r->w[b + RO_SES_PIDS + k / 2];
			mgmt_cw_uint(w, (k & 1) ? (pw >> 32) : (pw & 0xFFFFFFFFu));
		}
	}
}

static void body_processes(mgmt_cw_t *w, const sot_msg_t *r)
{
	const unsigned n = page_rows(r, RO_PROC_ROW_WORDS);
	mgmt_cw_map(w, 3);
	kv_uint(w, 0, r->w[0]);
	kv_uint(w, 1, r->w[1]);
	mgmt_cw_uint(w, 2);
	mgmt_cw_array(w, n);
	for (unsigned i = 0; i < n; ++i) {
		const unsigned b = RO_PAGE_HDR + i * RO_PROC_ROW_WORDS;
		const char st = (char)r->w[b + RO_PROC_STATE];
		mgmt_cw_map(w, 6);
		kv_uint(w, 0, r->w[b + RO_PROC_PID] & 0xFFFFFFFFu);
		kv_uint(w, 1, r->w[b + RO_PROC_PPID] & 0xFFFFFFFFu);
		mgmt_cw_uint(w, 2); mgmt_cw_text(w, &st, 1);
		kv_uint(w, 3, r->w[b + RO_PROC_TIER]);
		kv_uint(w, 4, r->w[b + RO_PROC_SESSION]);
		mgmt_cw_uint(w, 5); put_text_words(w, r, b + RO_PROC_COMM, 2);
	}
}

static void body_chain(mgmt_cw_t *w, const sot_msg_t *r)
{
	const unsigned n = page_rows(r, RO_CHAIN_ROW_WORDS);
	mgmt_cw_map(w, 3);
	kv_uint(w, 0, r->w[0]);
	kv_uint(w, 1, r->w[1]);
	mgmt_cw_uint(w, 2);
	mgmt_cw_array(w, n);
	for (unsigned i = 0; i < n; ++i) {
		const unsigned b = RO_PAGE_HDR + i * RO_CHAIN_ROW_WORDS;
		mgmt_cw_map(w, RO_CHAIN_ROW_WORDS);
		for (unsigned k = 0; k < RO_CHAIN_ROW_WORDS; ++k) kv_uint(w, k, r->w[b + k] & 0xFFFFFFFFu);
	}
}

static void body_chain_dave(mgmt_cw_t *w, const sot_msg_t *r)
{
	const unsigned n = page_rows(r, RO_DAVE_ROW_WORDS);
	mgmt_cw_map(w, 3);
	kv_uint(w, 0, r->w[0]);
	kv_uint(w, 1, r->w[1]);
	mgmt_cw_uint(w, 2);
	mgmt_cw_array(w, n);
	for (unsigned i = 0; i < n; ++i) {
		const unsigned b = RO_PAGE_HDR + i * RO_DAVE_ROW_WORDS;
		mgmt_cw_map(w, 6);
		kv_uint(w, 0, r->w[b + RO_DAVE_BOX]);
		kv_uint(w, 1, r->w[b + RO_DAVE_POLICY]);
		kv_uint(w, 2, r->w[b + RO_DAVE_FUNCTORS]);
		kv_uint(w, 3, r->w[b + RO_DAVE_OVERFLOW]);
		mgmt_cw_uint(w, 4);
		mgmt_cw_array(w, RO_DAVE_CATS);
		for (unsigned c = 0; c < RO_DAVE_CATS; ++c) mgmt_cw_uint(w, r->w[b + RO_DAVE_APPLIED + c]);
		mgmt_cw_uint(w, 5);
		mgmt_cw_array(w, RO_DAVE_CATS);
		for (unsigned c = 0; c < RO_DAVE_CATS; ++c) mgmt_cw_uint(w, r->w[b + RO_DAVE_MUTATED + c]);
	}
}

/* ── despacho ───────────────────────────────────────────────────────────────────────────────────────────────────── */

typedef void (*body_fn)(mgmt_cw_t *, const sot_msg_t *);

static void forward(uint64_t id, uint32_t op, uint64_t cursor, body_fn body)
{
	sot_msg_t r;
	const int st = ro_call(g_orch, op, cursor, &r);
	mgmt_cw_t w;

	if (st == MGMT_E_DENIED) g_st.ro_denied++;
	if (st != MGMT_OK || body == NULL) {
		rsp_status_only(id, op, (uint32_t)st);
		return;
	}
	mgmt_cw_init(&w, g_pay, sizeof g_pay);
	mgmt_msg_begin(&w, g_ver, MGMT_T_RSP, id, op, MGMT_OK, 1);
	body(&w, &r);
	send_rsp(&w, id, op);
}

/* STOS: dos preguntas al servidor STO (estadisticas y una pagina de transacciones) en un solo cuerpo. */
static void do_stos(uint64_t id, uint64_t cursor)
{
	sot_msg_t s, l;
	int st = ro_call(g_sto, STO_OP_OBS_STATS, 0, &s);
	mgmt_cw_t w;

	if (st == MGMT_OK) st = ro_call(g_sto, STO_OP_OBS_LIST, cursor, &l);
	if (st != MGMT_OK) { rsp_status_only(id, MGMT_OP_STOS, (uint32_t)st); return; }
	mgmt_cw_init(&w, g_pay, sizeof g_pay);
	mgmt_msg_begin(&w, g_ver, MGMT_T_RSP, id, MGMT_OP_STOS, MGMT_OK, 1);
	mgmt_cw_map(&w, 4);
	mgmt_cw_uint(&w, 0);
	mgmt_cw_map(&w, RO_STO_STATS_WORDS);
	for (unsigned i = 0; i < RO_STO_STATS_WORDS; ++i) kv_uint(&w, i, s.w[i]);
	kv_uint(&w, 1, l.w[0]);
	kv_uint(&w, 2, l.w[1]);
	mgmt_cw_uint(&w, 3);
	{
		const unsigned n = page_rows(&l, RO_TX_ROW_WORDS);
		mgmt_cw_array(&w, n);
		for (unsigned i = 0; i < n; ++i) {
			const unsigned b = RO_PAGE_HDR + i * RO_TX_ROW_WORDS;
			mgmt_cw_map(&w, RO_TX_ROW_WORDS);
			for (unsigned k = 0; k < RO_TX_ROW_WORDS; ++k) kv_uint(&w, k, l.w[b + k]);
		}
	}
	send_rsp(&w, id, MGMT_OP_STOS);
}

/* ── Fase 6 · configuracion transaccional ──────────────────────────────────────────────────────────────────────────── */

static void body_txn(mgmt_cw_t *w, const sot_msg_t *r)
{
	unsigned n = (unsigned)r->w[CW_TX_N];
	if (n > CW_MAX_ITEMS) n = CW_MAX_ITEMS;
	while (n && CW_TX_ITEMS + n * CW_TX_ITEM_WORDS > r->len) --n;		/* un items que no cupo en el mensaje no se inventa */
	mgmt_cw_map(w, 11);
	for (unsigned k = 0; k <= CW_TX_SKIPPED; ++k) kv_uint(w, k, r->w[k]);
	mgmt_cw_uint(w, 10);
	mgmt_cw_array(w, n);
	for (unsigned i = 0; i < n; ++i) {
		const unsigned b = CW_TX_ITEMS + i * CW_TX_ITEM_WORDS;
		mgmt_cw_map(w, 4);
		for (unsigned k = 0; k < CW_TX_ITEM_WORDS; ++k) kv_uint(w, k, r->w[b + k]);
	}
}

static void body_cfg_get(mgmt_cw_t *w, const sot_msg_t *r)
{
	mgmt_cw_map(w, CW_GET_WORDS);
	for (unsigned i = 0; i < CW_GET_WORDS; ++i) kv_uint(w, i, r->w[i]);
}

static void body_cfg_history(mgmt_cw_t *w, const sot_msg_t *r)
{
	const unsigned n = page_rows(r, CW_H_ROW_WORDS);
	mgmt_cw_map(w, 3);
	kv_uint(w, 0, r->w[0]);
	kv_uint(w, 1, r->w[1]);
	mgmt_cw_uint(w, 2);
	mgmt_cw_array(w, n);
	for (unsigned i = 0; i < n; ++i) {
		const unsigned b = RO_PAGE_HDR + i * CW_H_ROW_WORDS;
		mgmt_cw_map(w, CW_H_ROW_WORDS);
		for (unsigned k = 0; k < CW_H_ROW_WORDS; ++k) kv_uint(w, k, r->w[b + k]);
	}
}

static void do_cfg(const mgmt_msg_t *m)
{
	const uint32_t op = (uint32_t)m->op;
	const int is_write = MGMT_OP_IS_WRITE(op);
	sot_msg_t q, r;
	cfg_words_t cwd;
	mgmt_cw_t w;
	body_fn body = NULL;

	switch (op) {
	case MGMT_OP_CFG_GET:     sot_msg_init(&q, op); sot_msg_put(&q, 0); body = body_cfg_get;     break;
	case MGMT_OP_CFG_HISTORY: {
		uint64_t cursor = 0;
		mgmt_span_t v;
		if (m->has_body && (mgmt_map_get(m->body, 0, &v) < 0 || (mgmt_map_get(m->body, 0, &v) == 1 && mgmt_get_uint(v, &cursor) != 0))) { rsp_status_only(m->id, op, MGMT_E_BADARGS); return; }
		sot_msg_init(&q, op); sot_msg_put(&q, cursor); body = body_cfg_history;
		break;
	}
	case MGMT_OP_CFG_TXN:
	case MGMT_OP_CFG_COMMIT:
	case MGMT_OP_CFG_ROLLBACK:
	case MGMT_OP_CFG_REVERT:
		if (!m->has_body || cfg_parse_id(m->body, &cwd) != 0) { rsp_status_only(m->id, op, MGMT_E_BADARGS); return; }
		sot_msg_init(&q, op);
		for (unsigned i = 0; i < cwd.len; ++i) sot_msg_put(&q, cwd.w[i]);
		body = body_txn;
		break;
	case MGMT_OP_CFG_PREPARE:
		if (!m->has_body || cfg_parse_prepare(m->body, &cwd) != 0) { rsp_status_only(m->id, op, MGMT_E_BADARGS); return; }
		sot_msg_init(&q, op);
		for (unsigned i = 0; i < cwd.len; ++i) sot_msg_put(&q, cwd.w[i]);
		body = body_txn;
		break;
	default:
		rsp_status_only(m->id, op, MGMT_E_BADOP);
		return;
	}
	/* Las operaciones de escritura salen por el cap de ESCRITURA si existe.  Si no, salen por el de lectura y orch contesta DENIED: la negativa no la decide este archivo,
	 * la decide el badge con que llega el mensaje (que estampa el kernel). */
	const sot_cap_t ep = (is_write && g_orch_w != 0) ? g_orch_w : g_orch;
	if (ep == 0) { rsp_status_only(m->id, op, MGMT_E_INTERNAL); return; }
	sot_msg_call(ep, &q);
	r = q;
	const int st = (int)r.label;
	if (st == MGMT_E_DENIED) g_st.ro_denied++;
	if (st == MGMT_E_DENIED || st == MGMT_E_BADOP || st == MGMT_E_BADARGS || (st != MGMT_OK && op == MGMT_OP_CFG_GET) || (st != MGMT_OK && op == MGMT_OP_CFG_HISTORY)) {
		rsp_status_only(m->id, op, (uint32_t)st);
		return;
	}
	mgmt_cw_init(&w, g_pay, sizeof g_pay);
	mgmt_msg_begin(&w, g_ver, MGMT_T_RSP, m->id, op, (uint32_t)st, 1);		/* con estado != OK igual va la vista: lleva las advertencias, lo que quedo sin restaurar, etc. */
	body(&w, &r);
	send_rsp(&w, m->id, op);
}

static void do_ping(uint64_t id)
{
	mgmt_cw_t w;
	mgmt_cw_init(&w, g_pay, sizeof g_pay);
	mgmt_msg_begin(&w, g_ver, MGMT_T_RSP, id, MGMT_OP_PING, MGMT_OK, 1);
	mgmt_cw_map(&w, 9);
	kv_uint(&w, 0, g_boot_id);
	kv_uint(&w, 1, g_st.served);
	kv_uint(&w, 2, g_rx.bad_frames);
	kv_uint(&w, 3, g_rx.resyncs);
	kv_uint(&w, 4, g_rx.junk_bytes);
	kv_uint(&w, 5, g_u.overruns);
	kv_uint(&w, 6, g_u.line_errors);
	kv_uint(&w, 7, g_u.tx_drops);
	kv_uint(&w, 8, g_st.ro_denied);
	send_rsp(&w, id, MGMT_OP_PING);
}

static void do_hello(const mgmt_msg_t *m)
{
	uint64_t vmin = 0, vmax = 0;
	mgmt_span_t v;
	mgmt_cw_t w;

	if (mgmt_map_get(m->body, 0, &v) != 1 || mgmt_get_uint(v, &vmin) != 0 ||
	    mgmt_map_get(m->body, 1, &v) != 1 || mgmt_get_uint(v, &vmax) != 0 || vmin > vmax) {
		send_err(m->id, MGMT_E_BADARGS);
		return;
	}
	if (vmin > MGMT_PROTO_VER || vmax < MGMT_PROTO_VER) {	/* ninguna version en comun */
		g_ver = 0;
		send_err(m->id, MGMT_E_BADVER);
		return;
	}
	g_ver = MGMT_PROTO_VER;
	mgmt_cw_init(&w, g_pay, sizeof g_pay);
	mgmt_msg_begin(&w, g_ver, MGMT_T_HELLO_ACK, m->id, 0, 0, 1);
	mgmt_cw_map(&w, 6);
	kv_uint(&w, 0, g_ver);
	mgmt_cw_uint(&w, 1); mgmt_cw_cstr(&w, MGMTD_BUILD);
	mgmt_cw_uint(&w, 2); mgmt_cw_array(&w, 1); mgmt_cw_cstr(&w, "cfg1");	/* features: lecturas de configuracion (CFG_GET/HISTORY/TXN) */
	mgmt_cw_uint(&w, 3);							/* caps: "ro" siempre; "rw" SOLO si el despliegue le dio a este agente la capacidad de escritura */
	if (g_orch_w) { mgmt_cw_array(&w, 2); mgmt_cw_cstr(&w, "ro"); mgmt_cw_cstr(&w, "rw"); }
	else          { mgmt_cw_array(&w, 1); mgmt_cw_cstr(&w, "ro"); }
	kv_uint(&w, 4, g_boot_id);
	mgmt_cw_uint(&w, 5);						/* autoridad: sondas fuera del rango, y cuantas negó el kernel */
	mgmt_cw_map(&w, 2);
	kv_uint(&w, 0, g_auth.probes);
	kv_uint(&w, 1, g_auth.denied);
	send_payload(&w);
}

static void handle(const uint8_t *payload, size_t n)
{
	mgmt_msg_t m;
	uint64_t cursor = 0;
	mgmt_span_t v;

	if (mgmt_msg_parse(payload, n, &m) != 0) { send_err(0, MGMT_E_BADMSG); return; }
	if (m.type == MGMT_T_HELLO) { do_hello(&m); return; }
	if (m.type != MGMT_T_REQ) { send_err(m.id, MGMT_E_BADMSG); return; }	/* el host solo manda HELLO y REQ */
	if (g_ver == 0) { send_err(m.id, MGMT_E_NOHELLO); return; }
	if (m.ver != g_ver) { send_err(m.id, MGMT_E_BADVER); return; }
	if (m.op >= MGMT_OP_CFG_GET && m.op <= MGMT_OP_CFG_REVERT) { g_st.served++; do_cfg(&m); return; }	/* Fase 6: cada op parsea su propio cuerpo */
	if (m.has_body) {
		/* el unico argumento de v1 es el cursor de paginacion: un mapa {0: uint}.  Un body que no es un mapa, o un cursor que no es un uint,
		 * es BADARGS: no se ignora en silencio (un cliente que manda otra cosa esta pidiendo algo que este agente no entiende). */
		const int has = mgmt_map_get(m.body, 0, &v);
		if (has < 0 || (has == 1 && mgmt_get_uint(v, &cursor) != 0)) { rsp_status_only(m.id, (uint32_t)m.op, MGMT_E_BADARGS); return; }
	}
	g_st.served++;
	switch (m.op) {
	case MGMT_OP_PING:      do_ping(m.id);                                                    break;
	case MGMT_OP_HEALTH:    forward(m.id, MGMT_OP_HEALTH, 0, body_health);                    break;
	case MGMT_OP_SESSIONS:  forward(m.id, MGMT_OP_SESSIONS, cursor, body_sessions);           break;
	case MGMT_OP_PROCESSES: forward(m.id, MGMT_OP_PROCESSES, cursor, body_processes);         break;
	case MGMT_OP_CHAIN:     forward(m.id, MGMT_OP_CHAIN, cursor, body_chain);                 break;
	case MGMT_OP_CHAIN_DAVE: forward(m.id, MGMT_OP_CHAIN_DAVE, cursor, body_chain_dave);      break;
	case MGMT_OP_STOS:      do_stos(m.id, cursor);                                            break;
	default:
		/* Cualquier otra operacion se le PREGUNTA a orch tal cual: si es una CONTROL de sotabi (9..16) vuelve DENIED, si no
		 * existe vuelve BADOP.  Aca no hay una lista de lo permitido que se compare: el que decide es el despachador del otro
		 * lado, que no tiene ramas de escritura. */
		forward(m.id, (uint32_t)m.op, cursor, NULL);
		break;
	}
}

/* ── autoridad: lo que este proceso NO puede tocar, probado en vivo ─────────────────────────────────────────────── */

/* Lee (nunca escribe) puertos fuera de 0x2E8..0x2EF y cuenta cuantos nego el kernel.  Si alguno no se negara, el campo
 * `autoridad` del saludo lo mostraria y el gate fallaria: la afirmacion "solo tiene su UART" es medible, no una promesa. */
static void selftest_authority(void)
{
	static const uint16_t outside[] = { 0x2E7, 0x2F0, 0x2F8, 0x3F8, 0x3FD, 0x3E8, 0xCF8, 0xCFC, 0x604, 0x92, 0x70, 0x60 };
	for (unsigned i = 0; i < sizeof outside / sizeof outside[0]; ++i) {
		g_auth.probes++;
		if (sot_io_in8(g_u.cap, outside[i]).error) g_auth.denied++;
	}
}

int main(int argc, char *argv[])
{
	if (argc < 5) { printf("[mgmtd] faltan argumentos (%d) · no arranca\n", argc); return 1; }
	g_orch    = (sot_cap_t)strtoul(argv[1], NULL, 10);
	g_sto     = (sot_cap_t)strtoul(argv[3], NULL, 10);
	g_boot_id = strtoull(argv[4], NULL, 10);
	g_orch_w  = (argc >= 6) ? (sot_cap_t)strtoul(argv[5], NULL, 10) : 0;
	const sot_cap_t ucap = (sot_cap_t)strtoul(argv[2], NULL, 10);
	if (ucap == 0 || g_orch == 0) { printf("[mgmtd] sin UART (%lu) o sin orch (%lu) · no arranca\n", (unsigned long)ucap, (unsigned long)g_orch); return 1; }

	if (uart_init(&g_u, ucap) != 0 || !uart_present(&g_u)) {
		printf("[mgmtd] la UART de 0x2E8 no responde · no arranca\n");
		return 1;
	}
	selftest_authority();
	mgmt_rx_init(&g_rx);
	printf("[mgmtd] arriba · boot_id=%llu · %s · autoridad: %u/%u puertos ajenos negados · STO=%s\n",
	       (unsigned long long)g_boot_id, g_orch_w ? "lectura + ESCRITURA transaccional" : "solo lectura", g_auth.denied, g_auth.probes, g_sto ? "si" : "no");

	/* Espera ociosa con retroceso: 1 ms mientras hay trafico reciente, y hasta 16 ms cuando no pasa nada.  Cada vuelta es un tick (1 ms) con un VM-exit
	 * para leer LSR, y a igual prioridad con orch le quita el procesador a la maquina que el atacante mide (T5).  16 ms de latencia en la primera peticion
	 * tras un rato de silencio es irrelevante frente al plazo de 2 s del host; se vuelve a 1 ms con el primer byte. */
	unsigned idle = 0;
	for (;;) {
		int c, did = 0;
		const uint8_t *pl;
		size_t pn;
		while ((c = uart_getc(&g_u)) >= 0) {
			did = 1;
			if (mgmt_rx_byte(&g_rx, (uint8_t)c, &pl, &pn)) handle(pl, pn);
		}
		if (did) { idle = 0; continue; }
		if (idle < 64) idle++;
		sot_sleep(idle < 8 ? 1 : idle < 24 ? 4 : idle < 48 ? 8 : MGMTD_IDLE_MAX_MS);	/* 1 tick = 1 ms: el unico freno de CPU que hay */
	}
}

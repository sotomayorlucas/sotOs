/*
 * mgmt_ro.c -- el lado de orch del canal de gestion: el despachador que contesta a mgmtd.
 *
 * mgmtd (el agente del plano de gestion, src/mgmtd/) vive en su propio proceso, con una UART (0x2E8..0x2EF) y endpoints hacia aca.  No tiene otra cosa.  La propiedad
 * que importa es de FORMA, y desde la Fase 6 son DOS capacidades, cada una con su badge (el kernel lo estampa; no se forja):
 *
 *   MGMT_BADGE_ORCH    (0xA010)  SOLO LECTURA.  Las ramas de este archivo solo llaman funciones que LEEN (sot_session_list, truth_list_processes,
 *                                sotbox_status_snapshot, contadores).  No se incluye ni se enlaza desde aca nada que reape, promueva, cambie la politica de egreso
 *                                o la persona.  Un `op` sin rama no puede ejecutar nada porque no hay nada que ejecutar: se contesta DENIED (las operaciones CONTROL
 *                                de sotabi, 9..16, y las de ESCRITURA de configuracion, 48..63) o BADOP (cualquier otra).  No es un `if (!permitido)` delante de un
 *                                `switch` que si lo haria.
 *   MGMT_BADGE_ORCH_W  (0xA012)  Existe SOLO si el despliegue pidio la escritura (fw_cfg `opt/sotos/mgmt_write`): sin ese cap mgmtd no tiene como producir el badge.
 *                                Es el unico que llega a las ramas de escritura de orch_cfg_handle() (src/orch/mgmt_cfg.c), el motor de transacciones de
 *                                configuracion.  Un mensaje con el badge de LECTURA que pida una operacion de escritura recibe DENIED dentro de orch_cfg_handle():
 *                                para las operaciones de escritura la separacion es un chequeo de badge (estampado por el kernel), ya no la ausencia de codigo
 *                                en este archivo.  Nivel de verificacion: L1 (probado en la VM real), sin verificacion formal.
 *
 * Se atiende SIN anidar IPC hacia mgmtd: se contesta con el reply cap del recv, igual que el sitio que atiende a sotctl durante un ataque (fault_loop.c).  Las
 * lecturas se arman con lo que orch ya tiene en memoria.  Las escrituras SI hablan con el servidor STO (IPC desde orch, como ya hace sotfs en cada operacion).
 *
 * `orch_mgmt_poll()` se llama desde los tres lugares donde orch espera sin bloquear (el bucle principal ocioso, la ventana del shell de operador y el bucle de faltas),
 * justo donde ya se vuelca el ring de trace.  Atiende A LO SUMO una peticion por pasada y no imprime nada: un sondeo periodico no puede llenar la consola ni cambiar el
 * ritmo de la maquina que el atacante mide (riesgo T5 de docs/management-plane.md).
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sot/ipc.h>
#include <sot/io.h>
#include <sot/types.h>
#include <lucas/clock.h>
#include <lucas/truth.h>
#include <libsot/sot_session.h>
#include <orch/sotbox.h>
#include <orch/arena.h>
#include <orch/proto.h>
#include <sottrace/trace.h>
#include <sotfs/wal.h>
#include <mgmt/mgmt.h>
#include <mgmt/ro_wire.h>
#include <mgmt/cfg_wire.h>
#include "program_image.h"

extern unsigned long long orch_ram_total_bytes(void);
extern unsigned long long orch_ram_in_use_bytes(void);
extern unsigned long long orch_ram_committed_bytes(void);
extern sot_cap_t          orch_io_cap_for_port(uint16_t port);
extern int                dave_chain_snapshot(uint64_t *w, int max_rows);	/* dave_box.c · solo lectura */
extern sot_cap_t          orch_get_sto_listen_ep(void);
extern int orch_spawn_mgmtd(const void *elf_bytes, unsigned long elf_size, sot_cap_t sto_listen_ep,
                            uint64_t boot_id, int want_write, sot_cap_t *out_ep);
/* Fase 6 · src/orch/mgmt_cfg.c */
extern int  orch_cfg_start(void);
extern void orch_cfg_tick(void);
extern int  orch_cfg_handle(const sot_msg_t *m, sot_msg_t *r, int can_write);
extern int  fwcfg_read_file(const char *name, char *buf, unsigned long cap);

static sot_cap_t g_mgmt_ep;		/* 0 = no hay mgmtd */
static uint64_t  g_mgmt_served;		/* peticiones atendidas (para depurar; no se imprime en caliente) */

/* ── armado de respuestas ───────────────────────────────────────────────────────────────────────────────────────── */

static void rsp_begin(sot_msg_t *r, uint32_t status)
{
	memset(r, 0, sizeof *r);		/* ninguna palabra queda sin fijar: no se filtra la pila de orch */
	sot_msg_init(r, status);
}

/* `s` empaquetada en `words` palabras desde w[at]; corta en el primer NUL (o en el tope) y rellena con ceros.  El contenido puede
 * venir de un atacante (el comm de un proceso): aca solo se copian bytes; quien los muestra los sanea. */
static void put_str(sot_msg_t *r, unsigned at, const char *s, unsigned words)
{
	char buf[32] = {0};
	unsigned max = words * 8u, n = 0;
	if (max > sizeof buf) max = sizeof buf;
	while (n < max && s[n]) { buf[n] = s[n]; ++n; }
	for (unsigned i = 0; i < words; ++i) {
		uint64_t v = 0;
		memcpy(&v, buf + i * 8u, 8);
		sot_msg_set(r, at + i, v);
	}
}

static void page_hdr(sot_msg_t *r, uint64_t total, uint64_t cursor, unsigned n)
{
	sot_msg_set(r, 0, total);
	sot_msg_set(r, 1, cursor);
	sot_msg_set(r, 2, n);
}

/* ── las lecturas ───────────────────────────────────────────────────────────────────────────────────────────────── */

static void do_health(sot_msg_t *r)
{
	static struct sot_session ses[SOT_SESSION_MAX];
	int64_t s = 0, n = 0;
	uint64_t emitted = 0, retained = 0;

	lucas_now_monotonic(&s, &n);		/* desde el arranque, SIN el desfase de la persona */
	for (int i = 0; i < SOTTRACE_NRINGS; ++i) {
		uint64_t e = 0, k = 0, c = 0, ce = 0;
		sottrace_ring_integrity(i, &e, &k, &c, &ce);
		emitted += e;
		retained += k;
	}
	rsp_begin(r, MGMT_OK);
	sot_msg_set(r, RO_HEALTH_RAM_TOTAL, orch_ram_total_bytes());
	sot_msg_set(r, RO_HEALTH_RAM_IN_USE, orch_ram_in_use_bytes());
	sot_msg_set(r, RO_HEALTH_RAM_COMMITTED, orch_ram_committed_bytes());
	sot_msg_set(r, RO_HEALTH_ARENAS_FREE, (uint64_t)sotbox_arena_pool_count_free());
	sot_msg_set(r, RO_HEALTH_SOTBOXES, (uint64_t)sotbox_alive_count());
	sot_msg_set(r, RO_HEALTH_UPTIME_MS, (uint64_t)s * 1000u + (uint64_t)n / 1000000u);
	sot_msg_set(r, RO_HEALTH_TRACE_EMITTED, emitted);
	sot_msg_set(r, RO_HEALTH_TRACE_RETAINED, retained);
	sot_msg_set(r, RO_HEALTH_TRACE_CHAIN_BREAKS, sottrace_conn_chain_breaks());
	sot_msg_set(r, RO_HEALTH_WAL_SEQ, sotfs_wal_seq());
	sot_msg_set(r, RO_HEALTH_SESSIONS, (uint64_t)sot_session_list(ses, SOT_SESSION_MAX));
}

static void do_sessions(sot_msg_t *r, uint64_t cursor)
{
	static struct sot_session ses[SOT_SESSION_MAX];
	const unsigned per_page = (SOT_MSG_WORDS - RO_PAGE_HDR) / RO_SES_ROW_WORDS;
	int total = sot_session_list(ses, SOT_SESSION_MAX);
	unsigned n = 0;

	if (total < 0) total = 0;
	if (cursor > (uint64_t)total) cursor = (uint64_t)total;	/* un cursor hostil o viejo nunca indexa fuera de la tabla */
	rsp_begin(r, MGMT_OK);
	for (int i = (int)cursor; i < total && n < per_page; ++i, ++n) {
		const struct sot_session *q = &ses[i];
		const unsigned b = RO_PAGE_HDR + n * RO_SES_ROW_WORDS;
		sot_msg_set(r, b + RO_SES_ID, q->session_id);
		sot_msg_set(r, b + RO_SES_TIER, q->tier);
		sot_msg_set(r, b + RO_SES_OVERLAY_BYTES, q->overlay_bytes);
		sot_msg_set(r, b + RO_SES_NPIDS, (uint64_t)(q->n_pids < 0 ? 0 : q->n_pids));
		put_str(r, b + RO_SES_PERSONA, q->persona, 2);
		put_str(r, b + RO_SES_SHELL, q->shell, 2);
		for (unsigned k = 0; k < 8; ++k) {		/* 16 pids de 32 bits, de a dos por palabra */
			const int np = q->n_pids;
			uint32_t lo = (2 * k < (unsigned)np) ? (uint32_t)q->pids[2 * k] : 0;
			uint32_t hi = (2 * k + 1 < (unsigned)np) ? (uint32_t)q->pids[2 * k + 1] : 0;
			sot_msg_set(r, b + RO_SES_PIDS + k, (uint64_t)lo | ((uint64_t)hi << 32));
		}
	}
	page_hdr(r, (uint64_t)total, cursor, n);
}

static void do_processes(sot_msg_t *r, uint64_t cursor)
{
	static struct truth_proc_entry pe[64];
	const unsigned per_page = (SOT_MSG_WORDS - RO_PAGE_HDR) / RO_PROC_ROW_WORDS;
	int total = truth_list_processes(pe, 64);
	unsigned n = 0;

	if (total < 0) total = 0;
	if (cursor > (uint64_t)total) cursor = (uint64_t)total;
	rsp_begin(r, MGMT_OK);
	for (int i = (int)cursor; i < total && n < per_page; ++i, ++n) {
		const struct truth_proc_entry *p = &pe[i];
		const unsigned b = RO_PAGE_HDR + n * RO_PROC_ROW_WORDS;
		sot_msg_set(r, b + RO_PROC_PID, (uint64_t)(uint32_t)p->pid);
		sot_msg_set(r, b + RO_PROC_PPID, (uint64_t)(uint32_t)p->ppid);
		sot_msg_set(r, b + RO_PROC_STATE, (uint64_t)(uint8_t)p->state);
		sot_msg_set(r, b + RO_PROC_TIER, p->tier);
		sot_msg_set(r, b + RO_PROC_SESSION, p->cow_session);
		put_str(r, b + RO_PROC_COMM, p->comm, 2);
	}
	page_hdr(r, (uint64_t)total, cursor, n);
}

/* CHAIN: el functor de cada sotbox vivo (F_0 · F_1 · F_2 · F_0e).  Los zombies (slot_index == -2) no son parte de la cadena. */
static void do_chain(sot_msg_t *r, uint64_t cursor)
{
	static orch_status_reply_t snap;
	const unsigned per_page = (SOT_MSG_WORDS - RO_PAGE_HDR) / RO_CHAIN_ROW_WORDS;
	uint64_t total = 0, seen = 0;
	unsigned n = 0;

	rsp_begin(r, MGMT_OK);
	sotbox_status_snapshot(0, &snap);
	for (uint32_t at = 0; at < snap.total; ++at) {
		const uint32_t i = at % ORCH_STATUS_MAX_ENTRIES;
		if (at && i == 0) sotbox_status_snapshot(at, &snap);	/* la pagina que sigue */
		const orch_status_entry_t *e = &snap.entries[i];
		if (e->slot_index < 0) continue;
		total++;
		if (seen++ < cursor || n >= per_page) continue;
		const unsigned b = RO_PAGE_HDR + n * RO_CHAIN_ROW_WORDS;
		sot_msg_set(r, b + RO_CHAIN_SLOT, (uint64_t)(uint32_t)e->slot_index);
		sot_msg_set(r, b + RO_CHAIN_PID, (uint64_t)(uint32_t)e->synthetic_pid);
		sot_msg_set(r, b + RO_CHAIN_DISPLAY_PID, e->display_pid);
		sot_msg_set(r, b + RO_CHAIN_STATE, (uint64_t)(uint32_t)e->state);
		sot_msg_set(r, b + RO_CHAIN_TIER, (uint64_t)(uint32_t)e->tier);
		sot_msg_set(r, b + RO_CHAIN_SILENCED_WRITES, (uint64_t)(uint32_t)e->silenced_write_count);
		sot_msg_set(r, b + RO_CHAIN_CANARY_READS, (uint64_t)(uint32_t)e->canary_read_count);
		sot_msg_set(r, b + RO_CHAIN_ANOMALIES, e->anomaly_triggers);
		sot_msg_set(r, b + RO_CHAIN_PLEDGE_VIOLATIONS, e->pledge_violations);
		sot_msg_set(r, b + RO_CHAIN_CURVATURE_ALERTS, e->curvature_alerts);
		n++;
	}
	page_hdr(r, total, cursor, n);
}

/* CHAIN_DAVE: la cadena de engaño de daVE.  Las filas las arma dave_box.c (una por caja en uso y la acumulada al final). */
static void do_chain_dave(sot_msg_t *r, uint64_t cursor)
{
	static uint64_t rows[8 * RO_DAVE_ROW_WORDS];
	const unsigned per_page = (SOT_MSG_WORDS - RO_PAGE_HDR) / RO_DAVE_ROW_WORDS;
	const int total = dave_chain_snapshot(rows, 8);
	unsigned n = 0;

	if (cursor > (uint64_t)total) cursor = (uint64_t)total;
	rsp_begin(r, MGMT_OK);
	for (int i = (int)cursor; i < total && n < per_page; ++i, ++n)
		for (unsigned k = 0; k < RO_DAVE_ROW_WORDS; ++k)
			sot_msg_set(r, RO_PAGE_HDR + n * RO_DAVE_ROW_WORDS + k, rows[(size_t)i * RO_DAVE_ROW_WORDS + k]);
	page_hdr(r, (uint64_t)total, cursor, n);
}

/* ── el despachador ─────────────────────────────────────────────────────────────────────────────────────────────── */

/* El sondeo cuesta un syscall (el nbrecv) por cada pasada de los bucles de orch.  MEDIDO (tools/mgmt-invisibility-gate.py, T5): sondeando en TODAS
 * las pasadas, una carga de un syscall por vuelta dentro de la persona tardaba ~8 % mas con el canal que sin el (1,58 s contra 1,45 s sobre 60 000
 * vueltas): cada vuelta es una falta que orch atiende, y la pasada tenia un nbrecv extra.  Una de cada POLL_EVERY pasadas deja la latencia de una
 * peticion en decenas de microsegundos (las pasadas ociosas son muy seguidas) y el costo por falta, ~64 veces menor. */
#define POLL_EVERY 64u

void orch_mgmt_poll(void)
{
	static unsigned tick;
	sot_msg_t m, r;

	if (g_mgmt_ep == 0) return;
	if ((++tick % POLL_EVERY) != 0) return;
	orch_cfg_tick();				/* vence el cambio pendiente que el host no confirmo (solo hace algo si hay uno) */
	(void)sot_msg_nbrecv(g_mgmt_ep, &m);
	if (m.badge == 0) return;			/* nada pendiente (el kernel pone el badge en 0 si no habia mensaje) */
	g_mgmt_served++;

	/* Dos badges, dos capacidades.  MGMT_BADGE_ORCH (0xA010) es de SOLO LECTURA, como siempre; MGMT_BADGE_ORCH_W (0xA012) existe unicamente si el despliegue pidio la
	 * escritura y es el unico que alcanza las ramas CFG_PREPARE/COMMIT/ROLLBACK/REVERT.  El kernel estampa el badge: un mgmtd lanzado sin la capacidad de escritura no tiene
	 * como producirlo. */
	if (m.badge != MGMT_BADGE_ORCH && m.badge != MGMT_BADGE_ORCH_W) {	/* este endpoint solo lo tiene mgmtd */
		rsp_begin(&r, MGMT_E_DENIED);
		sot_msg_reply(&r);
		return;
	}
	if (orch_cfg_handle(&m, &r, m.badge == MGMT_BADGE_ORCH_W)) {		/* las operaciones de configuracion (Fase 6) */
		sot_msg_reply(&r);
		return;
	}
	const uint64_t cursor = sot_msg_get(&m, 0);
	switch (m.label) {
	case MGMT_OP_HEALTH:    do_health(&r);              break;
	case MGMT_OP_SESSIONS:  do_sessions(&r, cursor);    break;
	case MGMT_OP_PROCESSES: do_processes(&r, cursor);   break;
	case MGMT_OP_CHAIN:     do_chain(&r, cursor);       break;
	case MGMT_OP_CHAIN_DAVE: do_chain_dave(&r, cursor); break;
	default:
		/* Sin rama = sin efecto.  Las operaciones CONTROL de sotabi (reap, politica de egreso, promote, quarantine, persona,
		 * centinela) existen en otro lado y MUTAN al honeypot: aca no hay camino hacia ellas.  Se distinguen de una op que
		 * simplemente no existe para que el operador vea la diferencia entre "no puedes" y "no hay". */
		rsp_begin(&r, MGMT_OP_IS_SOTABI_CONTROL(m.label) ? MGMT_E_DENIED : MGMT_E_BADOP);
		break;
	}
	sot_msg_reply(&r);
}

/* ── el arranque ────────────────────────────────────────────────────────────────────────────────────────────────── */

/* ¿Hay una UART en 0x2E8?  Se prueba el registro scratch (offset 7): se escribe un patron y se espera el eco.  Sin
 * dispositivo, un puerto de E/S no mapeado lee todo unos y el eco no vuelve.  NO toca `imode`: un canal de control que no
 * existe en el hardware o que el host no pidio no cambia el arranque (docs/management-plane.md §4.1). */
static int com4_present(void)
{
	const sot_cap_t cap = orch_io_cap_for_port(0x2EF);
	if (cap == 0) return 0;
	for (unsigned i = 0; i < 2; ++i) {
		const uint8_t pat = i ? 0x55 : 0xAE;
		if (sot_io_out8(cap, 0x2EF, pat) != 0) return 0;
		sot_io_in_t v = sot_io_in8(cap, 0x2EF);
		if (v.error || (uint8_t)v.result != pat) return 0;
	}
	return 1;
}

void orch_mgmt_start(void)
{
	const void *elf = NULL;
	unsigned long size = 0;
	const char *src = "?";

	if (g_mgmt_ep != 0) return;
	if (!com4_present()) {
		printf("[orch] mgmtd: sin UART de control en 0x2E8 · el plano de gestion no se lanza\n");
		return;
	}
	if (orch_program_load("sotOs-mgmtd", &elf, &size, &src) != 0) {
		printf("[orch] sotOs-mgmtd no esta en la imagen (binstore/CPIO) · el plano de gestion no se lanza\n");
		return;
	}
	/* La capacidad de ESCRITURA es una decision de despliegue (fw_cfg `opt/sotos/mgmt_write` = 1/on), nunca un valor por defecto: sin ella mgmtd se lanza con
	 * la capacidad de siempre y no tiene como pedirle nada a las ramas de escritura.  Un valor desconocido se INFORMA y se ignora: no se adivina un permiso. */
	int want_write = 0;
	{
		char w[16];
		const int wn = fwcfg_read_file("opt/sotos/mgmt_write", w, sizeof w);
		if (wn >= 0) {
			if (!strcmp(w, "1") || !strcmp(w, "on")) want_write = 1;
			else if (strcmp(w, "0") && strcmp(w, "off")) printf("[orch] fw_cfg opt/sotos/mgmt_write=\"%s\" no es 1|on|0|off · IGNORADO, sigue solo lectura\n", w);
		}
	}
	if (want_write && orch_cfg_start() != 0) {
		printf("[orch] mgmtd: se pidio la escritura pero no hay servidor STO que respalde las transacciones · SOLO LECTURA\n");
		want_write = 0;
	}
	sot_cap_t ep = 0;
	if (orch_spawn_mgmtd(elf, size, orch_get_sto_listen_ep(), lucas_clock_now_tsc(), want_write, &ep) != 0 || ep == 0) {
		printf("[orch] mgmtd: no se pudo lanzar\n");
		return;
	}
	g_mgmt_ep = ep;
	printf("[orch] mgmtd: canal de control en COM4 (0x2E8) · %s\n", want_write ? "ESCRITURA TRANSACCIONAL habilitada (fw_cfg opt/sotos/mgmt_write)" : "solo lectura");
}

#include <sot/ipc.h>
/* Native operator observe commands; request/reply contracts stay local. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <orch/proto.h>
#include <sotos/string.h>
#include <sotguard/event.h>
#include "console.h"
#include "commands_observe.h"
#include "command_catalog.h"

static const char *
anomaly_kind_label(uint16_t kind)
{
	switch (kind) {
	case ANOMALY_EV_WRITE:
		return "WRITE";
	case ANOMALY_EV_OPERATOR_PROMOTE:
		return "OPERATOR_PROMOTE";
	case ANOMALY_EV_PLEDGE_VIOLATION:
		return "PLEDGE_VIOLATION";
	case ANOMALY_EV_NET_PRECOMMIT:
		return "NET_PRECOMMIT";
	case ANOMALY_EV_CURVATURE:
		return "CURVATURE";
	case ANOMALY_EV_DNS_HIT:
		return "DNS_HIT";
	case ANOMALY_EV_TCP_OPEN:
		return "TCP_OPEN";
	case ANOMALY_EV_CRED_ACCESS:
		return "CRED_ACCESS · canary";
	case ANOMALY_EV_CONTAINED_WRITE:
		return "WRITE CONTAINED · base intact";
	case ANOMALY_EV_LATERAL_PIVOT:
		return "LATERAL PIVOT · decoy host";
	/* Process audit labels. */
	case ANOMALY_EV_PROCD_PROC_BORN:
		return "PROCD_PROC_BORN";
	case ANOMALY_EV_PROCD_PROC_EXITED:
		return "PROCD_PROC_EXITED";
	case ANOMALY_EV_PROCD_TIER_CHANGED:
		return "PROCD_TIER_CHANGED";
	case ANOMALY_EV_PROCD_FUNCTOR_REBOUND:
		return "PROCD_FUNCTOR_REBOUND";
	case ANOMALY_EV_PROCD_SYNTH_FORK:
		return "PROCD_SYNTH_FORK";
	case ANOMALY_EV_PROCD_DENIED_TIER3:
		return "PROCD_DENIED_TIER3";
	case ANOMALY_EV_PROCD_OTHER:
		return "PROCD_OTHER";
	/* Persistence audit labels. */
	case SOTGUARD_KIND_WAL_FULL_DROP:
		return "WAL_FULL_DROP";
	case SOTGUARD_KIND_WAL_TORN_RECORD:
		return "WAL_TORN_RECORD";
	case SOTGUARD_KIND_WAL_REPLAY_DONE:
		return "WAL_REPLAY_DONE";
	case SOTGUARD_KIND_SIMREBOOT_BEGIN:
		return "SIMREBOOT_BEGIN";
	case SOTGUARD_KIND_SIMREBOOT_END:
		return "SIMREBOOT_END";
	/* Service/timer audit labels. */
	case SOTGUARD_KIND_SOTINIT_SERVICE_START:
		return "SOTINIT_SERVICE_START";
	case SOTGUARD_KIND_SOTINIT_SERVICE_EXIT:
		return "SOTINIT_SERVICE_EXIT";
	case SOTGUARD_KIND_SOTINIT_SERVICE_FAILED:
		return "SOTINIT_SERVICE_FAILED";
	case SOTGUARD_KIND_SOTINIT_CYCLE_DETECTED:
		return "SOTINIT_CYCLE_DETECTED";
	case SOTGUARD_KIND_SOTINIT_UNIT_INVALID:
		return "SOTINIT_UNIT_INVALID";
	case SOTGUARD_KIND_SOTCRON_FIRE:
		return "SOTCRON_FIRE";
	case SOTGUARD_KIND_SOTCRON_FIRE_FAILED:
		return "SOTCRON_FIRE_FAILED";
	case SOTGUARD_KIND_SHELLHOOK_FIRED:
		return "SHELLHOOK_FIRED";
	case SOTGUARD_KIND_SHELLHOOK_SKIPPED:
		return "SHELLHOOK_SKIPPED";
	case SOTGUARD_KIND_SHELLHOOK_FAILED:
		return "SHELLHOOK_FAILED";
	case SOTGUARD_KIND_PERSISTENCE_INSTALL:
		return "PERSISTENCE_INSTALL";
	case SOTGUARD_KIND_PERSISTENCE_NEVER_ACTIVATE:
		return "PERSISTENCE_NEVER_ACTIVATE";
	case SOTGUARD_KIND_PERSISTENCE_NEVER_FIRE:
		return "PERSISTENCE_NEVER_FIRE";
	default:
		return "UNKNOWN";
	}
}

static int
cmd_anomaly_log(sot_cap_t orch_ep)
{
	sot_msg_t _m = {0};
	uint64_t _len_info = 0;
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_QUERY_ANOMALY_LOG;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	_len_info = _m.len;

	orch_anomaly_log_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	size_t rlen = _len_info;
	size_t rnwords = sizeof(reply) / sizeof(sot_word_t);
	if (rlen > rnwords)
		rlen = rnwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < rlen; ++i)
		dst[i] = sot_msg_get(&_m, i);

	printf("sotos> anomaly-log · %u recent event%s\n",
	    reply.count,
	    reply.count == 1 ? "" : "s");
	if (reply.count == 0) {
		printf("  (no events yet)\n");
		return 0;
	}
	/* One row per event, at most ~70 columns so it fits the 80-column console
	 * at 1920x1080 without wrapping.  pid is synthetic/display: the synthetic
	 * PID indexes the ring, the display PID is what the guest saw (0 once the
	 * slot was freed). */
	printf("  seq  event                           pid       detail\n");
	uint32_t n = reply.count;
	if (n > ORCH_ANOMALY_LOG_MAX)
		n = ORCH_ANOMALY_LOG_MAX;
	for (uint32_t i = 0; i < n; ++i) {
		const orch_anomaly_log_entry_t *e = &reply.entries[i];
		const char *label = anomaly_kind_label(e->kind);
		char pid[24];
		snprintf(pid,
		    sizeof(pid),
		    "%u/%u",
		    (unsigned)e->pid,
		    (unsigned)e->display_pid);
		printf("  %3u  %s", (unsigned)e->seq, label);
		/* Pad by glyphs, not bytes: labels carry a two-byte middle dot. */
		int width = 0;
		for (const char *c = label; *c; ++c)
			width += ((unsigned char)*c & 0xC0) != 0x80;
		for (; width < 32; ++width)
			putchar(' ');
		printf("%-9s ", pid);
		if (e->path_len != 0) {
			/* arg0..arg1 = last 16 bytes of the path (see
			 * orch_anomaly_log_append_path). */
			char tail[17];
			uint64_t a[2] = {e->arg0, e->arg1};
			memcpy(tail, a, 16);
			tail[16] = '\0';
			printf("%s%s\n", e->path_len > 16 ? "..." : "", tail);
		} else if (e->arg0 != 0 || e->arg1 != 0) {
			printf("0x%lx 0x%lx  kind=%u\n",
			    (unsigned long)e->arg0,
			    (unsigned long)e->arg1,
			    (unsigned)e->kind);
		} else {
			printf("kind=%u\n", (unsigned)e->kind);
		}
	}
	return 0;
}

/* Drain state is kept shell-side so `sottrace on` and `sottrace json on`
 * compose instead of clobbering each other; both ride one MR0 bitmask.
 * bit 1 = live drain, bit 16 = NDJSON (OCSF) rendering.  (Bit 8 is the serial
 * operator's "force live text to COM1" selector used by `watch`; the JSON
 * selector must not share it.) */
#define TRACE_LIVE_JSON_BIT 16u
static int g_sottrace_live_on;
static int g_sottrace_json_on;

static void
sottrace_push_mask(sot_cap_t orch_ep)
{
	sot_msg_t _m = {0};
	sot_msg_init(&_m, 0);
	sot_msg_set(&_m,
	    0,
	    (uint64_t)((sot_word_t)((g_sottrace_live_on ? 1u : 0u) |
		(g_sottrace_json_on ? TRACE_LIVE_JSON_BIT : 0u))));
	_m.label = ORCH_OP_TRACE_LIVE;
	_m.len = 1;
	sot_msg_call(orch_ep, &_m);
}

static int
cmd_sottrace_live(sot_cap_t orch_ep, int on)
{
	g_sottrace_live_on = on ? 1 : 0;
	sottrace_push_mask(orch_ep);
	printf("[sottrace] live drain %s%s\n",
	    on ? "ON" : "OFF",
	    (on && g_sottrace_json_on) ? " · NDJSON (OCSF)" : "");
	return 0;
}

/* sottrace json on|off: render the drain as one OCSF-shaped JSON object per
 * event instead of the human line, so the same ring feeds a SIEM or the
 * provenance ingest.  COM2 already carries the audit stream on its own UART,
 * so `sottrace json on` turns that terminal into an NDJSON pipe. */
static int
cmd_sottrace_json(sot_cap_t orch_ep, int on)
{
	g_sottrace_json_on = on ? 1 : 0;
	sottrace_push_mask(orch_ep);
	printf("[sottrace] structured export %s\n",
	    on ? "ON · NDJSON, OCSF 1.3.0 shape"
	       : "OFF · human-readable lines");
	if (on && !g_sottrace_live_on)
		printf(
		    "[sottrace] note: the drain is off · `sottrace on` to start streaming\n");
	return 0;
}

static int
cmd_watch(sot_cap_t orch_ep)
{
	sot_msg_t _m = {0};
	sot_msg_init(&_m, 0);
	/* Enable live drain and framebuffer output; leave quiet (bit 2) off.
	 * Suppressing serial traffic previously stalled inbound SSH under KVM:
	 * UART writes gave the QEMU I/O thread opportunities to service packets.
	 * Recheck tools/watch-combo-gate.sh before changing this mask. */
	/* bit3 keeps a serial operator's live feed on COM1. COM2 presence also
	 * selects operator boot, including run-demo's null auxiliary UART; using
	 * its default trace sink here would discard the monitor's live events. */
	sot_msg_set(&_m,
	    0,
	    (uint64_t)((sot_word_t)(3u |
		(sotshell_console_keyboard_active() ? 0u : 8u) |
		(g_sottrace_json_on ? TRACE_LIVE_JSON_BIT : 0u))));
	_m.label = ORCH_OP_TRACE_LIVE;
	_m.len = 1;
	sot_msg_call(orch_ep, &_m);
	printf("\033[2J\033[H");
	printf(
	    "================================================================\n");
	printf("  sotOs DECEPTION MONITOR · live attacker trace\n");
	printf(
	    "  CANARY=honey read · CONTAINED=write blocked · TIER=isolated\n");
	printf("  INBOUND=conn · RECON=fs open · (any key / F12 to stop)\n");
	printf(
	    "================================================================\n");
	fflush(stdout);
	for (;;) {
		if (sotshell_console_f12_pending())
			break; /* F12 returns control to the caller. */
		int c = sotshell_console_getchar();
		if (sotshell_console_f12_pending())
			break;
		if (c != 0)
			break; /* Any input stops the monitor. */
		sot_yield(); /* Allow the orchestrator to drain live events. */
	}
	/* Restore whatever the operator had set before `watch` (live/json)
	 * rather than hard-zeroing and dropping a structured export. */
	sottrace_push_mask(orch_ep);
	printf("\n[sottrace] deception monitor stopped\n");
	fflush(stdout);
	return 0;
}

static int
sottrace_payload_stream(
    sot_cap_t orch_ep, uint16_t conn_id, uint32_t dir_bit, const char *label)
{
	sot_msg_t _m = {0};
	uint32_t offset = 0, total = 0, dropped = 0;
	int found = 0;
	printf("[payload] %s conn=%u\n", label, conn_id);
	for (;;) {
		sot_msg_init(&_m, 0);
		sot_msg_set(&_m, 0, (uint64_t)(conn_id));
		sot_msg_set(&_m, 1, (uint64_t)(offset | dir_bit));
		_m.label = ORCH_OP_QUERY_TRACE_PAYLOAD;
		_m.len = 2;
		sot_msg_call(orch_ep, &_m);
		orch_trace_payload_reply_t pr;
		memset(&pr, 0, sizeof(pr));
		size_t nw = sizeof(pr) / sizeof(sot_word_t);
		sot_word_t *d = (sot_word_t *)&pr;
		for (size_t i = 0; i < nw; ++i)
			d[i] = sot_msg_get(&_m, i);
		found = pr.found;
		total = pr.total_len;
		dropped = pr.dropped;
		if (!pr.found || pr.page_len == 0)
			break;
		/* print the page as hex+ASCII, 16 bytes/line */
		for (uint32_t i = 0; i < pr.page_len; i += 16) {
			char line[80];
			int p = 0;
			p += snprintf(
			    line + p, sizeof(line) - p, "  %04x: ", offset + i);
			for (uint32_t j = 0; j < 16 && i + j < pr.page_len; ++j)
				p += snprintf(line + p,
				    sizeof(line) - p,
				    "%02x ",
				    pr.page[i + j]);
			printf("%s\n", line);
		}
		offset += pr.page_len;
		if (offset >= pr.total_len)
			break;
	}
	printf("[payload] %s conn=%u · %s · %u bytes (%u dropped)\n",
	    label,
	    conn_id,
	    found ? "found" : "no capture",
	    total,
	    dropped);
	return 0;
}

static int
cmd_sottrace_payload(sot_cap_t orch_ep, uint16_t conn_id)
{
	sottrace_payload_stream(orch_ep, conn_id, 0u, "IN");
	sottrace_payload_stream(orch_ep, conn_id, 0x80000000u, "OUT");
	return 0;
}

static int
cmd_sottrace_graph(sot_cap_t orch_ep, int all)
{
	sot_msg_t _m = {0};
	uint32_t offset = 0, total = 0;
	printf("[graph] BEGIN\n");
	if (!all)
		printf(
		    "[graph] sotboxes only, oldest first ('sottrace graph all' = raw dump)\n");
	for (;;) {
		sot_msg_init(&_m, 0);
		sot_msg_set(&_m, 0, (uint64_t)(all ? 1 : 0));
		sot_msg_set(&_m, 1, (uint64_t)(offset));
		_m.label = ORCH_OP_QUERY_TRACE_GRAPH;
		_m.len = 2;
		sot_msg_call(orch_ep, &_m);
		orch_trace_payload_reply_t gr;
		memset(&gr, 0, sizeof(gr));
		size_t nw = sizeof(gr) / sizeof(sot_word_t);
		sot_word_t *d = (sot_word_t *)&gr;
		for (size_t i = 0; i < nw; ++i)
			d[i] = sot_msg_get(&_m, i);
		total = gr.total_len;
		if (gr.page_len == 0)
			break;
		/* page bytes are NUL-free text lines; print directly */
		for (uint32_t i = 0; i < gr.page_len; ++i)
			putchar((char)gr.page[i]);
		offset += gr.page_len;
		if (offset >= gr.total_len)
			break;
	}
	printf("[graph] END (%u bytes)\n", total);
	return 0;
}

static int
cmd_sottrace(sot_cap_t orch_ep)
{
	sot_msg_t _m = {0};
	uint64_t _len_info = 0;
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_QUERY_TRACE_RING;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	_len_info = _m.len;

	orch_trace_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	size_t rlen = _len_info;
	size_t rnwords = sizeof(reply) / sizeof(sot_word_t);
	if (rlen > rnwords)
		rlen = rnwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < rlen; ++i)
		dst[i] = sot_msg_get(&_m, i);

	uint32_t n = reply.count;
	if (n > ORCH_TRACE_REPLY_MAX)
		n = ORCH_TRACE_REPLY_MAX;
	uint32_t syscalls = 0, tiers = 0;
	/* print oldest-first for readability (reply is newest-first) */
	for (int32_t i = (int32_t)n - 1; i >= 0; --i) {
		const orch_trace_entry_t *e = &reply.entries[i];
		switch (e->kind) {
		case SG_EV_SYSCALL_ENTER:
			printf(
			    "  [sottrace] tsc=%llu pid=%u ENTER sys=%llu arg0=0x%llx\n",
			    (unsigned long long)e->seq,
			    e->pid,
			    (unsigned long long)e->a,
			    (unsigned long long)e->b);
			syscalls++;
			break;
		case SG_EV_SYSCALL_EXIT:
			printf(
			    "  [sottrace] tsc=%llu pid=%u EXIT  sys=%llu ret=%lld\n",
			    (unsigned long long)e->seq,
			    e->pid,
			    (unsigned long long)e->a,
			    (long long)e->b);
			syscalls++;
			break;
		case SG_EV_TIER_ASSIGN:
			printf(
			    "  [sottrace] tsc=%llu pid=%u TIER  %llu->%llu\n",
			    (unsigned long long)e->seq,
			    e->pid,
			    (unsigned long long)e->a,
			    (unsigned long long)e->b);
			tiers++;
			break;
		case SG_EV_LIFECYCLE_STATE:
			printf(
			    "  [sottrace] tsc=%llu pid=%u STATE  %llu->%llu\n",
			    (unsigned long long)e->seq,
			    e->pid,
			    (unsigned long long)e->a,
			    (unsigned long long)e->b);
			break;
		case SG_EV_CANARY_READ:
			printf("  [sottrace] tsc=%llu pid=%u CANARY\n",
			    (unsigned long long)e->seq,
			    e->pid);
			break;
		case SG_EV_DNS_LOOKUP:
			printf("  [sottrace] tsc=%llu pid=%u DNS   ip=0x%llx\n",
			    (unsigned long long)e->seq,
			    e->pid,
			    (unsigned long long)e->a);
			break;
		case SG_EV_INBOUND_ACCEPT:
			/* a = remote ip_be · b = (remote_port_be<<16)|local_port_be */
			printf(
			    "  [sottrace] tsc=%llu pid=%u ACCEPT conn=%u rip=0x%llx rport=%u lport=%u\n",
			    (unsigned long long)e->seq,
			    e->pid,
			    e->pad,
			    (unsigned long long)e->a,
			    (unsigned)((e->b >> 16) & 0xFFFF),
			    (unsigned)(e->b & 0xFFFF));
			break;
		case SG_EV_CONN_CLOSE:
			/* a = rx bytes · b = tx bytes (low-32) */
			printf(
			    "  [sottrace] tsc=%llu pid=%u CLOSE conn=%u rx=%llu tx=%llu\n",
			    (unsigned long long)e->seq,
			    e->pid,
			    e->pad,
			    (unsigned long long)e->a,
			    (unsigned long long)e->b);
			break;
		case SG_EV_ISOLATED_WRITE_DROP:
			printf(
			    "  [sottrace] tsc=%llu pid=%u ISOLATED_WRITE_DROP conn=%u\n",
			    (unsigned long long)e->seq,
			    e->pid,
			    e->pad);
			break;
		default:
			printf("  [sottrace] tsc=%llu pid=%u kind=%u\n",
			    (unsigned long long)e->seq,
			    e->pid,
			    e->kind);
			break;
		}
	}
	printf(
	    "[sottrace] ok · %u events · %u syscalls · %u tier (total avail %u)\n",
	    reply.count,
	    syscalls,
	    tiers,
	    reply.total);
	return 0;
}

static int
incident_severity(uint16_t kind)
{
	switch (kind) {
	case ANOMALY_EV_CRED_ACCESS:
	case ANOMALY_EV_DNS_HIT:
	case ANOMALY_EV_CURVATURE:
	case ANOMALY_EV_UNLINK:
	case ANOMALY_EV_LATERAL_PIVOT:
		return 2;
	case ANOMALY_EV_NET_PRECOMMIT:
	case ANOMALY_EV_TCP_OPEN:
	case ANOMALY_EV_CONTAINED_WRITE:
	case ANOMALY_EV_PLEDGE_VIOLATION:
	case ANOMALY_EV_MSYSCALL:
		return 1;
	default:
		return 0;
	}
}

static const char *
incident_verdict(int sev)
{
	return (sev >= 2) ? "hostile-intent"
	    : (sev == 1)  ? "suspect"
			  : "benign";
}

static int
cmd_incident(sot_cap_t orch_ep)
{
	sot_msg_t _m = {0};
	uint64_t _len_info = 0;
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_QUERY_ANOMALY_LOG;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	_len_info = _m.len;

	orch_anomaly_log_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	size_t rlen = _len_info;
	size_t rnwords = sizeof(reply) / sizeof(sot_word_t);
	if (rlen > rnwords)
		rlen = rnwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < rlen; ++i)
		dst[i] = sot_msg_get(&_m, i);

	printf("\n═══ INCIDENT SUMMARY ═══\n");
	uint32_t n = reply.count;
	if (n > ORCH_ANOMALY_LOG_MAX)
		n = ORCH_ANOMALY_LOG_MAX;
	if (n == 0) {
		printf("  (no anomaly events observed)\n");
		return 0;
	}

	/* Roll up per synthetic_pid · worst severity + event count. */
	uint32_t pids[ORCH_ANOMALY_LOG_MAX];
	uint32_t disp[ORCH_ANOMALY_LOG_MAX];
	int cnt[ORCH_ANOMALY_LOG_MAX];
	int sev[ORCH_ANOMALY_LOG_MAX];
	int np = 0, hostile = 0;
	for (uint32_t i = 0; i < n; ++i) {
		const orch_anomaly_log_entry_t *e = &reply.entries[i];
		int idx = -1;
		for (int j = 0; j < np; ++j)
			if (pids[j] == e->pid) {
				idx = j;
				break;
			}
		if (idx < 0) {
			idx = np++;
			pids[idx] = e->pid;
			disp[idx] = e->display_pid;
			cnt[idx] = 0;
			sev[idx] = 0;
		}
		cnt[idx]++;
		int s = incident_severity(e->kind);
		if (s > sev[idx])
			sev[idx] = s;
	}
	for (int j = 0; j < np; ++j) {
		if (sev[j] >= 2)
			hostile++;
		printf("  pid=%u (display=%u) · %d event%s · VERDICT: %s\n",
		    pids[j],
		    disp[j],
		    cnt[j],
		    cnt[j] == 1 ? "" : "s",
		    incident_verdict(sev[j]));
	}
	printf("  total: %d process%s observed · %d hostile-intent · "
	       "0 exfil to real network (synth-redirected)\n",
	    np,
	    np == 1 ? "" : "es",
	    hostile);
	return 0;
}

static int
cmd_dump_heap(sot_cap_t orch_ep, int pid, const char *out_path)
{
	sot_msg_t _m = {0};
	uint64_t _len_dinfo = 0;
	if (pid <= 0 || !out_path || !*out_path) {
		printf("usage: dump-heap <pid> <out_path>\n");
		return -1;
	}
	orch_dump_heap_msg_t msg;
	memset(&msg, 0, sizeof(msg));
	msg.target_pid = (uint32_t)pid;
	strlcpy(msg.out_path, out_path, sizeof(msg.out_path));

	size_t dnwords = sizeof(msg) / sizeof(sot_word_t);
	sot_word_t *dsrc = (sot_word_t *)&msg;
	sot_msg_init(&_m, 0);
	for (size_t i = 0; i < dnwords; ++i)
		sot_msg_set(&_m, i, (uint64_t)(dsrc[i]));
	_m.label = ORCH_OP_DUMP_HEAP;
	_m.len = dnwords;
	sot_msg_call(orch_ep, &_m);
	_len_dinfo = _m.len;

	orch_dump_heap_reply_t dreply;
	memset(&dreply, 0, sizeof(dreply));
	size_t drlen = _len_dinfo;
	size_t drnwords = sizeof(dreply) / sizeof(sot_word_t);
	if (drlen > drnwords)
		drlen = drnwords;
	sot_word_t *ddst = (sot_word_t *)&dreply;
	for (size_t i = 0; i < drlen; ++i)
		ddst[i] = sot_msg_get(&_m, i);

	if (dreply.bytes_dumped < 0) {
		printf("[dump-heap] FAIL pid=%d rc=%ld (brk=[0x%lx,0x%lx))\n",
		    pid,
		    (long)dreply.bytes_dumped,
		    (unsigned long)dreply.brk_base,
		    (unsigned long)dreply.brk_top);
		return 1;
	}
	printf("[dump-heap] pid=%d bytes=%ld path=%s brk=[0x%lx,0x%lx)\n",
	    pid,
	    (long)dreply.bytes_dumped,
	    out_path,
	    (unsigned long)dreply.brk_base,
	    (unsigned long)dreply.brk_top);
	return 0;
}

static int
cmd_tpm_pcrs(sot_cap_t orch_ep)
{
	sot_msg_t _m = {0};
	uint64_t _len_info = 0;
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_TPM_PCRS;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	_len_info = _m.len;

	orch_tpm_pcrs_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	size_t rlen = _len_info;
	size_t rnwords = sizeof(reply) / sizeof(sot_word_t);
	if (rlen > rnwords)
		rlen = rnwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < rlen; ++i)
		dst[i] = sot_msg_get(&_m, i);

	if (!reply.available) {
		printf(
		    "[tpm-pcrs] TPM not available (boot without -device tpm-tis)\n");
		return 0;
	}
	printf("[tpm-pcrs] PCR-8=  ");
	for (int i = 0; i < 32; i++)
		printf("%02x", reply.pcr8[i]);
	printf("\n[tpm-pcrs] PCR-9=  ");
	for (int i = 0; i < 32; i++)
		printf("%02x", reply.pcr9[i]);
	printf("\n[tpm-pcrs] PCR-10= ");
	for (int i = 0; i < 32; i++)
		printf("%02x", reply.pcr10[i]);
	printf("\n");
	return 0;
}

static int
hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (c - 'A');
	return -1;
}

static int
cmd_tpm_quote(sot_cap_t orch_ep, const char *nonce_hex)
{
	sot_msg_t _m = {0};
	uint64_t _len_info = 0;
	/* Default nonce when caller passes NULL or empty string. */
	if (!nonce_hex || !*nonce_hex) {
		nonce_hex = "deadbeef";
	}

	/* Parse hex string (even length, [0-9a-fA-F]) into raw bytes. */
	uint8_t nonce[TPM_QUOTE_MAX_NONCE];
	memset(nonce, 0, sizeof(nonce));
	size_t hexlen = 0;
	while (nonce_hex[hexlen])
		hexlen++;
	if (hexlen & 1) {
		printf(
		    "[tpm-quote] error: nonce hex must have even length (got %zu)\n",
		    hexlen);
		return 1;
	}
	size_t nbytes = hexlen / 2;
	if (nbytes > TPM_QUOTE_MAX_NONCE) {
		printf("[tpm-quote] error: nonce too long (max %d bytes)\n",
		    TPM_QUOTE_MAX_NONCE);
		return 1;
	}
	for (size_t i = 0; i < nbytes; ++i) {
		int hi = hex_nibble(nonce_hex[i * 2]);
		int lo = hex_nibble(nonce_hex[i * 2 + 1]);
		if (hi < 0 || lo < 0) {
			printf(
			    "[tpm-quote] error: invalid hex character in nonce\n");
			return 1;
		}
		nonce[i] = (uint8_t)((hi << 4) | lo);
	}

	sot_msg_init(&_m, 0);

	/* Pack nonce_len in MR(0), then nonce bytes 8/word starting at MR(1). */
	sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)nbytes));
	size_t nonce_words = (nbytes + 7) / 8;
	for (size_t i = 0; i < nonce_words; ++i) {
		sot_word_t w = 0;
		size_t chunk = (nbytes - i * 8 < 8) ? nbytes - i * 8 : 8;
		memcpy(&w, nonce + i * 8, chunk);
		sot_msg_set(&_m, 1 + i, (uint64_t)(w));
	}
	_m.label = ORCH_OP_TPM_QUOTE;
	_m.len = 1 + nonce_words;
	sot_msg_call(orch_ep, &_m);
	_len_info = _m.len;

	orch_tpm_quote_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	size_t rlen = _len_info;
	size_t rnwords = sizeof(reply) / sizeof(sot_word_t);
	if (rlen > rnwords)
		rlen = rnwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < rlen; ++i)
		dst[i] = sot_msg_get(&_m, i);

	if (!reply.available) {
		printf(
		    "[tpm-quote] TPM not available (boot without -device tpm-tis)\n");
		return 0;
	}
	printf("[tpm-quote] nonce=  ");
	for (size_t i = 0; i < nbytes; ++i)
		printf("%02x", nonce[i]);
	printf("\n[tpm-quote] sig_len=%u\n", (unsigned)reply.sig_len);
	printf("[tpm-quote] sig=    ");
	uint32_t slen = reply.sig_len;
	if (slen > TPM_QUOTE_MAX_SIG_BYTES)
		slen = TPM_QUOTE_MAX_SIG_BYTES;
	for (uint32_t i = 0; i < slen; ++i)
		printf("%02x", reply.sig[i]);
	printf("\n");
	return 0;
}

static int
anomaly_log_from_args(sot_cap_t orch_ep, const char *input)
{
	(void)input;

	return cmd_anomaly_log(orch_ep);
}

static int
sottrace_from_args(sot_cap_t orch_ep, const char *input)
{
	/* Parse the raw argument tail: on/off toggle live drain; no argument
	 * snapshots the event ring. */
	const char *arg = input;
	while (*arg == ' ')
		arg++;
	if (strcmp(arg, "on") == 0)
		return cmd_sottrace_live(orch_ep, 1);
	if (strcmp(arg, "off") == 0)
		return cmd_sottrace_live(orch_ep, 0);
	if (strcmp(arg, "graph") == 0)
		return cmd_sottrace_graph(orch_ep, 0);
	if (strcmp(arg, "graph all") == 0)
		return cmd_sottrace_graph(orch_ep, 1);
	if (strncmp(arg, "json", 4) == 0 && (arg[4] == ' ' || arg[4] == '\0')) {
		const char *v = arg + 4;
		while (*v == ' ')
			v++;
		if (strcmp(v, "off") == 0)
			return cmd_sottrace_json(orch_ep, 0);
		if (strcmp(v, "on") == 0 || *v == '\0')
			return cmd_sottrace_json(orch_ep, 1);
		printf("usage: sottrace json [on|off]\n");
		return 0;
	}
	if (strncmp(arg, "payload", 7) == 0 &&
	    (arg[7] == ' ' || arg[7] == '\0')) {
		const char *n = arg + 7;
		while (*n == ' ')
			n++;
		int id = atoi(n);
		return cmd_sottrace_payload(orch_ep, (uint16_t)id);
	}
	return cmd_sottrace(orch_ep);
}

static int
watch_from_args(sot_cap_t orch_ep, const char *input)
{
	(void)input;

	return cmd_watch(orch_ep);
}

static int
incident_from_args(sot_cap_t orch_ep, const char *input)
{
	(void)input;

	return cmd_incident(orch_ep);
}

static int
dump_heap_from_args(sot_cap_t orch_ep, const char *input)
{
	/* Capture the selected sotbox heap to a filesystem path. */
	const char *rest = input;
	while (*rest == ' ')
		++rest;
	if (!*rest) {
		printf("usage: dump-heap <pid> <out_path>\n");
		return -1;
	}
	char pid_buf[16];
	size_t pi = 0;
	while (rest[pi] && rest[pi] != ' ' && pi < sizeof(pid_buf) - 1) {
		pid_buf[pi] = rest[pi];
		++pi;
	}
	pid_buf[pi] = '\0';
	int dpid = atoi(pid_buf);
	const char *path = rest + pi;
	while (*path == ' ')
		++path;
	if (!*path) {
		printf("usage: dump-heap <pid> <out_path>\n");
		return -1;
	}
	return cmd_dump_heap(orch_ep, dpid, path);
}

static int
tpm_pcrs_from_args(sot_cap_t orch_ep, const char *input)
{
	(void)input;

	return cmd_tpm_pcrs(orch_ep);
}

static int
tpm_quote_from_args(sot_cap_t orch_ep, const char *input)
{
	/* Optional positional arg: nonce_hex.  When missing, cmd_tpm_quote
	 * defaults to "deadbeef". */
	const char *arg = input;
	while (*arg == ' ')
		arg++;
	return cmd_tpm_quote(orch_ep, arg);
}

struct command_entry {
	enum sotshell_command_id id;
	int (*run)(sot_cap_t, const char *);
};

static const struct command_entry commands[] = {
    {SHELL_CMD_ANOMALY_LOG, anomaly_log_from_args},
    {SHELL_CMD_SOTTRACE, sottrace_from_args},
    {SHELL_CMD_WATCH, watch_from_args},
    {SHELL_CMD_INCIDENT, incident_from_args},
    {SHELL_CMD_DUMP_HEAP, dump_heap_from_args},
    {SHELL_CMD_TPM_PCRS, tpm_pcrs_from_args},
    {SHELL_CMD_TPM_QUOTE, tpm_quote_from_args},
};

bool
sotshell_observe_dispatch(
    sot_cap_t orch_ep, const char *name, const char *args, int *status)
{
	enum sotshell_command_id id = sotshell_catalog_find(name);

	for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
		if (id == commands[i].id) {
			*status = commands[i].run(orch_ep, args);
			return true;
		}
	}
	return false;
}

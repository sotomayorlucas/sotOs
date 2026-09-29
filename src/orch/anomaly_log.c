#include <string.h>
#include <orch/anomaly_log.h>

uint32_t sotbox_synthetic_to_display_pid(uint32_t pid);

static orch_anomaly_log_entry_t g_anomaly_log[ORCH_ANOMALY_LOG_MAX];
static uint16_t g_anomaly_log_seq, g_anomaly_log_head;
static uint8_t g_anomaly_log_full;

void
orch_anomaly_log_append(
    uint32_t pid, uint16_t kind, uint64_t arg0, uint64_t arg1)
{
	orch_anomaly_log_entry_t *e = &g_anomaly_log[g_anomaly_log_head];
	e->pid = pid;
	e->kind = kind;
	e->seq = ++g_anomaly_log_seq;
	e->arg0 = arg0;
	e->arg1 = arg1;
	g_anomaly_log_head =
	    (uint16_t)((g_anomaly_log_head + 1) % ORCH_ANOMALY_LOG_MAX);
	if (g_anomaly_log_head == 0)
		g_anomaly_log_full = 1;
}

int
orch_anomaly_log_snapshot(orch_anomaly_log_entry_t *out, int max)
{
	if (!out || max <= 0)
		return 0;
	uint16_t total =
	    g_anomaly_log_full ? ORCH_ANOMALY_LOG_MAX : g_anomaly_log_head;
	uint16_t start = g_anomaly_log_full ? g_anomaly_log_head : 0;
	int n = 0;
	for (uint16_t k = 0; k < total && n < max; ++k) {
		uint16_t idx = (uint16_t)((start + k) % ORCH_ANOMALY_LOG_MAX);
		out[n] = g_anomaly_log[idx];
		out[n].display_pid =
		    sotbox_synthetic_to_display_pid(g_anomaly_log[idx].pid);
		++n;
	}
	return n;
}

/* Strong bridge for the weak WAL hook: system events have PID zero. */
void
sotfs_wal_audit_emit(uint16_t kind, uint64_t arg0)
{
	orch_anomaly_log_append(0, kind, arg0, 0);
}

void
orch_anomaly_log_read_reply(orch_anomaly_log_reply_t *out)
{
	memset(out, 0, sizeof(*out));
	out->count = (uint32_t)orch_anomaly_log_snapshot(
	    out->entries, ORCH_ANOMALY_LOG_MAX);
}

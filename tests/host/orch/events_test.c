/* Production journal and event consumer, with deterministic notification,
 * PID translation and WAL services. The ring publisher/drainer are real. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <orch/anomaly_log.h>
#include <procd/events.h>
#include <sotfs/wal.h>
#include "procd_events.h"

void sotfs_wal_audit_emit(uint16_t kind, uint64_t arg0);

static sot_word_t signal_badge = 1, words[3];
static unsigned translations, pid_offset = 100;
static int wal_result;
_Alignas(64) static unsigned char shm[PROCD_SHM_BYTES];

uint32_t
sotbox_synthetic_to_display_pid(uint32_t pid)
{
	++translations;
	return pid ? pid + pid_offset : 0;
}

sot_word_t
sot_GetMR(int i)
{
	(void)i;
	return 0;
}

sot_MessageInfo_t
sot_Poll(sot_cap_t cap, sot_word_t *badge)
{
	printf("poll cap=%llu badge=%llu\n",
	    (unsigned long long)cap,
	    (unsigned long long)signal_badge);
	*badge = signal_badge;
	signal_badge = 0;
	return sot_MessageInfo_new(0, 0, 0, 0);
}

void
sot_SetMR(int i, sot_word_t word)
{
	assert(i >= 0 && i < 3);
	words[i] = word;
}

void
sot_NBSend(sot_cap_t ep, sot_MessageInfo_t info)
{
	assert(info.label == 0 && info.length == 3);
	printf("send ep=%llu op=%llu slot=%llu extra=%llu\n",
	    (unsigned long long)ep,
	    (unsigned long long)words[0],
	    (unsigned long long)words[1],
	    (unsigned long long)words[2]);
}

static void
bytes(const void *ptr, size_t n)
{
	const unsigned char *p = ptr;
	for (size_t i = 0; i < n; ++i)
		printf("%02x", p[i]);
	putchar('\n');
}

int
sotfs_wal_log_procd_mut(const sotfs_wal_payload_procd_mut_t *record)
{
	printf("wal rc=%d ", wal_result);
	bytes(record, sizeof(*record));
	return wal_result;
}

static void
reply(void)
{
	orch_anomaly_log_reply_t out;
	memset(&out, 0xa5, sizeof(out));
	orch_anomaly_log_read_reply(&out);
	printf("reply translations=%u ", translations);
	bytes(&out, sizeof(out));
}

static void
journal(int count, int max)
{
	for (int i = 0; i < count; ++i)
		orch_anomaly_log_append(i % 7, (uint16_t)i, i * 11u, i * 17u);
	orch_anomaly_log_entry_t out[18];
	memset(out, 0xa5, sizeof(out));
	int n = orch_anomaly_log_snapshot(out, max);
	printf("snapshot n=%d translations=%u ", n, translations);
	bytes(out, sizeof(out));
	printf("null=%d\n", orch_anomaly_log_snapshot(NULL, max));
	reply();
	pid_offset = 700;
	reply();
	sotfs_wal_audit_emit(31, 123456);
	reply();
}

static void
pump(int count, int mode)
{
	procd_shm_header_t *hdr = (procd_shm_header_t *)shm;
	hdr->magic = PROCD_SHM_MAGIC;
	hdr->table_ofs = 128;
	hdr->table_n = PROCD_MAX_PROCS;
	hdr->evring_ofs = 128 * 1024;
	procd_event_ring_t *ring =
	    (procd_event_ring_t *)(shm + hdr->evring_ofs);
	proc_t *table = (proc_t *)(shm + hdr->table_ofs);
	for (int i = 0; i < 8; ++i) {
		proc_t *p = &table[i];
		p->version = mode == 5 ? 1 : 2;
		p->slot = i;
		p->synthetic_pid = 800 + i;
		p->ppid = 4;
		p->pgid = 5;
		p->sid = 6;
		p->tier = PROC_TIER_2;
		p->state = mode == 6 ? PROC_STATE_FREE : PROC_STATE_RUNNING;
		p->functor_fs = 11;
		p->functor_net = 12;
		p->functor_proc = 13;
		p->pledge_mask = 0x12345;
	}
	const uint32_t kinds[] = {PROCD_EV_PROC_BORN,
	    PROCD_EV_PROC_EXITED,
	    PROCD_EV_TIER_CHANGED,
	    PROCD_EV_FUNCTOR_REBOUND,
	    PROCD_EV_SYNTH_FORK,
	    PROCD_EV_DENIED_TIER3,
	    PROCD_EV_PROC_REAPED,
	    PROCD_EV_EXEC_OK};
	procd_event_ring_init(ring);
	for (int i = 0; i < count; ++i)
		procd_event_publish(ring, kinds[i % 8], i % 8, 1000 + i);
	if (mode == 3 || mode == 9)
		hdr->magic = 0;
	if (mode == 10)
		hdr->table_n = 2;
	if (mode == 11)
		wal_result = -1;
	orch_procd_events_bind(mode == 1 ? 0 : 17, mode == 2 ? NULL : shm);
	if (mode == 7)
		signal_badge = 0;
	puts("first");
	orch_procd_events_poll(mode == 8 ? 0 : 19, mode != 4);
	reply();
	puts("no notification");
	orch_procd_events_poll(19, true);
	reply();
	if (mode == 9)
		hdr->magic = PROCD_SHM_MAGIC;
	if (mode == 12) {
		/* Rebinding preserves the consumer cursor; a reset writer is handled
         * by the production ring drainer on the next notification. */
		orch_procd_events_bind(17, shm);
		procd_event_ring_init(ring);
	}
	for (int pass = 0; pass < 3; ++pass) {
		signal_badge = 3;
		printf("next %d\n", pass);
		orch_procd_events_poll(19, true);
		reply();
	}
}

int
main(int argc, char **argv)
{
	assert(argc == 4);
	if (strcmp(argv[1], "journal") == 0)
		journal(atoi(argv[2]), atoi(argv[3]));
	else {
		assert(strcmp(argv[1], "pump") == 0);
		pump(atoi(argv[2]), atoi(argv[3]));
	}
	return 0;
}

#include <sot/ipc.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <orch/proto.h>
#include <orch/anomaly_log.h>
#include <procd/events.h>
#include <procd/proc.h>
#include <procd/shm.h>
#include <sotfs/wal.h>
#include <sotinit/proto.h>
#include "procd_events.h"
/* The consumer owns its cursor; procd owns the shared ring and table. */
static struct {
	sot_cap_t notification;
	void *shm;
	procd_event_ring_t *ring;
	uint64_t tail, signals;
} channel;

void
orch_procd_events_bind(sot_cap_t notification, void *shm)
{
	channel.notification = notification;
	channel.shm = shm;
	channel.ring = NULL;
}

static void
orch_procd_wal_mirror_slot(uint32_t slot, bool wal_ready)
{
	if (!wal_ready || channel.shm == NULL)
		return;
	if (slot == 0 || slot >= PROCD_MAX_PROCS)
		return;

	procd_shm_header_t *hdr = (procd_shm_header_t *)channel.shm;
	if (hdr->magic != PROCD_SHM_MAGIC || slot >= hdr->table_n)
		return;
	const volatile proc_t *p =
	    (const volatile proc_t *)((const uint8_t *)channel.shm +
		hdr->table_ofs + (size_t)slot * sizeof(proc_t));

	/* Bounded best-effort read; preserve the existing eight-attempt policy. */
	proc_t snap;
	int ok = 0;
	for (int tries = 0; tries < 8; ++tries) {
		uint64_t v1 = p->version;
		if (v1 & 1ull)
			continue;
		memcpy(&snap, (const void *)p, sizeof(snap));
		uint64_t v2 = p->version;
		if (v1 == v2) {
			ok = 1;
			break;
		}
	}
	if (!ok || snap.state == PROC_STATE_FREE)
		return;

	sotfs_wal_payload_procd_mut_t rec;
	memset(&rec, 0, sizeof(rec));
	rec.slot = snap.slot;
	rec.synthetic_pid = snap.synthetic_pid;
	rec.ppid = snap.ppid;
	rec.pgid = snap.pgid;
	rec.sid = snap.sid;
	rec.tier = (uint16_t)snap.tier;
	rec.functor_fs = snap.functor_fs;
	rec.functor_net = snap.functor_net;
	rec.functor_proc = snap.functor_proc;
	rec.state = (uint8_t)snap.state;
	rec.pledge_mask = snap.pledge_mask;
	(void)sotfs_wal_log_procd_mut(&rec);
}

void
orch_procd_events_poll(sot_cap_t init_ep, bool wal_ready)
{
	sot_msg_t _m = {0};
	if (channel.notification == 0)
		return;
	sot_word_t badge = 0;
	sot_msg_poll(channel.notification, &_m);
	badge = (sot_word_t)_m.badge;
	if (badge == 0)
		return;
	channel.signals++;

	if (channel.ring == NULL && channel.shm != NULL) {
		procd_shm_header_t *hdr = (procd_shm_header_t *)channel.shm;
		if (hdr->magic == PROCD_SHM_MAGIC && hdr->evring_ofs > 0 &&
		    hdr->evring_ofs + sizeof(procd_event_ring_t) <=
			PROCD_SHM_BYTES) {
			channel.ring =
			    (procd_event_ring_t *)((uint8_t *)channel.shm +
				hdr->evring_ofs);
			printf(
			    "[orch] procd ring resolved · base=%p evring_ofs=%u ring=%p\n",
			    channel.shm,
			    (unsigned)hdr->evring_ofs,
			    (void *)channel.ring);
		}
	}
	if (channel.ring != NULL) {
		/* Preserve the per-notification budget; no synthetic rearm on backlog. */
		procd_event_t buf[16];
		int overflow = 0;
		uint32_t n = procd_event_drain(
		    channel.ring, &channel.tail, buf, 16, &overflow);
		for (uint32_t i = 0; i < n; i++) {
			printf("[orch] procd-ev kind=0x%02x slot=%u seq=%lu\n",
			    (unsigned)buf[i].kind,
			    (unsigned)buf[i].slot,
			    (unsigned long)buf[i].seq);

			uint16_t skind;
			uint64_t arg1;
			switch (buf[i].kind) {
			case PROCD_EV_PROC_BORN:
				skind = ANOMALY_EV_PROCD_PROC_BORN;
				arg1 = 0;
				break;
			case PROCD_EV_PROC_EXITED:
				skind = ANOMALY_EV_PROCD_PROC_EXITED;
				arg1 = (uint64_t)buf[i].extra32;
				break;
			case PROCD_EV_TIER_CHANGED:
				skind = ANOMALY_EV_PROCD_TIER_CHANGED;
				arg1 = (uint64_t)buf[i].extra32;
				break;
			case PROCD_EV_FUNCTOR_REBOUND:
				skind = ANOMALY_EV_PROCD_FUNCTOR_REBOUND;
				arg1 = (uint64_t)buf[i].extra32;
				break;
			case PROCD_EV_SYNTH_FORK:
				skind = ANOMALY_EV_PROCD_SYNTH_FORK;
				arg1 = (uint64_t)buf[i].extra32;
				break;
			case PROCD_EV_DENIED_TIER3:
				skind = ANOMALY_EV_PROCD_DENIED_TIER3;
				arg1 = (uint64_t)buf[i].extra32;
				break;
			default:
				skind = ANOMALY_EV_PROCD_OTHER;
				arg1 = (uint64_t)buf[i].kind;
				break;
			}
			orch_anomaly_log_append((uint32_t)buf[i].slot,
			    skind,
			    (uint64_t)buf[i].slot,
			    arg1);

			/* Mirror current table state, not necessarily state at event time. */
			orch_procd_wal_mirror_slot(
			    (uint32_t)buf[i].slot, wal_ready);

			/* NBSend may drop; an attempted send is not an acknowledgement. */
			if (init_ep != 0 &&
			    buf[i].kind == PROCD_EV_PROC_EXITED) {
				sot_msg_init(&_m, 0);
				sot_msg_set(
				    &_m, 0, (uint64_t)(SOTINIT_OP_PROC_EXITED));
				sot_msg_set(&_m,
				    1,
				    (uint64_t)((sot_word_t)buf[i].slot));
				sot_msg_set(&_m,
				    2,
				    (uint64_t)((sot_word_t)buf[i].extra32));
				_m.label = 0;
				_m.len = 3;
				sot_msg_nbsend(init_ep, &_m);
				printf(
				    "[orch] proc_exited · forwarded slot=%u code=%u to sotinit\n",
				    (unsigned)buf[i].slot,
				    (unsigned)buf[i].extra32);
			}
		}
		if (overflow) {
			printf("[orch] procd ring overflow · lag drop\n");
		}
	} else {

		printf(
		    "[orch] procd-ev kind=0x10 slot=0 seq=0 · NTF-only (signals=%lu)\n",
		    (unsigned long)channel.signals);
		printf("[orch] procd signaled · badge=0x%lx\n",
		    (unsigned long)badge);
	}
}

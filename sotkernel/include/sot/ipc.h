/*
 * sot/ipc.h -- the native IPC vocabulary of sotOs (M2 of sotkernel/docs/native-api-design.md).
 *
 * A message is a VALUE on the caller's stack: label, length and up to SOT_MSG_WORDS words.  There are no implicit "message registers" shared
 * between calls (the old model: sot_SetMR / sot_GetMR on a per-thread buffer), so a function that sends or receives says exactly which
 * message it is working on.
 *
 * Phase B: every call is one kernel entry (libsot/sot.h): words 0..2 travel in registers, words 3.. and the capabilities through the
 * thread's IPC buffer, which the kernel reads and writes in each side's own address space.
 */
#ifndef SOT_IPC_H
#define SOT_IPC_H

#include <stdint.h>
#include <sot/types.h>
#include <sotk/abi.h>
#include "../../libsot/sot.h"

#define SOT_MSG_WORDS 120		/* what the IPC buffer holds (the legacy message-length limit) */

typedef struct sot_message {
	uint64_t	label;
	uint64_t	len;		/* words in use */
	uint64_t	ncaps;		/* capabilities travelling with the message (send: caps[0..ncaps-1]) */
	sot_cap_t	caps[3];
	uint64_t	badge;		/* recv: the badge of the capability the sender used */
	uint64_t	w[SOT_MSG_WORDS];
} sot_msg_t;

static inline void
sot_msg_init(sot_msg_t *m, uint64_t label)
{
	m->label = label;
	m->len = 0;
	m->ncaps = 0;
	m->badge = 0;
}

/* a capability travels with the message (the receiver needs a receive path for it) */
static inline void
sot_msg_add_cap(sot_msg_t *m, sot_cap_t cap)
{
	m->caps[m->ncaps++] = cap;
}

/* append one word */
static inline void
sot_msg_put(sot_msg_t *m, uint64_t v)
{
	m->w[m->len++] = v;
}

/* word i (and every word below it that was never set is left as it was) */
static inline void
sot_msg_set(sot_msg_t *m, unsigned i, uint64_t v)
{
	m->w[i] = v;
	if (i >= m->len)
		m->len = i + 1;
}

static inline uint64_t
sot_msg_get(const sot_msg_t *m, unsigned i)
{
	return i < SOT_MSG_WORDS ? m->w[i] : 0;
}

#ifdef SOT_HOST_IPC
#include <sot/host_ipc.h>
#else
/* the calling thread's IPC buffer (registered with the kernel at thread creation) */
extern __thread struct sot_ipcbuf *sot__ipcbuf;	/* sotrt: set at the thread's start */
/* the frame this thread registered with SOT_OBJ_SET_FAULTFRAME (NULL = none): fault messages flagged SOT_FAULT_FRAME carry their
 * words there instead of in the IPC buffer, and sot__xfer puts them back into the message, so callers see the same message either way */
extern __thread volatile uint64_t *sot__faultframe;

static inline struct sot_ipcbuf *
sot__ib(void)
{
	return sot__ipcbuf;
}

#define SOT__NB (1ULL << 62)	/* in the slot: never block */

/* One IPC entry. `in` (may be NULL) is sent, `out` (may be NULL) receives what comes back. */
static inline int64_t
sot__xfer(uint64_t nr, uint64_t slot, const sot_msg_t *in, sot_msg_t *out)
{
	struct sot_msg raw = { 0 };
	struct sot_ipcbuf *ib = sot__ib();
	int64_t rc;

	if (in != NULL) {
		uint64_t n = in->len > SOT_MSG_WORDS ? SOT_MSG_WORDS : in->len;

		for (uint64_t i = 3; i < n; i++)
			ib->mr[i] = in->w[i];
		for (uint64_t i = 0; i < in->ncaps && i < 3; i++)
			ib->caps[i] = in->caps[i];
		raw.w[0] = SOT_INFO(in->label, n, in->ncaps);
		raw.w[1] = in->w[0];
		raw.w[2] = in->w[1];
		raw.w[3] = in->w[2];
	}
	rc = sot_ipc(nr, slot, &raw);
	if (out != NULL) {
		uint64_t n = SOT_INFO_LEN(raw.w[0]);

		out->label = SOT_INFO_LABEL(raw.w[0]);
		out->len = n > SOT_MSG_WORDS ? SOT_MSG_WORDS : n;
		out->ncaps = SOT_INFO_NCAPS(raw.w[0]);
		out->badge = raw.badge;
		out->w[0] = raw.w[1];
		out->w[1] = raw.w[2];
		out->w[2] = raw.w[3];
		for (uint64_t i = 3; i < out->len; i++)
			out->w[i] = ib->mr[i];
		for (uint64_t i = out->len < 3 ? 3 : out->len; i < SOT_MSG_WORDS; i++)	/* what the sender did not send reads as 0 */
			out->w[i] = 0;
		for (uint64_t i = out->len; i < 3; i++)
			out->w[i] = 0;
		if ((out->label & SOT_FAULT_FRAME) != 0 && sot__faultframe != NULL) {
			out->label &= ~SOT_FAULT_FRAME;
			out->len = SOT_FAULTFRAME_WORDS;
			for (uint64_t i = 0; i < SOT_FAULTFRAME_WORDS; i++)
				out->w[i] = sot__faultframe[i];
		}
	}
	return rc;
}

#endif

/* where capabilities that arrive with the next receive go: slot `index` of CNode `cnode` (consumed by one transfer: arm it before every recv) */
static inline void
sot_msg_recv_slot(sot_cap_t cnode, uint64_t index, uint64_t depth)
{
	struct sot_ipcbuf *ib = sot__ib();

	ib->recv_cnode = cnode;
	ib->recv_index = index;
	ib->recv_depth = depth;
}

/* send m to ep and wait for the reply, which replaces m */
static inline void
sot_msg_call(sot_cap_t ep, sot_msg_t *m)
{
	(void)sot__xfer(SOT_SYS_CALL, ep, m, m);
}

static inline void
sot_msg_send(sot_cap_t ep, const sot_msg_t *m)
{
	(void)sot__xfer(SOT_SYS_SEND, ep, m, NULL);
}

/* like send but never blocks: dropped when nobody is waiting */
static inline void
sot_msg_nbsend(sot_cap_t ep, const sot_msg_t *m)
{
	(void)sot__xfer(SOT_SYS_SEND, ep | SOT__NB, m, NULL);
}

/* block for a message; it replaces m */
static inline void
sot_msg_recv(sot_cap_t ep, sot_msg_t *m)
{
	(void)sot__xfer(SOT_SYS_RECV, ep, NULL, m);
}

/* like recv but returns 0 at once when nothing is queued (the message is then empty, badge 0) */
static inline int
sot_msg_nbrecv(sot_cap_t ep, sot_msg_t *m)
{
	(void)sot__xfer(SOT_SYS_RECV, ep | SOT__NB, NULL, m);
	return m->badge != 0 || m->len != 0 || m->label != 0;
}

/* non-blocking wait on a notification: the word it held (0 = nothing pending) lands in m->badge */
static inline int
sot_msg_poll(sot_cap_t ntf, sot_msg_t *m)
{
	(void)sot__xfer(SOT_SYS_WAIT, ntf | SOT__NB, NULL, m);
	return m->badge != 0;
}

/* answer the caller this thread last received from */
static inline void
sot_msg_reply(const sot_msg_t *m)
{
	(void)sot__xfer(SOT_SYS_REPLY, 0, m, NULL);
}

/* answer the caller this thread last received from with an empty message carrying only `label` */
static inline void
sot_msg_reply_label(uint64_t label)
{
	sot_msg_t m;

	sot_msg_init(&m, label);
	sot_msg_reply(&m);
}

/* complete the syscall a thread is waiting on (a fault in the fault-frame layout) with result `ret`, in one entry: the kernel puts
 * `ret` in rax, steps rip past the syscall instruction and leaves every other register as it was (SOT_REPLY_SYSRET) */
static inline void
sot_msg_reply_sysret(uint64_t ret)
{
	sot_msg_t m;

	sot_msg_init(&m, SOT_REPLY_SYSRET);
	sot_msg_put(&m, ret);
	sot_msg_reply(&m);
}

/* answer the last caller and then block for the next message: the server loop (two kernel entries: Reply, then Recv) */
static inline void
sot_msg_reply_recv(sot_cap_t ep, const sot_msg_t *reply, sot_msg_t *next)
{
	(void)sot__xfer(SOT_SYS_REPLY, 0, reply, NULL);
	(void)sot__xfer(SOT_SYS_RECV, ep, NULL, next);
}

#endif /* SOT_IPC_H */

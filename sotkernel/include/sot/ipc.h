/*
 * sot/ipc.h -- the native IPC vocabulary of sotOs (M2 of sotkernel/docs/native-api-design.md).
 *
 * A message is a VALUE on the caller's stack: label, length and up to SOT_MSG_WORDS words.  There are no implicit "message registers" shared
 * between calls (the old model: sot_SetMR / sot_GetMR on a per-thread buffer), so a function that sends or receives says exactly which
 * message it is working on.
 *
 * Phase A (this file): implemented on top of the legacy calls, so call sites can migrate one function at a time with no change in behaviour
 * and the gates as the safety net.  Phase B replaces the bodies with direct kernel calls and deletes the legacy layer.
 */
#ifndef SOT_IPC_H
#define SOT_IPC_H

#include <stdint.h>
#include <sotapi/sotapi.h>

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

/* --- phase A plumbing: the message in and out of the legacy message registers --- */
static inline sot_MessageInfo_t
sot__load(const sot_msg_t *m)
{
	for (uint64_t i = 0; i < m->len; i++)
		sot_SetMR((int)i, (sot_word_t)m->w[i]);
	for (uint64_t i = 0; i < m->ncaps; i++)
		sot_SetCap((int)i, m->caps[i]);
	return sot_MessageInfo_new(m->label, 0, m->ncaps, m->len);
}

static inline void
sot__store(sot_msg_t *m, sot_MessageInfo_t info, sot_word_t badge)
{
	uint64_t n = sot_MessageInfo_get_length(info);

	m->label = sot_MessageInfo_get_label(info);
	m->len = n > SOT_MSG_WORDS ? SOT_MSG_WORDS : n;
	m->ncaps = sot_MessageInfo_get_extraCaps(info);
	m->badge = badge;
	for (uint64_t i = 0; i < m->len; i++)
		m->w[i] = sot_GetMR((int)i);
	for (uint64_t i = m->len; i < SOT_MSG_WORDS; i++)	/* what the sender did not send reads as 0, not as the words that were here before */
		m->w[i] = 0;
}

/* send m to ep and wait for the reply, which replaces m */
static inline void
sot_msg_call(sot_cap_t ep, sot_msg_t *m)
{
	sot_MessageInfo_t info = sot_Call(ep, sot__load(m));

	sot__store(m, info, 0);
}

static inline void
sot_msg_send(sot_cap_t ep, const sot_msg_t *m)
{
	sot_Send(ep, sot__load(m));
}

/* like send but never blocks: dropped when nobody is waiting */
static inline void
sot_msg_nbsend(sot_cap_t ep, const sot_msg_t *m)
{
	sot_NBSend(ep, sot__load(m));
}

/* block for a message; it replaces m */
static inline void
sot_msg_recv(sot_cap_t ep, sot_msg_t *m)
{
	sot_word_t badge = 0;
	sot_MessageInfo_t info = sot_Recv(ep, &badge);

	sot__store(m, info, badge);
}

/* like recv but returns 0 at once when nothing is queued (the message is then empty, badge 0) */
static inline int
sot_msg_nbrecv(sot_cap_t ep, sot_msg_t *m)
{
	sot_word_t badge = 0;
	sot_MessageInfo_t info = sot_NBRecv(ep, &badge);

	sot__store(m, info, badge);
	return badge != 0 || m->len != 0 || m->label != 0;
}

/* non-blocking wait on a notification: the word it held (0 = nothing pending) lands in m->badge */
static inline int
sot_msg_poll(sot_cap_t ntf, sot_msg_t *m)
{
	sot_word_t badge = 0;
	sot_MessageInfo_t info = sot_Poll(ntf, &badge);

	sot__store(m, info, badge);
	return badge != 0;
}

/* answer the caller this thread last received from */
static inline void
sot_msg_reply(const sot_msg_t *m)
{
	sot_Reply(sot__load(m));
}

/* answer the last caller and block for the next message in one step: the server loop */
static inline void
sot_msg_reply_recv(sot_cap_t ep, const sot_msg_t *reply, sot_msg_t *next)
{
	sot_word_t badge = 0;
	sot_MessageInfo_t info = sot_ReplyRecv(ep, sot__load(reply), &badge);

	sot__store(next, info, badge);
}

#endif /* SOT_IPC_H */

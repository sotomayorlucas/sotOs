/* sot/host_ipc.h · the message transport of the HOST tests (tests/host): they model the kernel at the message level with stubs of
 * sot_Call / sot_Recv / sot_Reply / ..., so sot_msg_* run over those stubs instead of over the kernel. Only included when a test's
 * stub header defines SOT_HOST_IPC; never part of a target build. */
#ifndef SOT_HOST_IPC_H
#define SOT_HOST_IPC_H

#include <sotapi/sotapi.h>	/* the test's stub of the legacy message API it models the kernel with */

/* a test links only the stubs it needs: the rest stay unresolved (weak) and are never called */
#pragma weak sot_Call
#pragma weak sot_Send
#pragma weak sot_NBSend
#pragma weak sot_Recv
#pragma weak sot_NBRecv
#pragma weak sot_Poll
#pragma weak sot_Reply
#pragma weak sot_GetMR
#pragma weak sot_SetMR

static inline struct sot_ipcbuf *
sot__ib(void)
{
	static struct sot_ipcbuf ib;

	return &ib;
}

#define SOT__NB (1ULL << 62)

static inline int64_t
sot__xfer(uint64_t nr, uint64_t slot, const sot_msg_t *in, sot_msg_t *out)
{
	sot_MessageInfo_t info = sot_MessageInfo_new(0, 0, 0, 0);
	sot_word_t badge = 0;
	int nb = (slot & SOT__NB) != 0;
	sot_cap_t ep = (sot_cap_t)(slot & ~SOT__NB);

	if (in != NULL) {
		for (uint64_t i = 0; i < in->len; i++)
			sot_SetMR((int)i, (sot_word_t)in->w[i]);
		info = sot_MessageInfo_new(in->label, 0, in->ncaps, in->len);
	}
	switch (nr) {
	case SOT_SYS_CALL:
		info = sot_Call(ep, info);
		break;
	case SOT_SYS_SEND:
		if (nb)
			sot_NBSend(ep, info);
		else
			sot_Send(ep, info);
		return 0;
	case SOT_SYS_RECV:
		info = nb ? sot_NBRecv(ep, &badge) : sot_Recv(ep, &badge);
		break;
	case SOT_SYS_WAIT:
		info = sot_Poll(ep, &badge);
		break;
	case SOT_SYS_REPLY:
		sot_Reply(info);
		return 0;
	default:
		return -1;
	}
	if (out != NULL) {
		uint64_t n = sot_MessageInfo_get_length(info);

		out->label = sot_MessageInfo_get_label(info);
		out->len = n > SOT_MSG_WORDS ? SOT_MSG_WORDS : n;
		out->ncaps = sot_MessageInfo_get_extraCaps(info);
		out->badge = badge;
		for (uint64_t i = 0; i < out->len; i++)
			out->w[i] = sot_GetMR((int)i);
		for (uint64_t i = out->len; i < SOT_MSG_WORDS; i++)
			out->w[i] = 0;
	}
	return 0;
}


/* the other libsot entries a host test may stub at the legacy level */
void sot_Yield(void);
#pragma weak sot_Yield
#define sot_yield sot_Yield

#endif

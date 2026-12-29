/* Host IPC boundary; request and reply layouts use production orch/proto.h. */
#ifndef ORCH_TEST_SOT_H
#define ORCH_TEST_SOT_H

#include <assert.h>
#include <stdint.h>

typedef uint64_t sot_word_t;
typedef uint64_t sot_cap_t;
typedef struct {
	sot_word_t label, length;
} sot_MessageInfo_t;

static inline sot_MessageInfo_t
sot_MessageInfo_new(sot_word_t label,
    sot_word_t caps_unwrapped,
    sot_word_t extra_caps,
    sot_word_t length)
{
	assert(caps_unwrapped == 0 && extra_caps == 0);
	return (sot_MessageInfo_t){label, length};
}

sot_word_t sot_GetMR(int index);
void sot_SetMR(int index, sot_word_t value);
void sot_Reply(sot_MessageInfo_t info);
sot_MessageInfo_t sot_Poll(sot_cap_t notification, sot_word_t *badge);
void sot_NBSend(sot_cap_t endpoint, sot_MessageInfo_t info);

/* what sot/ipc.h needs (declared only: tests that do not send never reference them) */
static inline sot_word_t
sot_MessageInfo_get_label(sot_MessageInfo_t info)
{
	return info.label;
}
static inline sot_word_t
sot_MessageInfo_get_length(sot_MessageInfo_t info)
{
	return info.length;
}
static inline sot_word_t
sot_MessageInfo_get_extraCaps(sot_MessageInfo_t info)
{
	(void)info;
	return 0;
}
static inline void
sot_SetCap(int index, sot_cap_t cap)
{
	(void)index;
	(void)cap;
}
void sot_Send(sot_cap_t endpoint, sot_MessageInfo_t info);
sot_MessageInfo_t sot_Call(sot_cap_t endpoint, sot_MessageInfo_t info);
sot_MessageInfo_t sot_Recv(sot_cap_t endpoint, sot_word_t *badge);
sot_MessageInfo_t sot_NBRecv(sot_cap_t endpoint, sot_word_t *badge);
sot_MessageInfo_t sot_ReplyRecv(
    sot_cap_t endpoint, sot_MessageInfo_t info, sot_word_t *badge);
#endif

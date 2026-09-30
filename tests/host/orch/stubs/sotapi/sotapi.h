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

#endif

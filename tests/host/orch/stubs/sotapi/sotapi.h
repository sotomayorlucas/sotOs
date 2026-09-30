/* Host IPC boundary; request and reply layouts use production orch/proto.h. */
#ifndef ORCH_TEST_SOT_H
#define ORCH_TEST_SOT_H

#include <assert.h>
#include <stdint.h>

typedef uint64_t sot_Word;
typedef uint64_t sot_CPtr;
typedef struct {
	sot_Word label, length;
} sot_MessageInfo_t;

static inline sot_MessageInfo_t
sot_MessageInfo_new(sot_Word label,
    sot_Word caps_unwrapped,
    sot_Word extra_caps,
    sot_Word length)
{
	assert(caps_unwrapped == 0 && extra_caps == 0);
	return (sot_MessageInfo_t){label, length};
}

sot_Word sot_GetMR(int index);
void sot_SetMR(int index, sot_Word value);
void sot_Reply(sot_MessageInfo_t info);
sot_MessageInfo_t sot_Poll(sot_CPtr notification, sot_Word *badge);
void sot_NBSend(sot_CPtr endpoint, sot_MessageInfo_t info);

#endif

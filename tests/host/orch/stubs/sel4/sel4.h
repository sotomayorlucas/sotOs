/* Host IPC boundary; request and reply layouts use production orch/proto.h. */
#ifndef ORCH_TEST_SEL4_H
#define ORCH_TEST_SEL4_H

#include <assert.h>
#include <stdint.h>

typedef uint64_t seL4_Word;
typedef uint64_t seL4_CPtr;
typedef struct {
	seL4_Word label, length;
} seL4_MessageInfo_t;

static inline seL4_MessageInfo_t
seL4_MessageInfo_new(seL4_Word label,
    seL4_Word caps_unwrapped,
    seL4_Word extra_caps,
    seL4_Word length)
{
	assert(caps_unwrapped == 0 && extra_caps == 0);
	return (seL4_MessageInfo_t){label, length};
}

seL4_Word seL4_GetMR(int index);
void seL4_SetMR(int index, seL4_Word value);
void seL4_Reply(seL4_MessageInfo_t info);
seL4_MessageInfo_t seL4_Poll(seL4_CPtr notification, seL4_Word *badge);
void seL4_NBSend(seL4_CPtr endpoint, seL4_MessageInfo_t info);

#endif

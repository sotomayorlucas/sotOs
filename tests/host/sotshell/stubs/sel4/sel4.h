/* Host boundary only; production protocol layouts come from include/orch. */
#ifndef SOTOS_TEST_SEL4_H
#define SOTOS_TEST_SEL4_H
#include <stdint.h>
typedef uint64_t seL4_Word;
typedef seL4_Word seL4_CPtr;
typedef struct {
	seL4_Word label, length;
} seL4_MessageInfo_t;
typedef struct {
	int error;
	uint8_t result;
} seL4_X86_IOPort_In8_t;
static inline seL4_MessageInfo_t
seL4_MessageInfo_new(seL4_Word label,
    seL4_Word caps_unwrapped,
    seL4_Word extra_caps,
    seL4_Word length)
{
	(void)caps_unwrapped;
	(void)extra_caps;
	return (seL4_MessageInfo_t){label, length};
}
static inline seL4_Word
seL4_MessageInfo_get_label(seL4_MessageInfo_t info)
{
	return info.label;
}
static inline seL4_Word
seL4_MessageInfo_get_length(seL4_MessageInfo_t info)
{
	return info.length;
}
seL4_Word seL4_GetMR(int index);
void seL4_SetMR(int index, seL4_Word value);
seL4_MessageInfo_t seL4_Call(seL4_CPtr ep, seL4_MessageInfo_t info);
seL4_X86_IOPort_In8_t seL4_X86_IOPort_In8(seL4_CPtr cap, uint16_t port);
void seL4_Yield(void);
#endif

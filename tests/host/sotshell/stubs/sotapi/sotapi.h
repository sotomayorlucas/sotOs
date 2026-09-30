/* Host boundary only; production protocol layouts come from include/orch. */
#ifndef SOTOS_TEST_SOT_H
#define SOTOS_TEST_SOT_H
#include <stdint.h>
typedef uint64_t sot_word_t;
typedef sot_word_t sot_cap_t;
typedef struct {
	sot_word_t label, length;
} sot_MessageInfo_t;
typedef struct {
	int error;
	uint8_t result;
} sot_X86_IOPort_In8_t;
static inline sot_MessageInfo_t
sot_MessageInfo_new(sot_word_t label,
    sot_word_t caps_unwrapped,
    sot_word_t extra_caps,
    sot_word_t length)
{
	(void)caps_unwrapped;
	(void)extra_caps;
	return (sot_MessageInfo_t){label, length};
}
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
sot_word_t sot_GetMR(int index);
void sot_SetMR(int index, sot_word_t value);
sot_MessageInfo_t sot_Call(sot_cap_t ep, sot_MessageInfo_t info);
sot_X86_IOPort_In8_t sot_X86_IOPort_In8(sot_cap_t cap, uint16_t port);
void sot_Yield(void);
#endif

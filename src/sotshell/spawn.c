/* Shared wire transport for operator and fixture launches. */
#include <string.h>
#include "spawn.h"

sot_Word
sotshell_spawn(sot_CPtr endpoint, const orch_spawn_msg_t *request)
{
	_Static_assert(sizeof(*request) % sizeof(sot_Word) == 0,
	    "spawn request must contain whole message words");
	const size_t count = sizeof(*request) / sizeof(sot_Word);
	const unsigned char *bytes = (const unsigned char *)request;
	for (size_t i = 0; i < count; i++) {
		sot_Word word;
		memcpy(&word, bytes + i * sizeof(word), sizeof(word));
		sot_SetMR(i, word);
	}
	sot_MessageInfo_t reply = sot_Call(
	    endpoint, sot_MessageInfo_new(ORCH_OP_SPAWN, 0, 0, count));
	return sot_MessageInfo_get_label(reply);
}

/* Shared wire transport for operator and fixture launches. */
#include <string.h>
#include "spawn.h"

seL4_Word
sotshell_spawn(seL4_CPtr endpoint, const orch_spawn_msg_t *request)
{
	_Static_assert(sizeof(*request) % sizeof(seL4_Word) == 0,
	    "spawn request must contain whole message words");
	const size_t count = sizeof(*request) / sizeof(seL4_Word);
	const unsigned char *bytes = (const unsigned char *)request;
	for (size_t i = 0; i < count; i++) {
		seL4_Word word;
		memcpy(&word, bytes + i * sizeof(word), sizeof(word));
		seL4_SetMR(i, word);
	}
	seL4_MessageInfo_t reply = seL4_Call(
	    endpoint, seL4_MessageInfo_new(ORCH_OP_SPAWN, 0, 0, count));
	return seL4_MessageInfo_get_label(reply);
}

#include <sot/ipc.h>
/* Shared wire transport for operator and fixture launches. */
#include <string.h>
#include "spawn.h"

sot_word_t
sotshell_spawn(sot_cap_t endpoint, const orch_spawn_msg_t *request)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_reply = 0;
	_Static_assert(sizeof(*request) % sizeof(sot_word_t) == 0,
	    "spawn request must contain whole message words");
	const size_t count = sizeof(*request) / sizeof(sot_word_t);
	const unsigned char *bytes = (const unsigned char *)request;
	for (size_t i = 0; i < count; i++) {
		sot_word_t word;
		memcpy(&word, bytes + i * sizeof(word), sizeof(word));
		sot_msg_init(&_m, 0);
		sot_msg_set(&_m, i, (uint64_t)(word));
	}
	_m.label = ORCH_OP_SPAWN;
	_m.len = count;
	sot_msg_call(endpoint, &_m);
	_lbl_reply = _m.label;
	return _lbl_reply;
}

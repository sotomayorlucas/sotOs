/* Native spawn request transport. Policy and argv belong to each caller. */
#ifndef SOTOS_SOTSHELL_SPAWN_H
#define SOTOS_SOTSHELL_SPAWN_H

#include <orch/proto.h>
#include <sel4/sel4.h>

/* Send every word of the initialized request, including padding. The request
 * and endpoint are borrowed for the synchronous call. Return the reply label;
 * it does not encode the child's exit status. */
seL4_Word sotshell_spawn(seL4_CPtr endpoint, const orch_spawn_msg_t *request);

#endif

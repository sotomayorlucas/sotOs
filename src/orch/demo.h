#ifndef ORCH_DEMO_H
#define ORCH_DEMO_H

#include <stdbool.h>
#include <sotapi/sotapi.h>

/* Dispatch an already authorized request from either command endpoint.
 * Unknown operations return false without effects. A recognized operation
 * returns true and owns its reply, including an error when ready is false.
 * Some handlers reply before launching; success acknowledges the request,
 * not guest completion. Nested fault loops may service other processes. */
bool orch_demo_dispatch(sot_word_t op, bool ready);

#endif

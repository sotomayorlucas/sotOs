/* Native operator observe commands. */
#ifndef SOTOS_SOTSHELL_COMMANDS_OBSERVE_H
#define SOTOS_SOTSHELL_COMMANDS_OBSERVE_H

#include <stdbool.h>
#include <sel4/sel4.h>

/* Exact-name dispatch; args is the raw tail or "". Non-NULL pointers and the
 * endpoint are borrowed during the call. No match preserves status and does
 * no I/O. A match writes the handler's result, which may be positive. */
bool sotshell_observe_dispatch(
    seL4_CPtr orch_ep, const char *name, const char *args, int *status);

#endif

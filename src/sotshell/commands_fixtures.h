/* Built-in guest fixture commands. */
#ifndef SOTOS_SOTSHELL_COMMANDS_FIXTURES_H
#define SOTOS_SOTSHELL_COMMANDS_FIXTURES_H

#include <stdbool.h>
#include <sotapi/sotapi.h>

/* Exact-name lookup. Pointers are non-NULL, borrowed during the call.
 * A match writes the handler result. No match preserves status and does no I/O.
 * Stress commands retain their bounds and stop/continue behavior on failure. */
bool sotshell_fixtures_dispatch(
    sot_cap_t orch_ep, const char *name, int *status);

#endif

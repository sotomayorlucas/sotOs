/* Native process controls and launches. */
#ifndef SOTOS_SOTSHELL_COMMANDS_PROCESS_H
#define SOTOS_SOTSHELL_COMMANDS_PROCESS_H

#include <stdbool.h>
#include <sotapi/sotapi.h>

/* name is the first token of line, truncated at 31 bytes by the dispatcher.
 * All pointers are non-NULL and borrowed for this synchronous call. A match
 * writes status; no match preserves status and does no I/O. */
bool sotshell_process_dispatch(
    sot_cap_t orch_ep, const char *name, const char *line, int *status);

/* Blocks until the canary shell exits; label 3 denotes an F12 transition. */
int sotshell_process_canary_shell(sot_cap_t orch_ep);

/* Launch the original line through busybox at the operator cwd, Tier-0,
 * untrusted. The call waits for the orchestrator reply; its label is a spawn
 * result, not the child's exit status. */
int sotshell_process_exec(sot_cap_t orch_ep, const char *line);

#endif

/* Native operator filesystem commands. */
#ifndef SOTOS_SOTSHELL_COMMANDS_FILES_H
#define SOTOS_SOTSHELL_COMMANDS_FILES_H

#include <stdbool.h>
#include <sotapi/sotapi.h>

/* Borrowed, read-only view of the process-wide cwd, initially "/".
 * A later cd changes its contents; callers must not retain a stable value. */
const char *sotshell_files_cwd(void);

/* Match an exact name and write its status, including positive/negative errors.
 * No match leaves status untouched and performs no I/O. args is the raw tail
 * (or ""); all pointer arguments must be non-NULL. Calls are synchronous and
 * serialized by the shell. No argument or endpoint is retained. */
bool sotshell_files_dispatch(
    sot_cap_t orch_ep, const char *name, const char *args, int *status);

#endif

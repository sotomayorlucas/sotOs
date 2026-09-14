/* Line preparation and the native shell's limited pipeline executor. */
#ifndef SOTOS_SOTSHELL_EXECUTE_H
#define SOTOS_SOTSHELL_EXECUTE_H

#include <sel4/sel4.h>

/* The line is borrowed for this call only. Return the command's status intact. */
typedef int (*sotshell_dispatch_fn)(seL4_CPtr orch_ep, const char *line);

/* Parse/glob first, handle supported redirection, then call dispatch.
 * Requires a non-NULL line and callback; used by the single console thread.
 * Preserves the current first-command-only pipeline and re-entry behavior. */
int sotshell_execute(
    seL4_CPtr orch_ep, const char *line, sotshell_dispatch_fn dispatch);

#endif

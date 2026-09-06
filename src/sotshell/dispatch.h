/* Route a prepared operator line to its command module or BusyBox. */
#ifndef SOTOS_SOTSHELL_DISPATCH_H
#define SOTOS_SOTSHELL_DISPATCH_H

#include <sel4/sel4.h>

/* Non-NULL line is borrowed until the synchronous handler returns. The caller
 * serializes command execution. The return value belongs to the handler;
 * SOTSHELL_QUIT_SIGNAL alone requests a console exit. */
int sotshell_dispatch(seL4_CPtr orch_ep, const char *line);

#endif

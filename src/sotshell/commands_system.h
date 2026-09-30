/* System requests and the explicit console-exit result. */
#ifndef SOTOS_SOTSHELL_COMMANDS_SYSTEM_H
#define SOTOS_SOTSHELL_COMMANDS_SYSTEM_H

#include <stdbool.h>
#include <sotapi/sotapi.h>

/* Ordinary negative command errors must not terminate the console/demo. */
#define SOTSHELL_QUIT_SIGNAL (-255)

/* Exact-name dispatch, including shutdown as a poweroff alias. All pointers
 * are non-NULL and borrowed; args is the raw tail or "". No match preserves
 * status and performs no I/O. Delegated workload replies are not verdicts. */
bool sotshell_system_dispatch(
    sot_cap_t orch_ep, const char *name, const char *args, int *status);

/* Borrow the orchestrator endpoint. Poweroff returns the quit signal only
 * if the VM remains alive; simreboot returns the cascade's MR0 status. */
/* Spawn the native sotctl for `sub` ("persona set fedora", "policy net on", ...).
 * Used by the deception console to apply a confirmed selection. */
int sotshell_system_sotctl(sot_cap_t orch_ep, const char *sub);
int sotshell_system_poweroff(sot_cap_t orch_ep);
int sotshell_system_simreboot(sot_cap_t orch_ep);

#endif

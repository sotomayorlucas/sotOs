/* Deception session console: operator login gate plus the feature/persona
 * assembly wizard.  Local operator console only. */
#ifndef SOTOS_SOTSHELL_COMMANDS_DECEPTION_H
#define SOTOS_SOTSHELL_COMMANDS_DECEPTION_H

#include <sotapi/sotapi.h>

/* Login gate, then the wizard, then apply.  Blocks on console input.
 * Returns 1 = the operator authenticated and may enter the console,
 * 0 = access denied (do not open it).  ESC in the wizard skips arming but
 * still returns 1. */
int sotshell_deception_startup(sot_cap_t orch_ep);

/* `deception` from an already-open console: re-run the wizard (no login,
 * the door was passed on entry).  Always returns 0. */
int sotshell_deception_rearm(sot_cap_t orch_ep);

#endif

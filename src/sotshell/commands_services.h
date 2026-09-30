/* Native operator commands for sotinit and sotcron. */
#ifndef SOTOS_SOTSHELL_COMMANDS_SERVICES_H
#define SOTOS_SOTSHELL_COMMANDS_SERVICES_H

#include <stdbool.h>
#include <sotapi/sotapi.h>

/* Borrow startup slots; zero means unavailable. The cron cap stays badged. */
void sotshell_services_init(sot_cap_t init_ep, sot_cap_t cron_ep);

/* Match an exact command name; args points to the unparsed tail (or "").
 * A match returns true and writes the handler's status, including positive
 * counts and negative errors. No match leaves status untouched and does no I/O.
 * All pointer arguments must be non-NULL. */
bool sotshell_services_dispatch(
    const char *name, const char *args, int *status);

#endif

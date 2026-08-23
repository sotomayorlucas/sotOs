/*
 * sotOs · the decoy's hostname · one string, one place.
 *
 * WHY THIS HEADER EXISTS.  `prod-db-01` was written into seven places that a
 * recon shell can read: /etc/hostname, /sys/kernel/hostname, the fabricated
 * /var/log/auth.log lines, the key-rotation note in the planted credentials,
 * the persona kernel identity behind `uname -n`, and the per-session persona
 * context.  Every clone of this repo therefore answered the same name from all
 * of them — one string that enumerates and correlates every deployment for
 * anyone who has seen a single sotOs instance.
 *
 * That is exactly the problem scripts/gen-tls-identity.sh fixed for the TLS
 * key, and this mirrors it: run scripts/gen-persona-identity.sh <hostname> and
 * external/sotos_persona.h (gitignored) overrides the fallback below.
 *
 * The fallback is NOT a safe default.  It is the committed fixture, kept so the
 * tree builds and the demos read coherently out of the box, and it warns for
 * the same reason the TLS fixture warns: shipping it is shipping a fleet-wide
 * identifier.
 *
 * Scope, stated plainly: this is BOOTSTRAP configuration.  The canary content
 * is C data in the LUCAS static tables — those tables are the honey filesystem
 * — so a new identity needs a rebuild.  It is not runtime configuration and
 * does not pretend to be.
 */
#ifndef SOTOS_LUCAS_PERSONA_IDENTITY_H
#define SOTOS_LUCAS_PERSONA_IDENTITY_H

#ifdef SOTOS_PERSONA_IDENTITY_GENERATED
#  include <sotos_persona.h>   /* external/ · per-installation, gitignored */
#else
#  warning "sotOs: building with the COMMITTED persona hostname (prod-db-01). Every installation that does this answers the same name from /etc/hostname, uname -n and its own syslog. Run scripts/gen-persona-identity.sh <hostname>."
#  define SOTOS_PERSONA_HOSTNAME "prod-db-01"
#endif

#endif /* SOTOS_LUCAS_PERSONA_IDENTITY_H */

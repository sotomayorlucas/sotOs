/*
 * sotOs · LucAs · kernel identity per persona · SINGLE SOURCE OF TRUTH.
 *
 * Every surface that reports "which kernel is this" must agree, because a
 * single contradiction is all an analyst needs.  Before this header the same
 * strings lived in two files and had already drifted:
 *
 *   lucas_sys_uname()          (handlers_proc.c) resolved release/version from
 *                              the caller's persona — Debian sessions got
 *                              6.12.43+deb13-amd64.
 *   the /proc static table     (backends_proc.c) hardcoded the Alpine strings
 *                              with no persona branch, and SHADOWED the Debian
 *                              copies that backends_static.c already had.
 *
 * So a Debian session answered `uname -r` with 6.12.43+deb13-amd64 and
 * `cat /proc/version` with "…6.6.30-0-lts … #1-Alpine…".  One command apart.
 * backends_static.c even carries the invariant in a comment — "uname's
 * release/version MUST match this /proc/version exactly" — which is exactly
 * what the shadowing broke.
 *
 * Both callers now resolve through lucas_kernel_identity() so the strings
 * cannot drift again: there is one definition and it is data, not code.
 */

#ifndef LUCAS_PERSONA_KERNEL_H
#define LUCAS_PERSONA_KERNEL_H

#include <lucas/persona_session.h>

typedef struct {
    const char *release;       /* uname -r · /proc/sys/kernel/osrelease      */
    const char *version;       /* uname -v · /proc/sys/kernel/version        */
    const char *proc_version;  /* /proc/version · the full one-line banner   */
    const char *nodename;      /* uname -n · /proc/sys/kernel/hostname       */
} lucas_kernel_identity_t;

/* Resolve the kernel identity a caller should see.
 *
 * `profile`  LUCAS_PERSONA_ALPINE or LUCAS_PERSONA_DEBIAN.
 * `have_ctx` 0 when the caller has no persona session (operator, compat guest
 *            or bootstrap), in which case `profile` is ignored and the Alpine
 *            identity is used — matching what uname already did.
 * `host`     the persona's attacker-visible nodename, or NULL/empty to fall
 *            back to the per-tier default.
 * `tier`     used only for that fallback (Tier-2 canary = prod-db-01).
 *
 * Never returns NULL fields. */
void lucas_kernel_identity(int have_ctx, int profile, const char *host,
                           int tier, lucas_kernel_identity_t *out);

#endif /* LUCAS_PERSONA_KERNEL_H */

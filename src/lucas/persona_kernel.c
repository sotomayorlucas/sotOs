/*
 * sotOs · LucAs · kernel identity per persona.  See the header for why this
 * exists as one table rather than as strings repeated per surface.
 *
 * INVARIANT, and the one the drift broke: proc_version must CONTAIN both
 * release and version verbatim.  `uname -a` prints release and version;
 * /proc/version prints the banner.  If the banner is not built from the same
 * two strings, the two disagree.  src/test/persona_kernel_host asserts this
 * for every profile, so a future edit to one string without the other fails
 * the suite instead of shipping a tell.
 */

#include <lucas/persona_identity.h>   /* SOTOS_PERSONA_HOSTNAME · per-installation decoy name */
#include <lucas/persona_kernel.h>

/* ---- Alpine 3.20 · linux-lts 6.6.30 ----------------------------------- */

static const char alpine_release[] = "6.6.30-0-lts";
static const char alpine_version[] = "#1-Alpine SMP PREEMPT_DYNAMIC 2024-05-22 10:00:00";
static const char alpine_proc_version[] =
    "Linux version 6.6.30-0-lts (buildozer@build-3-20-x86_64) "
    "(gcc (Alpine 13.2.1_git20240309) 13.2.1 20240309, GNU ld (GNU Binutils) 2.42) "
    "#1-Alpine SMP PREEMPT_DYNAMIC 2024-05-22 10:00:00\n";

/* ---- Debian 13 (trixie) · Linux 6.12 LTS ------------------------------
 * Byte-identical to the copies in backends_static.c, which serves the Debian
 * persona's /proc/version through the static tree. */

static const char debian_release[] = "6.12.43+deb13-amd64";
static const char debian_version[] = "#1 SMP PREEMPT_DYNAMIC Debian 6.12.43-1 (2025-08-21)";
static const char debian_proc_version[] =
    "Linux version 6.12.43+deb13-amd64 (debian-kernel@lists.debian.org) "
    "(gcc-14 (Debian 14.2.0-19) 14.2.0, GNU ld (GNU Binutils for Debian) 2.44) "
    "#1 SMP PREEMPT_DYNAMIC Debian 6.12.43-1 (2025-08-21)\n";

/* Attacker-visible nodenames.  The Tier-2 canary wears prod-db-01; everything
 * else on the Alpine profile is alpine-host.  These must equal what
 * /etc/hostname serves (backends_static.c) — `uname -n` against
 * `cat /etc/hostname` is a one-line check. */
static const char alpine_host_default[] = "alpine-host";
static const char alpine_host_canary[]  = SOTOS_PERSONA_HOSTNAME;
static const char debian_host_default[] = "debian-app-01";

void lucas_kernel_identity(int have_ctx, int profile, const char *host,
                           int tier, lucas_kernel_identity_t *out)
{
    if (!out) return;

    int is_debian = (have_ctx && profile == LUCAS_PERSONA_DEBIAN);

    if (is_debian) {
        out->release      = debian_release;
        out->version      = debian_version;
        out->proc_version = debian_proc_version;
    } else {
        out->release      = alpine_release;
        out->version      = alpine_version;
        out->proc_version = alpine_proc_version;
    }

    if (have_ctx && host && host[0]) {
        out->nodename = host;
    } else if (is_debian) {
        out->nodename = debian_host_default;
    } else {
        out->nodename = (tier == 2) ? alpine_host_canary : alpine_host_default;
    }
}

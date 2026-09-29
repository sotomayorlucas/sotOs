/*
 * sotOs · host unit suite · kernel identity coherence per persona.
 *
 * Run: just test-persona-kernel-unit
 *
 * The bug this pins: the same kernel strings lived in two files — uname's
 * handler and the /proc static table — and drifted.  A Debian session reported
 *
 *     uname -r          → 6.12.43+deb13-amd64
 *     cat /proc/version → Linux version 6.6.30-0-lts ... #1-Alpine ...
 *
 * which is one command apart and is the whole ballgame for an analyst.
 *
 * The assertions below are the ones that would have caught it: for every
 * persona, /proc/version must CONTAIN the release and version that uname
 * reports, verbatim.  That is not a stylistic check — it is how a real kernel
 * builds the banner, so any pair that fails it is a contradiction on the box.
 */

#include <lucas/persona_kernel.h>

#include <stdio.h>
#include <string.h>

static int g_pass, g_fail;

static void ok(const char *name, int cond)
{
    if (cond) { printf("  ok   · %s\n", name); g_pass++; }
    else      { printf("  FAIL · %s\n", name); g_fail++; }
}

/* The invariant, applied to whatever identity was resolved. */
static void check_coherent(const char *label, const lucas_kernel_identity_t *k)
{
    char buf[160];

    snprintf(buf, sizeof buf, "%s · all fields present", label);
    ok(buf, k->release && k->version && k->proc_version && k->nodename);

    snprintf(buf, sizeof buf, "%s · /proc/version contains uname -r", label);
    ok(buf, strstr(k->proc_version, k->release) != NULL);

    snprintf(buf, sizeof buf, "%s · /proc/version contains uname -v", label);
    ok(buf, strstr(k->proc_version, k->version) != NULL);

    snprintf(buf, sizeof buf, "%s · banner starts with 'Linux version '", label);
    ok(buf, strncmp(k->proc_version, "Linux version ", 14) == 0);

    snprintf(buf, sizeof buf, "%s · banner is newline-terminated", label);
    ok(buf, k->proc_version[strlen(k->proc_version) - 1] == '\n');

    snprintf(buf, sizeof buf, "%s · release/version/nodename carry NO newline", label);
    ok(buf, !strchr(k->release, '\n') && !strchr(k->version, '\n')
            && !strchr(k->nodename, '\n'));
}

int main(void)
{
    lucas_kernel_identity_t k;

    printf("persona kernel identity · coherence\n");
    printf("-----------------------------------\n");

    /* --- Alpine, no session context (operator / compat guest / bootstrap) -- */
    lucas_kernel_identity(0, 0, NULL, 0, &k);
    check_coherent("no-ctx", &k);
    ok("no-ctx → the Alpine kernel", strcmp(k.release, "6.6.30-0-lts") == 0);
    ok("no-ctx tier 0 → alpine-host", strcmp(k.nodename, "alpine-host") == 0);

    /* --- Tier-2 canary keeps the prod-db-01 nodename -------------------- */
    lucas_kernel_identity(0, 0, NULL, 2, &k);
    ok("no-ctx tier 2 → prod-db-01", strcmp(k.nodename, "prod-db-01") == 0);
    ok("tier does not change the kernel, only the nodename",
       strcmp(k.release, "6.6.30-0-lts") == 0);

    /* --- Alpine session -------------------------------------------------- */
    lucas_kernel_identity(1, LUCAS_PERSONA_ALPINE, "prod-db-01", 2, &k);
    check_coherent("alpine", &k);
    ok("alpine session → 6.6.30-0-lts", strcmp(k.release, "6.6.30-0-lts") == 0);
    ok("alpine banner mentions Alpine", strstr(k.proc_version, "Alpine") != NULL);
    ok("session host wins over the tier default",
       strcmp(k.nodename, "prod-db-01") == 0);

    /* --- Debian session · the case that was broken ---------------------- */
    lucas_kernel_identity(1, LUCAS_PERSONA_DEBIAN, "debian-app-01", 0, &k);
    check_coherent("debian", &k);
    ok("debian session → 6.12.43+deb13-amd64",
       strcmp(k.release, "6.12.43+deb13-amd64") == 0);
    ok("debian banner mentions Debian", strstr(k.proc_version, "Debian") != NULL);
    ok("debian banner does NOT mention Alpine (the actual regression)",
       strstr(k.proc_version, "Alpine") == NULL);
    ok("debian nodename", strcmp(k.nodename, "debian-app-01") == 0);

    /* --- Debian session with no host recorded --------------------------- */
    lucas_kernel_identity(1, LUCAS_PERSONA_DEBIAN, NULL, 0, &k);
    ok("debian with no host falls back to debian-app-01, not alpine-host",
       strcmp(k.nodename, "debian-app-01") == 0);
    lucas_kernel_identity(1, LUCAS_PERSONA_DEBIAN, "", 2, &k);
    ok("debian with an empty host does not inherit the Alpine canary name",
       strcmp(k.nodename, "debian-app-01") == 0);

    /* --- the two personas must not collide ------------------------------ */
    {
        lucas_kernel_identity_t a, d;
        lucas_kernel_identity(1, LUCAS_PERSONA_ALPINE, NULL, 0, &a);
        lucas_kernel_identity(1, LUCAS_PERSONA_DEBIAN, NULL, 0, &d);
        ok("the two personas report different releases",
           strcmp(a.release, d.release) != 0);
        ok("the two personas report different banners",
           strcmp(a.proc_version, d.proc_version) != 0);
        ok("the two personas report different nodenames",
           strcmp(a.nodename, d.nodename) != 0);
    }

    /* --- a NULL out pointer must not crash ------------------------------ */
    lucas_kernel_identity(1, LUCAS_PERSONA_DEBIAN, "x", 0, NULL);
    ok("NULL out is ignored rather than dereferenced", 1);

    printf("-----------------------------------\n");
    printf("%d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) { printf("PERSONA-KERNEL: PASS\n"); return 0; }
    printf("PERSONA-KERNEL: FAIL\n");
    return 1;
}

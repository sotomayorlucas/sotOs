/*
 * Host unit test · the Debian-persona dpkg package set and `dpkg -l` matching.
 *
 * WHY THIS EXISTS
 * The facade parsed `dpkg -l <pkg>`'s package argument and then printed the
 * whole table regardless, so `dpkg -l nginx` answered with ten packages while a
 * real Debian box answers with one.  gcc had been reporting it the entire time
 * ("variable 'qpkg' set but not used"); nothing was watching that warning, and
 * no test could have caught it because the only caller needs a live orch.
 * The matching is pure, so it is tested here and the facade just walks it.
 */
#include "orch/dpkg_pkgdb.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, checks = 0;

static void ck(int cond, const char *what)
{
    checks++;
    if (!cond) { printf("  FAIL · %s\n", what); fails++; }
}

/* How many packages a pattern selects. */
static int hits(const char *pat)
{
    size_t n = 0;
    const dpkg_pkg_t *p = dpkg_pkgdb(&n);
    int h = 0;
    for (size_t i = 0; i < n; ++i)
        if (dpkg_name_matches(pat, p[i].name)) h++;
    return h;
}

int main(void)
{
    size_t n = 0;
    const dpkg_pkg_t *p = dpkg_pkgdb(&n);

    printf("dpkg_pkgdb · %zu packages\n", n);
    ck(n == 10, "the persona ships 10 packages");
    ck(p != NULL, "table is non-NULL");

    /* --- the table is self-consistent --------------------------------- */
    for (size_t i = 0; i < n; ++i) {
        char what[128];
        snprintf(what, sizeof what, "row for %s is newline-terminated", p[i].name);
        size_t rl = strlen(p[i].row);
        ck(rl > 0 && p[i].row[rl - 1] == '\n', what);

        snprintf(what, sizeof what, "row for %s starts with the ii status", p[i].name);
        ck(strncmp(p[i].row, "ii  ", 4) == 0, what);

        /* the row must actually name the package it is indexed by, else
         * filtering would print a row for a different package */
        snprintf(what, sizeof what, "row for %s contains its own name", p[i].name);
        const char *bare = p[i].name;
        char base[64];
        const char *colon = strchr(bare, ':');
        if (colon) { size_t bl = (size_t)(colon - bare); memcpy(base, bare, bl); base[bl] = 0; bare = base; }
        ck(strstr(p[i].row, bare) != NULL, what);
    }

    /* --- bare `dpkg -l` lists everything ------------------------------ */
    ck(hits(NULL) == (int)n, "NULL pattern lists all");
    ck(hits("")   == (int)n, "empty pattern lists all");

    /* --- the bug this file exists for --------------------------------- */
    ck(hits("nginx") == 1, "dpkg -l nginx selects exactly one package");
    ck(hits("sudo")  == 1, "dpkg -l sudo selects exactly one package");
    ck(dpkg_name_matches("nginx", "nginx"),    "nginx matches nginx");
    ck(!dpkg_name_matches("nginx", "apt"),     "nginx does not match apt");
    ck(!dpkg_name_matches("nginx", "nginx-full"), "exact pattern is not a prefix match");

    /* --- arch qualifier ------------------------------------------------ */
    ck(dpkg_name_matches("libc6", "libc6:amd64"),  "unqualified pattern matches qualified name");
    ck(dpkg_name_matches("libc6:amd64", "libc6:amd64"), "qualified pattern matches verbatim");
    ck(!dpkg_name_matches("libc6:i386", "libc6:amd64"), "a different arch does not match");
    ck(hits("libc6") == 1, "dpkg -l libc6 finds libc6:amd64");

    /* --- globs ---------------------------------------------------------- */
    ck(hits("*")        == (int)n, "* selects all");
    ck(hits("python*")  == 1,      "python* selects python3");
    ck(hits("*sql*")    == 1,      "*sql* selects postgresql-16");
    ck(hits("?pt")      == 1,      "?pt selects apt");
    ck(hits("openssh-*") == 1,     "openssh-* selects openssh-server");
    ck(dpkg_name_matches("*", "anything"), "* matches any name");
    ck(dpkg_name_matches("a*t", "apt"),    "a*t matches apt");
    ck(!dpkg_name_matches("a*t", "bash"),  "a*t does not match bash");

    /* a * must be able to match an empty run, and backtrack */
    ck(dpkg_name_matches("apt*", "apt"),   "trailing * matches an empty run");
    ck(dpkg_name_matches("*apt", "apt"),   "leading * matches an empty run");
    ck(dpkg_name_matches("*a*p*t*", "apt"), "interleaved stars backtrack");

    /* --- no match: dpkg reports the pattern, not an empty table -------- */
    ck(hits("nosuchpkg") == 0, "an unknown package selects nothing");
    ck(hits("zzz*")      == 0, "an unmatched glob selects nothing");

    /* --- the table agrees with itself -------------------------------- */
    /* `dpkg -l` prints the row and `dpkg -s` prints version/desc.  If they ever
     * drift the host contradicts itself across two commands, which is the tell
     * that motivated merging them into one table. */
    for (size_t i = 0; i < n; ++i) {
        char what[160];
        snprintf(what, sizeof what, "%s: row contains its version %s", p[i].name, p[i].version);
        ck(strstr(p[i].row, p[i].version) != NULL, what);
        snprintf(what, sizeof what, "%s: row contains its description", p[i].name);
        ck(strstr(p[i].row, p[i].desc) != NULL, what);
    }

    /* --- dpkg -s lookup ----------------------------------------------- */
    ck(dpkg_pkg_find("nginx") != NULL, "dpkg -s nginx finds nginx");
    ck(dpkg_pkg_find("nginx") == &p[5], "dpkg -s nginx finds the right entry");
    ck(strcmp(dpkg_pkg_find("nginx")->version, "1.26.0-2") == 0,
       "dpkg -s nginx reports the same version dpkg -l does");
    ck(dpkg_pkg_find("libc6") != NULL, "dpkg -s libc6 finds libc6:amd64");
    ck(dpkg_pkg_find("libc6:amd64") != NULL, "dpkg -s libc6:amd64 finds it verbatim");
    ck(dpkg_pkg_find("nosuchpkg") == NULL, "dpkg -s on an absent package finds nothing");
    ck(dpkg_pkg_find("") == NULL, "empty name finds nothing");
    ck(dpkg_pkg_find(NULL) == NULL, "NULL name finds nothing");
    /* -s takes no globs: real dpkg -s '*' errors, it does not match everything */
    ck(dpkg_pkg_find("*") == NULL, "dpkg -s does not glob");
    ck(dpkg_pkg_find("ngin?") == NULL, "dpkg -s does not glob (?)");
    /* the version 1.0 the old facade fabricated must not be what any package claims */
    for (size_t i = 0; i < n; ++i) {
        char what[160];
        snprintf(what, sizeof what, "%s does not report the old placeholder 1.0", p[i].name);
        ck(strcmp(p[i].version, "1.0") != 0, what);
    }

    /* --- header --------------------------------------------------------- */
    const char *h = dpkg_list_header();
    ck(h != NULL && strstr(h, "Desired=Unknown/Install/Remove/Purge/Hold") != NULL,
       "header carries dpkg's Desired= legend");
    ck(strstr(h, "||/ Name") != NULL, "header carries the column line");

    printf("%d checks · %d failed\n", checks, fails);
    if (fails == 0) printf("\033[1;32mDPKG PKGDB TESTS PASS\033[0m\n");
    return fails ? 1 : 0;
}

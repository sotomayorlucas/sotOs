/*
 * sotOs · Debian-persona dpkg package set + `dpkg -l` pattern matching.
 * See include/orch/dpkg_pkgdb.h for why this is a separate translation unit.
 */
#include "orch/dpkg_pkgdb.h"
#include <string.h>

static const char g_header[] =
    "Desired=Unknown/Install/Remove/Purge/Hold\n"
    "| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n"
    "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n"
    "||/ Name                     Version            Architecture Description\n"
    "+++-========================-==================-============-=========================================\n";

/* Coherent with the prod-app-server persona (nginx / postgresql / openssh) and
 * with the versions the rest of the facade reports — dpkg's own row must match
 * `dpkg --version` (1.22.21), and nginx's must match the :80 responder's Server
 * header, or the two faces of the same host disagree.  The rows are the literal
 * bytes the facade has always emitted; version and desc repeat what is inside
 * them so `dpkg -s` can answer from the same entry, and the host test pins that
 * they still agree. */
static const dpkg_pkg_t g_pkgs[] = {
    { "apt", "2.9.18", "commandline package manager",
      "ii  apt                      2.9.18             amd64        commandline package manager\n" },
    { "bash", "5.2.21-2.1", "GNU Bourne Again SHell",
      "ii  bash                     5.2.21-2.1         amd64        GNU Bourne Again SHell\n" },
    { "coreutils", "9.7-3", "GNU core utilities",
      "ii  coreutils                9.7-3              amd64        GNU core utilities\n" },
    { "dpkg", "1.22.21", "Debian package management system",
      "ii  dpkg                     1.22.21            amd64        Debian package management system\n" },
    { "libc6:amd64", "2.41-12", "GNU C Library: Shared libraries",
      "ii  libc6:amd64              2.41-12            amd64        GNU C Library: Shared libraries\n" },
    { "nginx", "1.26.0-2", "small, powerful, scalable web/proxy server",
      "ii  nginx                    1.26.0-2           amd64        small, powerful, scalable web/proxy server\n" },
    { "openssh-server", "1:9.9p1-3", "secure shell (SSH) server",
      "ii  openssh-server           1:9.9p1-3          amd64        secure shell (SSH) server\n" },
    { "postgresql-16", "16.4-1", "object-relational SQL database",
      "ii  postgresql-16            16.4-1             amd64        object-relational SQL database\n" },
    { "python3", "3.12.6-1", "interactive high-level object-oriented language",
      "ii  python3                  3.12.6-1           amd64        interactive high-level object-oriented language\n" },
    { "sudo", "1.9.15p5-3", "Provide limited super user privileges",
      "ii  sudo                     1.9.15p5-3         amd64        Provide limited super user privileges\n" },
};

const dpkg_pkg_t *dpkg_pkgdb(size_t *n)
{
    if (n) *n = sizeof(g_pkgs) / sizeof(g_pkgs[0]);
    return g_pkgs;
}

const char *dpkg_list_header(void) { return g_header; }

/* Iterative glob over '*' and '?' · no recursion (this runs inside the orch
 * fault loop, on an attacker-supplied pattern, so the stack depth must not
 * depend on the input). */
static int glob_match(const char *p, const char *s)
{
    const char *star = NULL, *ss = s;
    while (*s) {
        if (*p == '?' || *p == *s) { p++; s++; continue; }
        if (*p == '*') { star = p++; ss = s; continue; }
        if (star) { p = star + 1; s = ++ss; continue; }
        return 0;
    }
    while (*p == '*') p++;
    return *p == '\0';
}

/* Copy `name` up to its arch qualifier into buf.  Returns buf, or NULL if it
 * would not fit (in which case the caller should fall back to a plain compare). */
static const char *strip_arch(const char *name, char *buf, size_t bufsz)
{
    const char *colon = strchr(name, ':');
    if (!colon) return name;
    size_t n = (size_t)(colon - name);
    if (n >= bufsz) return NULL;
    memcpy(buf, name, n);
    buf[n] = '\0';
    return buf;
}

int dpkg_name_matches(const char *pattern, const char *name)
{
    if (!pattern || pattern[0] == '\0') return 1;   /* bare `dpkg -l` */
    if (!name) return 0;
    if (glob_match(pattern, name)) return 1;

    /* An unqualified pattern also matches the arch-qualified name. */
    if (!strchr(pattern, ':')) {
        char base[64];
        const char *b = strip_arch(name, base, sizeof base);
        if (b && b != name && glob_match(pattern, b)) return 1;
    }
    return 0;
}

const dpkg_pkg_t *dpkg_pkg_find(const char *name)
{
    if (!name || name[0] == '\0') return NULL;
    size_t n = 0;
    const dpkg_pkg_t *p = dpkg_pkgdb(&n);
    for (size_t i = 0; i < n; ++i) {
        if (strcmp(name, p[i].name) == 0) return &p[i];
        if (!strchr(name, ':')) {
            char base[64];
            const char *b = strip_arch(p[i].name, base, sizeof base);
            if (b && strcmp(name, b) == 0) return &p[i];
        }
    }
    return NULL;
}

/*
 * sotOs · the Debian-persona dpkg package set, and the name matching that
 * `dpkg -l <pattern>` does over it.
 *
 * Split out of src/orch/execve.c's execve_dpkg_facade() so the matching is
 * host-testable: the facade itself needs a lucas_state_t and the orch console,
 * but which packages a pattern selects — and what each one claims about itself
 * — is pure logic, and is where the fidelity bugs live.  See
 * src/test/dpkg_pkgdb_host/.
 *
 * ONE table, because the tells come from disagreement.  `dpkg -l` and `dpkg -s`
 * used to answer from different places: -l printed a hardcoded row with
 * nginx 1.26.0-2, while -s fabricated "Version: 1.0" for whatever name it was
 * handed.  Two commands on the same host contradicting each other is a stronger
 * signal than either being wrong alone, so both now read these entries, and the
 * host test asserts each row's text actually contains its own version and
 * description.
 */
#pragma once
#include <stddef.h>

typedef struct {
    const char *name;     /* as dpkg reports it, arch qualifier included */
    const char *version;  /* must appear verbatim in `row` */
    const char *desc;     /* must appear verbatim in `row` */
    const char *row;      /* the `dpkg -l` table row, newline-terminated */
} dpkg_pkg_t;

/* The installed set. *n receives the count. */
const dpkg_pkg_t *dpkg_pkgdb(size_t *n);

/* The five header lines `dpkg -l` prints above the table. */
const char *dpkg_list_header(void);

/* Does `pattern` select `name`?
 *
 * A NULL or empty pattern selects everything, which is bare `dpkg -l`.
 * Otherwise dpkg-query glob rules: '*' matches any run, '?' any single
 * character.  A pattern carrying no ':' also matches the arch-qualified form,
 * so `dpkg -l libc6` finds "libc6:amd64" the way real dpkg does. */
int dpkg_name_matches(const char *pattern, const char *name);

/* Exact-ish lookup for `dpkg -s <pkg>`: the entry `name` refers to, or NULL if
 * this persona does not have it installed.  Follows the same arch-qualifier
 * rule as dpkg_name_matches, but takes no globs — real `dpkg -s` does not glob. */
const dpkg_pkg_t *dpkg_pkg_find(const char *name);

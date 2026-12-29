/* Host unit · contained per-session symlink table (Tier-2 honey shell).
 * `just test-symlink-table-unit` */
#include <stdio.h>
#include <string.h>
#include <lucas/symlink_table.h>
#include <lucas/cow_overlay.h>

#define CHECK(c) do{ if(!(c)){ printf("FAIL line %d: %s\n",__LINE__,#c); fails++; } else passes++; }while(0)

int main(void) {
    int fails = 0, passes = 0;

    /* add + get */
    CHECK(lucas_symlink_add(1, "/tmp/a", "/etc/passwd") == 0);
    CHECK(lucas_symlink_get(1, "/tmp/a") && strcmp(lucas_symlink_get(1, "/tmp/a"), "/etc/passwd") == 0);

    /* EEXIST on a duplicate link in the same session */
    CHECK(lucas_symlink_add(1, "/tmp/a", "/x") == -17);

    /* session isolation: session 2 cannot see session 1's link, same key OK */
    CHECK(lucas_symlink_get(2, "/tmp/a") == 0);
    CHECK(lucas_symlink_add(2, "/tmp/a", "/other") == 0);
    CHECK(strcmp(lucas_symlink_get(2, "/tmp/a"), "/other") == 0);

    /* relative target stored VERBATIM (readlink must return it literally) */
    CHECK(lucas_symlink_add(1, "/tmp/rel", "../up/foo") == 0);
    CHECK(strcmp(lucas_symlink_get(1, "/tmp/rel"), "../up/foo") == 0);

    /* reap drops only the named session */
    lucas_symlink_reap(1);
    CHECK(lucas_symlink_get(1, "/tmp/a") == 0);
    CHECK(lucas_symlink_get(1, "/tmp/rel") == 0);
    CHECK(lucas_symlink_get(2, "/tmp/a") && strcmp(lucas_symlink_get(2, "/tmp/a"), "/other") == 0);

    /* missing link → NULL */
    CHECK(lucas_symlink_get(9, "/tmp/none") == 0);

    /* UN GRUPO CAIDO (S-014) · ve los que hizo en Tier 0, y nada de lo que hace llega a la verdad */
    const unsigned g = LUCAS_COW_GROUP | 3, other = LUCAS_COW_GROUP | 4;
    CHECK(lucas_symlink_add(0, "/tmp/antes", "/a") == 0);
    CHECK(lucas_symlink_get(g, "/tmp/antes") && !strcmp(lucas_symlink_get(g, "/tmp/antes"), "/a"));
    CHECK(lucas_symlink_get(5, "/tmp/antes") == 0);              /* una sesion no los ve, como siempre */
    CHECK(lucas_symlink_add(g, "/tmp/antes", "/b") == -17);
    CHECK(lucas_symlink_add(g, "/tmp/despues", "/c") == 0);
    CHECK(lucas_symlink_get(0, "/tmp/despues") == 0 && lucas_symlink_get(other, "/tmp/despues") == 0);
    CHECK(lucas_symlink_del(g, "/tmp/antes") == 0);
    CHECK(lucas_symlink_get(g, "/tmp/antes") == 0 && lucas_symlink_del(g, "/tmp/antes") == -2);
    CHECK(lucas_symlink_get(0, "/tmp/antes") != 0 && lucas_symlink_get(other, "/tmp/antes") != 0);
    int cur = 0, n = 0; const char *p, *t;
    while (lucas_symlink_next(g, &cur, &p, &t)) { ++n; CHECK(!strcmp(p, "/tmp/despues")); }
    CHECK(n == 1);
    for (cur = n = 0; lucas_symlink_next(other, &cur, &p, &t); ) { ++n; CHECK(!strcmp(p, "/tmp/antes")); }
    CHECK(n == 1);
    CHECK(lucas_symlink_add(g, "/tmp/antes", "/nuevo") == 0);    /* tachado y vuelto a hacer */
    CHECK(!strcmp(lucas_symlink_get(g, "/tmp/antes"), "/nuevo") && !strcmp(lucas_symlink_get(0, "/tmp/antes"), "/a"));
    CHECK(lucas_symlink_del(g, "/tmp/antes") == 0 && lucas_symlink_get(g, "/tmp/antes") == 0);
    /* su cupo se termina para el, no para una sesion */
    char name[32]; int rc = 0;
    for (n = 0; n < 2000 && rc == 0; ++n) { snprintf(name, sizeof(name), "/tmp/n%d", n); rc = lucas_symlink_add(g, name, "/x"); }
    CHECK(rc == -28 && n <= LUCAS_SYMLINK_GROUP_MAX);
    CHECK(lucas_symlink_add(7, "/tmp/n0", "/y") == 0);
    lucas_symlink_reap(g);
    CHECK(lucas_symlink_get(g, "/tmp/despues") == 0 && lucas_symlink_get(g, "/tmp/antes") != 0);
    CHECK(lucas_symlink_del(0, "/tmp/antes") == 0 && lucas_symlink_get(g, "/tmp/antes") == 0);

    printf("symlink_table host unit: %d passed, %d failed\n", passes, fails);
    return fails ? 1 : 0;
}

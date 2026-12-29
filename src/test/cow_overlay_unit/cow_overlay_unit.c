/* Host unit · per-session COW-lite overlay: a Tier-2 write is read back within
 * the session; the base is never mutated; reap frees the session's entries. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "lucas/cow_overlay.h"

int main(void) {
    lucas_cow_init();
    /* no overlay yet → has() false */
    assert(lucas_cow_has(7 /*session*/, "/etc/passwd") == 0);
    /* write to the overlay */
    const char *edit = "root:x:0:0:HACKED:/root:/bin/sh\n";
    assert(lucas_cow_write(7, "/etc/passwd", (const uint8_t*)edit, strlen(edit)) == 0);
    assert(lucas_cow_has(7, "/etc/passwd") == 1);
    /* read back returns the overlay */
    uint8_t buf[128]; int n = lucas_cow_read(7, "/etc/passwd", buf, sizeof(buf));
    assert(n == (int)strlen(edit) && memcmp(buf, edit, n) == 0);
    /* a different session does NOT see it */
    assert(lucas_cow_has(9, "/etc/passwd") == 0);
    /* overwrite replaces */
    const char *edit2 = "shorter\n";
    assert(lucas_cow_write(7, "/etc/passwd", (const uint8_t*)edit2, strlen(edit2)) == 0);
    n = lucas_cow_read(7, "/etc/passwd", buf, sizeof(buf));
    assert(n == (int)strlen(edit2) && memcmp(buf, edit2, n) == 0);
    /* reap session 7 frees it */
    lucas_cow_reap(7);
    assert(lucas_cow_has(7, "/etc/passwd") == 0);
    /* F3 · truncate shrinks an existing overlay entry; truncate-to-0 empties it. */
    assert(lucas_cow_write(7, "/etc/passwd", (const uint8_t*)edit, strlen(edit)) == 0);
    assert(lucas_cow_truncate(7, "/etc/passwd", NULL, 0, 4) == 0);
    { uint8_t b2[128]; int m = lucas_cow_read(7, "/etc/passwd", b2, sizeof(b2));
      assert(m == 4 && memcmp(b2, edit, 4) == 0); }
    assert(lucas_cow_truncate(7, "/etc/passwd", NULL, 0, 0) == 0);
    assert(lucas_cow_read(7, "/etc/passwd", (uint8_t[1]){0}, 1) == 0);  /* len 0 */
    /* Truncar algo que la sesion nunca toco DEJA RASTRO.  Aca se afirmaba lo contrario
     * («no-op success»): `> /etc/motd` devolvia exito y la relectura traia el archivo
     * entero.  La historia completa contra un archivo honesto, en cow_honest_unit.c. */
    assert(lucas_cow_truncate(7, "/nope", (const uint8_t*)"abc", 3, 0) == 0);
    assert(lucas_cow_len(7, "/nope") == 0);
    /* La reserva · las vistas sin sesion se quedan sin lugar antes que las sesiones, y una que ya
     * tiene su entrada la sigue escribiendo. */
    lucas_cow_init();
    char name[16];
    int got = 0;
    for (int i = 0; i < LUCAS_COW_MAX_ENTRIES; ++i) {
        snprintf(name, sizeof(name), "inode:%d", i);
        const uint32_t who = LUCAS_COW_GROUP | (uint32_t)(1 + i % 2);      /* dos grupos: el tope es de todos juntos */
        const int rc = lucas_cow_write(who, name, (const uint8_t*)"g", 1);
        assert(rc == 0 || rc == -28);
        got += rc == 0;
    }
    assert(got == LUCAS_COW_MAX_ENTRIES - LUCAS_COW_RESERVED);
    assert(lucas_cow_splice(LUCAS_COW_GROUP | 1, "inode:0", NULL, 0, 1, (const uint8_t*)"h", 1) == 1);
    for (int i = 0; i < LUCAS_COW_RESERVED; ++i) {
        snprintf(name, sizeof(name), "/s%d", i);
        assert(lucas_cow_write(7, name, (const uint8_t*)"s", 1) == 0);
    }
    assert(lucas_cow_write(7, "/una-mas", (const uint8_t*)"s", 1) == -28);
    /* La clave paso a nombrar otro archivo · se olvida en todas las vistas, y solo esa. */
    lucas_cow_init();
    assert(lucas_cow_write(7, "inode:5", (const uint8_t*)"a", 1) == 0);
    assert(lucas_cow_write(LUCAS_COW_GROUP | 3, "inode:5", (const uint8_t*)"b", 1) == 0);
    assert(lucas_cow_write(7, "inode:50", (const uint8_t*)"c", 1) == 0);
    lucas_cow_drop("inode:5");
    assert(!lucas_cow_has(7, "inode:5") && !lucas_cow_has(LUCAS_COW_GROUP | 3, "inode:5") && lucas_cow_has(7, "inode:50"));
    printf("[cow-overlay-unit] ALL PASS\n");
    return 0;
}

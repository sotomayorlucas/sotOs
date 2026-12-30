/*
 * sotOs · test de host de la tabla de locks de registro.
 *
 * Los casos que importan son los que la tabla vieja no podia contestar porque
 * no guardaba ni tipo ni rango:
 *   · dos lecturas sobre el mismo archivo CONVIVEN,
 *   · dos rangos que no se tocan no se estorban,
 *   · F_GETLK tiene que decir QUE tipo hay puesto y de quien,
 *   · subir de lectura a escritura y volver a bajar cambia quien puede entrar.
 *
 * Corre con cc en el host, en un segundo, sin bootear.
 */

#include <lucas/reclock_table.h>
#include <lucas/file_view.h>
#include <stdio.h>
#include <string.h>

static int fallos;
#define CHECK(cond, ...) do {                                                \
    if (!(cond)) { printf("FALLO · " __VA_ARGS__); printf("\n"); ++fallos; }  \
} while (0)

#define RD 0
#define WR 1
#define INO 7

static int choca(const reclock_table_t *t, int64_t owner, int wr,
                 int64_t s, int64_t e) {
    return reclock_conflict(t, INO, 0, owner, wr, s, e, NULL);
}

int main(void)
{
    /* ---- 1 · dos lecturas conviven · una escritura no -------------- */
    {
        reclock_table_t t; memset(&t, 0, sizeof(t));
        CHECK(reclock_set(&t, INO, 0, 1, 100, RD, 0, RECLOCK_EOF) == 0, "set rd");
        CHECK(!choca(&t, 2, RD, 0, RECLOCK_EOF), "rd sobre rd tendria que entrar");
        CHECK( choca(&t, 2, WR, 0, RECLOCK_EOF), "wr sobre rd tendria que chocar");
        CHECK(!choca(&t, 1, WR, 0, RECLOCK_EOF), "lo propio no choca");
    }

    /* ---- 2 · EL RANGO · [0,4096) y [4096,fin) no se tocan ----------- */
    {
        reclock_table_t t; memset(&t, 0, sizeof(t));
        CHECK(reclock_set(&t, INO, 0, 1, 100, WR, 0, 4096) == 0, "set");
        CHECK(!choca(&t, 2, WR, 4096, RECLOCK_EOF), "rangos disjuntos");
        CHECK( choca(&t, 2, WR, 4095, RECLOCK_EOF), "un byte de solape alcanza");
        CHECK( choca(&t, 2, WR, 0, 1), "adentro");
    }

    /* ---- 3 · otro inodo es otro archivo ----------------------------- */
    {
        reclock_table_t t; memset(&t, 0, sizeof(t));
        CHECK(reclock_set(&t, INO, 0, 1, 100, WR, 0, RECLOCK_EOF) == 0, "set");
        CHECK(!reclock_conflict(&t, INO + 1, 0, 2, WR, 0, RECLOCK_EOF, NULL),
              "un lock no cruza de archivo");
    }

    /* ---- 4 · F_GETLK dice QUE hay y DE QUIEN ------------------------ */
    {
        reclock_table_t t; memset(&t, 0, sizeof(t));
        CHECK(reclock_set(&t, INO, 0, 1, 4242, RD, 0, 40) == 0, "set");
        reclock_entry_t out; memset(&out, 0, sizeof(out));
        CHECK(reclock_conflict(&t, INO, 0, 2, WR, 0, 40, &out) == 1, "tendria que chocar");
        CHECK(out.is_write == RD, "el tipo real es RD, dijo %d", out.is_write);
        CHECK(out.display_pid == 4242, "pid %u", out.display_pid);
        /* Un F_GETLK de lectura contra un lock de lectura NO ve nada. */
        CHECK(reclock_conflict(&t, INO, 0, 2, RD, 0, 40, NULL) == 0, "rd/rd libre");
    }

    /* ---- 5 · subir a escritura y volver a bajar --------------------- */
    {
        reclock_table_t t; memset(&t, 0, sizeof(t));
        CHECK(reclock_set(&t, INO, 0, 1, 100, RD, 0, RECLOCK_EOF) == 0, "rd");
        CHECK(!choca(&t, 2, RD, 0, RECLOCK_EOF), "con rd el otro entra");
        CHECK(reclock_set(&t, INO, 0, 1, 100, WR, 0, RECLOCK_EOF) == 0, "upgrade");
        CHECK( choca(&t, 2, RD, 0, RECLOCK_EOF), "con wr el otro NO entra");
        CHECK(reclock_count(&t) == 1, "el upgrade reemplaza · count=%d", reclock_count(&t));
        CHECK(reclock_set(&t, INO, 0, 1, 100, RD, 0, RECLOCK_EOF) == 0, "downgrade");
        CHECK(!choca(&t, 2, RD, 0, RECLOCK_EOF), "despues de bajar entra de nuevo");
        CHECK(reclock_count(&t) == 1, "count=%d", reclock_count(&t));
    }

    /* ---- 6 · LA PARTICION · desbloquear el medio deja DOS pedazos --- */
    {
        reclock_table_t t; memset(&t, 0, sizeof(t));
        CHECK(reclock_set(&t, INO, 0, 1, 100, WR, 0, 1000) == 0, "set");
        reclock_unlock(&t, INO, 1, 400, 600);
        CHECK(reclock_count(&t) == 2, "count=%d (tendrian que ser 2)", reclock_count(&t));
        CHECK( choca(&t, 2, WR, 0, 100),    "el pedazo de abajo sigue");
        CHECK(!choca(&t, 2, WR, 400, 600),  "el agujero quedo libre");
        CHECK( choca(&t, 2, WR, 900, 1000), "el pedazo de arriba sigue");
    }

    /* ---- 7 · un upgrade PARCIAL parte el lock de abajo -------------- */
    {
        reclock_table_t t; memset(&t, 0, sizeof(t));
        CHECK(reclock_set(&t, INO, 0, 1, 100, RD, 0, 1000) == 0, "rd entero");
        CHECK(reclock_set(&t, INO, 0, 1, 100, WR, 400, 600) == 0, "wr en el medio");
        CHECK(reclock_count(&t) == 3, "count=%d", reclock_count(&t));
        CHECK(!choca(&t, 2, RD, 0, 400),   "afuera sigue siendo lectura");
        CHECK( choca(&t, 2, RD, 400, 600), "el medio ahora es escritura");
        CHECK(!choca(&t, 2, RD, 600, 1000),"y arriba tambien sigue lectura");
    }

    /* ---- 8 · soltar por dueño y por archivo ------------------------- */
    {
        reclock_table_t t; memset(&t, 0, sizeof(t));
        CHECK(reclock_set(&t, INO, 0,     1, 100, WR, 0, RECLOCK_EOF) == 0, "a");
        CHECK(reclock_set(&t, INO + 1, 0, 1, 100, WR, 0, RECLOCK_EOF) == 0, "b");
        CHECK(reclock_set(&t, INO, 0,     2, 200, RD, 0, 10) == 0, "c");
        reclock_release_owner_inode(&t, 1, INO);
        CHECK(reclock_conflict(&t, INO, 0, 3, WR, 0, RECLOCK_EOF, NULL) == 1,
              "todavia queda el del dueño 2");
        reclock_release_owner(&t, 2);
        CHECK(reclock_conflict(&t, INO, 0, 3, WR, 0, RECLOCK_EOF, NULL) == 0,
              "ya no queda nada sobre ese inodo");
        CHECK(reclock_conflict(&t, INO + 1, 0, 3, WR, 0, RECLOCK_EOF, NULL) == 1,
              "el otro archivo del dueño 1 no se toco");
    }

    /* ---- 9 · el dueño es opaco · un OFD no es un pid ---------------- */
    {
        reclock_table_t t; memset(&t, 0, sizeof(t));
        /* Dos descripciones distintas del MISMO proceso chocan entre si: esa
         * es toda la diferencia entre un lock OFD y uno POSIX. */
        CHECK(reclock_set(&t, INO, 0, 0x1001, 100, WR, 0, RECLOCK_EOF) == 0, "ofd a");
        CHECK(reclock_conflict(&t, INO, 0, 0x1002, WR, 0, RECLOCK_EOF, NULL) == 1,
              "otra descripcion del mismo proceso tiene que chocar");
    }

    /* ---- 10 · dos sesiones no se enteran de lo que tomo la otra ----- */
    {
        const uint32_t A = 5, B = 6, G = LUCAS_COW_GROUP | 3, H = LUCAS_COW_GROUP | 4;
        reclock_table_t t; memset(&t, 0, sizeof(t));
        CHECK(reclock_set(&t, INO, A, 1, 100, WR, 0, RECLOCK_EOF) == 0, "la sesion A lo toma");
        CHECK( reclock_conflict(&t, INO, A, 2, RD, 0, 1, NULL), "adentro de A choca");
        CHECK(!reclock_conflict(&t, INO, B, 3, WR, 0, 1, NULL), "la sesion B se entera de A");
        CHECK(!reclock_conflict(&t, INO, 0, 4, WR, 0, 1, NULL), "la verdad se entera de A");
        CHECK(reclock_set(&t, INO, B, 3, 101, WR, 0, RECLOCK_EOF) == 0, "y B lo toma tambien");
        CHECK(reclock_set(&t, INO, 0, 4, 102, WR, 0, RECLOCK_EOF) == 0, "y la verdad");
        CHECK(!reclock_conflict(&t, INO, 9, 5, WR, 0, 1, NULL), "una tercera sesion ve lo de la verdad");
        /* quien cae sigue viendo lo que la verdad ya le habia mostrado; al reves no */
        CHECK( reclock_conflict(&t, INO, G, 6, WR, 0, 1, NULL), "al caer, lo tomado desaparece");
        reclock_release_owner(&t, 4);
        CHECK(reclock_set(&t, INO, G, 6, 103, WR, 0, RECLOCK_EOF) == 0, "el caido lo toma");
        CHECK(!reclock_conflict(&t, INO, 0, 4, WR, 0, 1, NULL), "lo que toma un caido frena a la verdad");
        CHECK(!reclock_conflict(&t, INO, H, 7, WR, 0, 1, NULL), "o a otro caido");
        CHECK( reclock_conflict(&t, INO, G, 8, WR, 0, 1, NULL), "y a los suyos no");
    }

    if (fallos == 0) printf("reclock_unit · 10 grupos · OK\n");
    else             printf("reclock_unit · %d FALLOS\n", fallos);
    return fallos ? 1 : 0;
}

/*
 * daVE · prueba de host de la tabla de handles.
 *
 * Lo que se prueba no es la API: es la PROPIEDAD.  «NtDuplicateObject solo
 * reduce derechos» es lo unico que hace que la tabla sea una particion de
 * capabilities y no una tabla de punteros con nombre elegante, y una propiedad
 * que no se ataca no esta probada.
 *
 * Por eso la mitad de este archivo son intentos de escalar: pedir mas al
 * duplicar, encadenar duplicaciones, duplicar con GENERIC_ALL desde un handle
 * de solo lectura, reusar un handle cerrado, y una busqueda exhaustiva sobre
 * mascaras al azar.
 *
 * Sin QEMU y sin sotKernel.  `just test-dave-handle`.
 */
#include "../../../dave/handle/handle_table.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int cond, const char *what)
{ if (!cond) { printf("    FALLA · %s\n", what); fails++; } }

static dave_handle_table_t T;

int main(void)
{
    printf("dave_handle_unit\n");

    grp("1 · el handle NULL nunca se asigna y nunca resuelve");
    dave_ht_init(&T);
    dave_handle_t h0 = DAVE_HANDLE_NULL;
    chk(dave_ht_create(&T, DAVE_OBJ_EVENT, 100, 1, DAVE_EVENT_ALL_ACCESS, 0, &h0)
        == DAVE_STATUS_SUCCESS, "crea");
    chk(h0 != DAVE_HANDLE_NULL, "el primer handle NO es 0");
    chk(dave_ht_lookup(&T, DAVE_HANDLE_NULL) == NULL, "NULL no resuelve");
    chk(dave_ht_check_access(&T, DAVE_HANDLE_NULL, 0) == DAVE_STATUS_INVALID_HANDLE,
        "NULL da INVALID_HANDLE");

    grp("2 · los dos bits bajos son del usuario · NT los deja libres");
    /* Un binario que marca sus handles con `h | 1` —idioma real— tiene que
     * seguir funcionando. */
    chk(dave_ht_lookup(&T, h0 | 1) != NULL, "h|1 resuelve al mismo handle");
    chk(dave_ht_lookup(&T, h0 | 3) != NULL, "h|3 tambien");
    chk(dave_ht_lookup(&T, h0 | 1) == dave_ht_lookup(&T, h0), "es la MISMA entrada");

    grp("3 · check_access es SUBCONJUNTO, no igualdad");
    dave_ht_init(&T);
    dave_handle_t hrw;
    chk(dave_ht_create(&T, DAVE_OBJ_FILE, 200, 2,
                       DAVE_FILE_READ_DATA | DAVE_FILE_WRITE_DATA, 0, &hrw)
        == DAVE_STATUS_SUCCESS, "crea RW");
    chk(dave_ht_check_access(&T, hrw, DAVE_FILE_READ_DATA) == DAVE_STATUS_SUCCESS,
        "pedir menos de lo que tiene → OK");
    chk(dave_ht_check_access(&T, hrw, DAVE_FILE_READ_DATA | DAVE_FILE_WRITE_DATA)
        == DAVE_STATUS_SUCCESS, "pedir exactamente lo que tiene → OK");
    chk(dave_ht_check_access(&T, hrw, DAVE_DELETE) == DAVE_STATUS_ACCESS_DENIED,
        "pedir algo que NO tiene → ACCESS_DENIED");
    chk(dave_ht_check_access(&T, hrw, DAVE_FILE_READ_DATA | DAVE_DELETE)
        == DAVE_STATUS_ACCESS_DENIED, "pedir uno que si y uno que no → DENIED");

    grp("4 · LA PROPIEDAD · duplicar pidiendo MAS no amplia");
    dave_ht_init(&T);
    dave_handle_t hr;
    chk(dave_ht_create(&T, DAVE_OBJ_FILE, 300, 3, DAVE_FILE_READ_DATA, 0, &hr)
        == DAVE_STATUS_SUCCESS, "crea uno de SOLO LECTURA");
    dave_handle_t hdup;
    chk(dave_ht_duplicate(&T, hr, &T,
                          DAVE_FILE_READ_DATA | DAVE_FILE_WRITE_DATA | DAVE_DELETE,
                          0, 0, &hdup) == DAVE_STATUS_SUCCESS, "duplica");
    const dave_handle_entry_t *d = dave_ht_lookup(&T, hdup);
    chk(d != NULL, "el duplicado existe");
    chk(d && (d->access & DAVE_FILE_WRITE_DATA) == 0, "NO gano escritura");
    chk(d && (d->access & DAVE_DELETE) == 0,           "NO gano borrado");
    chk(d && d->access == DAVE_FILE_READ_DATA,         "quedo exactamente con lo del origen");
    chk(dave_ht_check_access(&T, hdup, DAVE_FILE_WRITE_DATA) == DAVE_STATUS_ACCESS_DENIED,
        "y escribir por el duplicado se rechaza");
    chk(T.n_escalation_att == 1, "el intento quedo CONTADO, no silenciado");

    grp("5 · GENERIC_ALL desde un handle de solo lectura tampoco escala");
    dave_handle_t hga;
    chk(dave_ht_duplicate(&T, hr, &T, DAVE_GENERIC_ALL, 0, 0, &hga)
        == DAVE_STATUS_SUCCESS, "duplica con GENERIC_ALL");
    const dave_handle_entry_t *g = dave_ht_lookup(&T, hga);
    chk(g && g->access == DAVE_FILE_READ_DATA, "sigue siendo solo lectura");
    chk(g && (g->access & DAVE_GENERIC_ANY) == 0, "no quedo ningun GENERIC_ sin expandir");

    grp("6 · cadenas de duplicacion · los derechos solo pueden MENGUAR");
    dave_ht_init(&T);
    dave_handle_t a;
    chk(dave_ht_create(&T, DAVE_OBJ_FILE, 400, 4,
                       DAVE_FILE_READ_DATA | DAVE_FILE_WRITE_DATA | DAVE_DELETE
                       | DAVE_SYNCHRONIZE, 0, &a) == DAVE_STATUS_SUCCESS, "crea");
    dave_handle_t b, c, e2;
    chk(dave_ht_duplicate(&T, a, &T, DAVE_FILE_READ_DATA | DAVE_FILE_WRITE_DATA,
                          0, 0, &b) == DAVE_STATUS_SUCCESS, "a → b (RW)");
    chk(dave_ht_duplicate(&T, b, &T, DAVE_FILE_READ_DATA, 0, 0, &c)
        == DAVE_STATUS_SUCCESS, "b → c (R)");
    /* El intento que importa: desde c, que solo lee, pedir todo otra vez. */
    chk(dave_ht_duplicate(&T, c, &T,
                          DAVE_FILE_READ_DATA | DAVE_FILE_WRITE_DATA | DAVE_DELETE,
                          0, 0, &e2) == DAVE_STATUS_SUCCESS, "c → e");
    const dave_handle_entry_t *pe = dave_ht_lookup(&T, e2);
    chk(pe && pe->access == DAVE_FILE_READ_DATA,
        "e NO recupera lo que se perdio en el camino");
    chk(dave_ht_inv_no_escalation(&T), "I1 · no-escalacion en toda la tabla");

    grp("7 · DUP_SAME_ACCESS copia, no amplia");
    dave_handle_t same;
    chk(dave_ht_duplicate(&T, c, &T, DAVE_GENERIC_ALL, DAVE_DUP_SAME_ACCESS, 0, &same)
        == DAVE_STATUS_SUCCESS, "duplica con SAME_ACCESS y desired=GENERIC_ALL");
    const dave_handle_entry_t *ps = dave_ht_lookup(&T, same);
    chk(ps && ps->access == DAVE_FILE_READ_DATA,
        "SAME_ACCESS ignora `desired` · no es una puerta trasera");

    grp("8 · DUP_CLOSE_SOURCE cierra DESPUES de crear el destino");
    dave_handle_t moved;
    chk(dave_ht_duplicate(&T, b, &T, 0, DAVE_DUP_SAME_ACCESS | DAVE_DUP_CLOSE_SOURCE,
                          0, &moved) == DAVE_STATUS_SUCCESS, "mueve");
    chk(dave_ht_lookup(&T, b) == NULL, "el origen quedo cerrado");
    chk(dave_ht_lookup(&T, moved) != NULL, "el destino existe");

    grp("9 · un handle cerrado no resuelve, y su entrada queda LIMPIA");
    dave_ht_init(&T);
    dave_handle_t hc;
    chk(dave_ht_create(&T, DAVE_OBJ_EVENT, 0xCAFE, 9, DAVE_EVENT_ALL_ACCESS, 0, &hc)
        == DAVE_STATUS_SUCCESS, "crea");
    chk(dave_ht_close(&T, hc) == DAVE_STATUS_SUCCESS, "cierra");
    chk(dave_ht_lookup(&T, hc) == NULL, "ya no resuelve");
    chk(dave_ht_close(&T, hc) == DAVE_STATUS_INVALID_HANDLE, "cerrar dos veces → INVALID");
    /* LA ENTRADA CERRADA QUEDA EN CERO, y se comprueba MIRANDOLA, no por sus
     * consecuencias.
     *
     * Hoy `create` reescribe todos los campos, asi que limpiar solo `in_use`
     * seria funcionalmente equivalente y el test no lo notaria — medido con
     * mutacion.  Pero el dia que alguien agregue un campo al struct y olvide
     * inicializarlo en `create`, ese campo sobrevive al handle cerrado y lo
     * hereda el siguiente.  Es el patron OBSD- (junk on free) y es
     * exactamente como el libro de caps de lucAs atrapo un doble-free.
     *
     * Por eso se exige la PROPIEDAD —la entrada esta toda en cero— y no su
     * sintoma de hoy. */
    {
        dave_handle_table_t t3;
        dave_ht_init(&t3);
        dave_handle_t hz;
        chk(dave_ht_create(&t3, DAVE_OBJ_FILE, 0xDEAD, 77,
                           DAVE_FILE_READ_DATA, 0, &hz) == DAVE_STATUS_SUCCESS, "crea");
        chk(dave_ht_close(&t3, hz) == DAVE_STATUS_SUCCESS, "cierra");
        const unsigned char *raw = (const unsigned char *)&t3.e[0];
        int dirty = 0;
        for (size_t k = 0; k < sizeof(t3.e[0]); ++k) if (raw[k] != 0) dirty = 1;
        chk(!dirty, "la entrada cerrada quedo ENTERA en cero, no solo in_use");
    }
    {
        dave_handle_t again;
        chk(dave_ht_create(&T, DAVE_OBJ_FILE, 0x1234, 10, DAVE_FILE_READ_DATA, 0, &again)
            == DAVE_STATUS_SUCCESS, "reusa la ranura");
        const dave_handle_entry_t *r = dave_ht_lookup(&T, again);
        chk(r && r->cap == 0x1234, "la cap es la NUEVA, no la del handle cerrado");
        chk(r && r->derived_from == DAVE_HANDLE_NULL, "sin derivacion heredada");
    }

    grp("10 · OBJ_PROTECT_CLOSE impide cerrar");
    dave_ht_init(&T);
    dave_handle_t hp;
    chk(dave_ht_create(&T, DAVE_OBJ_EVENT, 1, 1, DAVE_EVENT_ALL_ACCESS,
                       DAVE_OBJ_PROTECT_CLOSE, &hp) == DAVE_STATUS_SUCCESS, "crea protegido");
    chk(dave_ht_close(&T, hp) == DAVE_STATUS_ACCESS_DENIED, "cerrar → ACCESS_DENIED");
    chk(dave_ht_lookup(&T, hp) != NULL, "y sigue siendo valido");

    grp("11 · agotar la tabla se CUENTA, no se sufre en silencio");
    dave_ht_init(&T);
    int made = 0;
    for (int i = 0; i < DAVE_HANDLE_MAX + 8; ++i) {
        dave_handle_t h;
        if (dave_ht_create(&T, DAVE_OBJ_EVENT, (uint64_t)i, (uint64_t)i,
                           DAVE_EVENT_ALL_ACCESS, 0, &h) == DAVE_STATUS_SUCCESS) made++;
    }
    chk(made == DAVE_HANDLE_MAX, "entran exactamente DAVE_HANDLE_MAX");
    chk(T.n_exhausted == 8, "los 8 rechazos quedaron contados");
    chk(dave_ht_inv_count(&T), "I3 · n_open coincide con las entradas en uso");

    grp("12 · busqueda exhaustiva · ninguna mascara escala al duplicar");
    /* Una propiedad probada con tres ejemplos no esta probada.  Se barren
     * mascaras pseudoaleatorias y se exige el subconjunto en TODAS. */
    {
        uint32_t seed = 0x1234567u;
        int viol = 0, rounds = 0;
        for (int r = 0; r < 20000; ++r) {
            seed = seed * 1664525u + 1013904223u;
            dave_access_t src_mask = seed & 0x001F0187u;      /* bits reales */
            seed = seed * 1664525u + 1013904223u;
            dave_access_t want     = seed & 0xF01F0187u;      /* incluye GENERIC_ */
            if (src_mask == 0) continue;

            dave_handle_table_t t2;
            dave_ht_init(&t2);
            dave_handle_t s, dd;
            if (dave_ht_create(&t2, DAVE_OBJ_FILE, 1, 1, src_mask, 0, &s)
                != DAVE_STATUS_SUCCESS) continue;
            const dave_handle_entry_t *se = dave_ht_lookup(&t2, s);
            if (dave_ht_duplicate(&t2, s, &t2, want, 0, 0, &dd)
                != DAVE_STATUS_SUCCESS) continue;
            const dave_handle_entry_t *de = dave_ht_lookup(&t2, dd);
            rounds++;
            if (!se || !de) { viol++; continue; }
            if ((de->access & ~se->access) != 0) viol++;      /* ESCALO */
            if (!dave_ht_inv_no_escalation(&t2)) viol++;
            if (!dave_ht_inv_no_generic(&t2))    viol++;
        }
        chk(rounds > 10000, "se probaron miles de combinaciones");
        chk(viol == 0, "CERO escalaciones en toda la busqueda");
    }

    grp("13 · los GENERIC_ se expanden segun el TIPO");
    {
        dave_access_t f = dave_ht_expand_generic(DAVE_OBJ_FILE, DAVE_GENERIC_READ);
        dave_access_t e = dave_ht_expand_generic(DAVE_OBJ_EVENT, DAVE_GENERIC_READ);
        chk((f & DAVE_GENERIC_ANY) == 0, "no queda GENERIC_ en el resultado");
        chk((f & DAVE_FILE_READ_DATA) != 0, "FILE|GENERIC_READ da lectura de datos");
        /* Lo que se puede afirmar es que la expansion DEPENDE DEL TIPO, no que
         * un bit concreto no aparezca en el otro: los derechos especificos de
         * objeto (los 16 bits bajos) significan cosas distintas segun el tipo.
         * El bit 0 es FILE_READ_DATA para un archivo y EVENT_QUERY_STATE para
         * un evento · compararlos entre tipos no dice nada.
         *
         * La version anterior afirmaba justo eso y pasaba por accidente,
         * porque el GENERIC_MAPPING de los eventos estaba incompleto.  Al
         * completarlo —lo pidio la suite de Wine— la afirmacion se cayo y el
         * defecto era de la afirmacion. */
        chk(e != f, "la expansion depende del TIPO · dos tipos, dos mascaras");
        chk((e & DAVE_STANDARD_RIGHTS_ALL) != 0,
            "y los derechos ESTANDAR (los 16 altos) si son comparables");
        chk(f != e, "el mismo GENERIC_ da distinto segun el tipo");
    }

    printf("dave_handle_unit · %d grupos · %s\n", groups, fails ? "FALLA" : "OK");
    return fails ? 1 : 0;
}

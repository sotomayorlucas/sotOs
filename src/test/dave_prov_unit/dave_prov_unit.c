/*
 * daVE · prueba de host del exportador de procedencia.
 *
 * Lo que se prueba es que el grafo NO MIENTA.  Un grafo incompleto es un
 * problema manejable: el consumidor lo sabe y lo declara.  Un grafo que
 * AFIRMA una relacion que nunca ocurrio es peor que no tener grafo, porque
 * alimenta un detector con una causa falsa.
 *
 * Las dos formas de mentir que este modulo tiene que hacer imposibles:
 *
 *   1. perder eventos EN SILENCIO · «no paso» indistinguible de «se
 *      sobreescribio»;
 *   2. resolver un cap_set_id RECICLADO · el evento viejo apunta a una ranura
 *      que hoy tiene otro conjunto.
 */
#include "../../../dave/telemetry/prov.h"
#include "../../../dave/nt_table.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

static dave_prov_t P;

int main(void)
{
    printf("dave_prov_unit\n");

    grp("1 · el evento entra en una linea de cache");
    chk(sizeof(dave_prov_event_t) == 64, "64 bytes exactos");

    grp("2 · el orden se preserva y seq es monotono global");
    dave_prov_init(&P);
    for (int i = 0; i < 10; ++i) {
        dave_prov_event_t e; memset(&e, 0, sizeof(e));
        e.nt_id = (uint16_t)(i + 1); e.pred = DAVE_PRED_CALL;
        dave_prov_emit(&P, &e);
    }
    {
        dave_prov_event_t out[16];
        size_t n = dave_prov_drain(&P, out, 16);
        chk(n == 10, "salen los 10");
        int order = 1, seqmono = 1;
        for (size_t i = 0; i < n; ++i) {
            if (out[i].nt_id != (uint16_t)(i + 1)) order = 0;
            if (i && out[i].seq <= out[i-1].seq) seqmono = 0;
        }
        chk(order, "del mas viejo al mas nuevo · el orden importa en un grafo causal");
        chk(seqmono, "seq estrictamente creciente");
        chk(out[0].seq != 0, "seq 0 queda reservado para «sin evento»");
    }

    grp("3 · PERDER NO ES MENTIR · el descarte se cuenta y deja HUECO en seq");
    dave_prov_init(&P);
    for (int i = 0; i < DAVE_PROV_RING + 7; ++i) {
        dave_prov_event_t e; memset(&e, 0, sizeof(e));
        e.nt_id = 1; dave_prov_emit(&P, &e);
    }
    chk(P.dropped_events == 7, "los 7 pisados quedaron contados");
    {
        dave_prov_event_t out[8];
        size_t n = dave_prov_drain(&P, out, 8);
        chk(n == 8, "se leen los 8 mas nuevos");
        /* Un consumidor que solo mira seq detecta el hueco sin leer el
         * contador · son dos caminos al mismo hecho, y aca eso es a proposito:
         * la redundancia es lo que hace que el grafo no dependa de que alguien
         * se acuerde de mirar dropped_events. */
        chk(out[0].seq > 8, "el primer seq vivo ya no es 1 · hay hueco visible");
    }

    grp("4 · un conjunto de caps se guarda y se resuelve");
    dave_prov_init(&P);
    {
        uint64_t caps[3] = { 0x11, 0x22, 0x33 };
        uint64_t id = dave_prov_capset(&P, caps, 3);
        chk(id != DAVE_CAPSET_NONE, "devuelve un id");
        uint64_t got[8]; int trunc = -1;
        int n = dave_prov_capset_get(&P, id, got, 8, &trunc);
        chk(n == 3, "resuelve las 3");
        chk(got[0] == 0x11 && got[1] == 0x22 && got[2] == 0x33, "y son las mismas");
        chk(trunc == 0, "no truncado");
    }

    grp("5 · un conjunto vacio NO es lo mismo que un id invalido");
    {
        chk(dave_prov_capset(&P, NULL, 0) == DAVE_CAPSET_NONE, "n=0 → NONE");
        uint64_t got[4];
        chk(dave_prov_capset_get(&P, DAVE_CAPSET_NONE, got, 4, NULL) == -1,
            "resolver NONE → -1 («no disponible»), no 0");
        chk(dave_prov_capset_get(&P, 0xDEADBEEFDEADBEEFull, got, 4, NULL) == -1,
            "un id inventado → -1");
    }

    grp("6 · LA MENTIRA QUE HAY QUE HACER IMPOSIBLE · id reciclado");
    dave_prov_init(&P);
    {
        uint64_t a[2] = { 0xAA, 0xBB };
        uint64_t id_viejo = dave_prov_capset(&P, a, 2);

        /* Se da una vuelta entera a la tabla · la ranura de id_viejo se reusa. */
        for (int i = 0; i < DAVE_CAPSET_SLOTS; ++i) {
            uint64_t z[1] = { (uint64_t)(0x1000 + i) };
            (void)dave_prov_capset(&P, z, 1);
        }

        uint64_t got[8];
        int n = dave_prov_capset_get(&P, id_viejo, got, 8, NULL);
        chk(n == -1, "el id viejo NO resuelve · devuelve «no disponible»");
        /* Y lo que importa: NO devuelve el conjunto que hoy ocupa la ranura.
         * Eso seria afirmar una relacion que nunca ocurrio. */
        chk(!(n > 0 && got[0] == 0x1000), "y sobre todo NO devuelve OTRO conjunto");
        chk(P.dropped_capsets > 0, "los conjuntos desalojados quedaron contados");
    }

    grp("7 · un conjunto recortado DICE que lo esta");
    dave_prov_init(&P);
    {
        uint64_t many[DAVE_CAPSET_MAX_CAPS + 4];
        for (size_t i = 0; i < sizeof(many)/sizeof(many[0]); ++i) many[i] = i + 1;
        uint64_t id = dave_prov_capset(&P, many, sizeof(many)/sizeof(many[0]));
        uint64_t got[DAVE_CAPSET_MAX_CAPS]; int trunc = 0;
        int n = dave_prov_capset_get(&P, id, got, DAVE_CAPSET_MAX_CAPS, &trunc);
        chk(n == DAVE_CAPSET_MAX_CAPS, "guarda las que entran");
        chk(trunc == 1, "y MARCA que habia mas · si no, afirmaria que uso menos caps");
    }

    grp("8 · instalado, TODA Nt* deja rastro · sin que la Nt* lo escriba");
    dave_prov_init(&P);
    dave_prov_install(&P, 1234, 5678);
    {
        size_t n = 0;
        const dave_nt_entry_t *t = dave_nt_table(&n);
        /* Se barre la tabla ENTERA · «todo Nt* emite» vale para las 103 o no
         * vale.  Ninguna esta implementada, asi que todas devuelven
         * NOT_IMPLEMENTED — y aun asi tienen que aparecer en el grafo. */
        for (size_t i = 0; i < n; ++i) {
            uint64_t args[DAVE_NT_MAX_ARGS] = { 0x777, 0, 0 };
            uint64_t out = 0;
            (void)dave_nt_dispatch(NULL, t[i].id, args, &out);
        }
        /* Dos eventos por llamada: entrada y salida. */
        chk(P.next_seq - 1 == (uint64_t)n * 2, "dos eventos por cada una de las 103");
        dave_prov_event_t ev[4];
        size_t got = dave_prov_drain(&P, ev, 4);
        chk(got == 4, "se pueden leer");
        chk(ev[got-1].pred == DAVE_PRED_RETURN, "el ultimo es un RETURN");
        chk(ev[got-1].status == DAVE_NT_STATUS_NOT_IMPLEMENTED,
            "con el status real · lo no implementado TAMBIEN se registra");
        chk(ev[got-1].subj_pid == 1234 && ev[got-1].subj_tid == 5678,
            "y con el sujeto correcto");
        dave_prov_install(NULL, 0, 0);
    }

    grp("9 · la ENTRADA se registra antes que la salida · el orden es causal");
    dave_prov_init(&P);
    dave_prov_install(&P, 1, 1);
    {
        const dave_nt_entry_t *w = dave_nt_by_name("NtWriteFile");
        uint64_t args[9] = { 0x42, 0, 0, 0, 0, 0, 0, 0, 0 }, out = 0;
        (void)dave_nt_dispatch(NULL, w->id, args, &out);
        dave_prov_event_t ev[2];
        size_t got = dave_prov_drain(&P, ev, 2);
        chk(got == 2, "dos eventos");
        chk(ev[0].pred == DAVE_PRED_CALL,   "primero CALL");
        chk(ev[1].pred == DAVE_PRED_RETURN, "despues RETURN");
        chk(ev[0].seq < ev[1].seq, "y en ese orden por seq");
        chk(ev[0].object == 0x42 && ev[0].objkind == DAVE_OBJK_HANDLE,
            "el objeto sale del primer argumento · el handle sobre el que actua");
        dave_prov_install(NULL, 0, 0);
    }

    printf("dave_prov_unit · %d grupos · %s\n", groups, fails ? "FALLA" : "OK");
    return fails ? 1 : 0;
}

/*
 * sotOs · prueba de host para la aritmetica de invalidacion de mapeos.
 *
 * Sin QEMU y sin sotKernel: lo que se prueba aca es la DECISION (que paginas, de
 * que proceso), que es la parte que se equivoca en silencio.  El defecto que
 * cubre — un write(2) que no se ve en un MAP_SHARED del mismo archivo — no se
 * manifiesta como un error sino como un dato viejo, y eso en el oraculo cuesta
 * una corrida de ~50 minutos por intento.
 *
 * Con filo: si `fmap_invalidations` redondea al byte en vez de a la pagina,
 * fallan los grupos 3 y 9; si ignora `file_off`, falla el 7; si devuelve un
 * resultado parcial cuando no entra, falla el 10.
 */
#include "../../lucas/fmap_invalidate.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
#define K 4096ULL

static void chk(const char *grp, int cond, const char *what)
{
    if (!cond) { printf("  FALLA %s · %s\n", grp, what); fails++; }
}
static void grp_begin(const char *g) { (void)g; groups++; }

/* pid 7 mapea [0x10000,0x12000) del inodo 42 desde el byte 0 (dos paginas).
 * pid 9 mapea [0x90000,0x91000) del MISMO inodo desde el byte 4096.
 * pid 7 mapea ademas [0x20000,0x21000) del inodo 99. */
static const fmap_ent_t TAB[] = {
    { 1, 7, 42, 0x10000, 0x12000, 0 },
    { 1, 9, 42, 0x90000, 0x91000, K },
    { 1, 7, 99, 0x20000, 0x21000, 0 },
    { 0, 0, -1, 0, 0, 0 },
};
#define N ((int)(sizeof(TAB)/sizeof(TAB[0])))

int main(void)
{
    fmap_inval_t out[8];
    int r;

    grp_begin("1· escritura dentro de una pagina");
    r = fmap_invalidations(TAB, N, 42, 0, 10, -1, out, 8);
    chk("1", r == 1, "toca un solo mapeo (el de pid 9 empieza en 4096)");
    chk("1", r == 1 && out[0].owner_pid == 7, "es el de pid 7");
    chk("1", r == 1 && out[0].va_start == 0x10000 && out[0].va_end == 0x11000,
        "invalida la PAGINA entera, no los 10 bytes");

    grp_begin("2· escritura fuera del rango mapeado");
    r = fmap_invalidations(TAB, N, 42, 100 * K, K, -1, out, 8);
    chk("2", r == 0, "ningun mapeo cubre ese byte");

    grp_begin("3· escritura a caballo de dos paginas");
    r = fmap_invalidations(TAB, N, 42, K - 1, 2, -1, out, 8);
    chk("3", r == 2, "toca los dos mapeos del inodo 42");
    chk("3", r == 2 && out[0].va_start == 0x10000 && out[0].va_end == 0x12000,
        "en pid 7 invalida LAS DOS paginas");

    grp_begin("4· dos procesos, el mismo inodo");
    r = fmap_invalidations(TAB, N, 42, K, 4, -1, out, 8);
    chk("4", r == 2, "aparecen pid 7 y pid 9");
    chk("4", r == 2 && out[1].owner_pid == 9 &&
        out[1].va_start == 0x90000 && out[1].va_end == 0x91000,
        "el mapeo de pid 9 se traduce por su propio file_off");

    grp_begin("5· skip_pid excluye al que escribe");
    r = fmap_invalidations(TAB, N, 42, K, 4, 7, out, 8);
    chk("5", r == 1, "queda uno solo");
    chk("5", r == 1 && out[0].owner_pid == 9, "el excluido es el 7");

    grp_begin("6· otro inodo no se toca");
    r = fmap_invalidations(TAB, N, 99, 0, K, -1, out, 8);
    chk("6", r == 1 && out[0].owner_pid == 7 && out[0].va_start == 0x20000,
        "solo el mapeo del inodo 99");

    grp_begin("7· file_off distinto de cero");
    /* El byte de archivo 4096 es el PRIMERO del mapeo de pid 9. */
    r = fmap_invalidations(TAB, N, 42, K, 1, 7, out, 8);
    chk("7", r == 1 && out[0].va_start == 0x90000,
        "byte 4096 -> vstart de pid 9, no vstart+4096");
    /* Y el byte 0 NO esta en ese mapeo. */
    r = fmap_invalidations(TAB, N, 42, 0, 1, 7, out, 8);
    chk("7", r == 0, "el byte 0 no lo cubre pid 9");

    grp_begin("8· truncar a cero alcanza todo el mapeo");
    r = fmap_invalidations_truncate(TAB, N, 42, 0, -1, out, 8);
    chk("8", r == 2, "los dos mapeos");
    chk("8", r == 2 && out[0].va_start == 0x10000 && out[0].va_end == 0x12000,
        "pid 7 entero");
    chk("8", r == 2 && out[1].va_start == 0x90000 && out[1].va_end == 0x91000,
        "pid 9 entero");

    grp_begin("9· truncar a un limite NO alineado");
    /* A 4096+100: la pagina que contiene ese byte tambien cambia, porque su
     * cola pasa a leerse como cero. */
    r = fmap_invalidations_truncate(TAB, N, 42, K + 100, -1, out, 8);
    chk("9", r == 2, "los dos mapeos");
    chk("9", r == 2 && out[0].va_start == 0x11000 && out[0].va_end == 0x12000,
        "en pid 7 arranca en la SEGUNDA pagina, no en la tercera");
    chk("9", r == 2 && out[1].va_start == 0x90000,
        "en pid 9 la pagina parcial es la primera");

    grp_begin("10· no entra: todo o nada");
    r = fmap_invalidations(TAB, N, 42, 0, 100 * K, -1, out, 1);
    chk("10", r == -1, "dos rangos en un buffer de uno es -1, no 1");

    grp_begin("11· longitud cero no invalida nada");
    r = fmap_invalidations(TAB, N, 42, 0, 0, -1, out, 8);
    chk("11", r == 0, "un write de 0 bytes no cambia ninguna pagina");

    grp_begin("12· no se envuelve cerca del tope");
    r = fmap_invalidations(TAB, N, 42, UINT64_MAX - 10, 100, -1, out, 8);
    chk("12", r == 0, "off+len saturado no da un rango que envuelva a 0");
    r = fmap_invalidations_truncate(TAB, N, 42, UINT64_MAX - 10, -1, out, 8);
    chk("12", r == 0, "truncar cerca del tope tampoco");

    printf("fmap_unit · %d grupos · %s\n", groups, fails ? "FALLA" : "OK");
    return fails ? 1 : 0;
}

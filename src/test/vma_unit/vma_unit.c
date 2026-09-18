/*
 * sotOs · test de host de la tabla de VMAs.
 *
 * El caso que importa es la PARTICION: un mprotect de una pagina en el medio
 * de un mapeo de diez tiene que dejar TRES rangos, no uno.  Si eso esta mal,
 * fork le da al hijo la proteccion equivocada — que es exactamente el defecto
 * que esta tabla existe para cerrar.
 *
 * Corre con cc en el host, en un segundo, sin bootear.
 */

#include <lucas/vma_table.h>
#include <stdio.h>
#include <string.h>

static int fallos;
#define CHECK(cond, ...) do {                                                \
    if (!(cond)) { printf("FALLO · " __VA_ARGS__); printf("\n"); ++fallos; }  \
} while (0)

#define P   4096UL
#define RD  1
#define RW  3
#define NONE 0

int main(void)
{
    /* ---- 1 · un rango simple ---------------------------------------- */
    {
        vma_table_t t; memset(&t, 0, sizeof(t));
        CHECK(vma_table_set(&t, 0x1000, 0x5000, RW) == 0, "set fallo");
        CHECK(vma_table_count(&t) == 1, "count=%d", vma_table_count(&t));
        CHECK(vma_table_prot(&t, 0x1000) == RW, "inicio");
        CHECK(vma_table_prot(&t, 0x4FFF) == RW, "ultimo byte");
        CHECK(vma_table_prot(&t, 0x5000) == VMA_PROT_DESCONOCIDO, "justo despues");
        CHECK(vma_table_prot(&t, 0x0FFF) == VMA_PROT_DESCONOCIDO, "justo antes");
    }

    /* ---- 2 · LA PARTICION · mprotect de una pagina en el medio ------- *
     * Diez paginas RW, mprotect(RD) sobre la del medio · tienen que quedar
     * TRES rangos: RW | RD | RW.                                            */
    {
        vma_table_t t; memset(&t, 0, sizeof(t));
        vma_table_set(&t, 0x10000, 0x10000 + 10 * P, RW);
        vma_table_set(&t, 0x10000 + 5 * P, 0x10000 + 6 * P, RD);

        CHECK(vma_table_count(&t) == 3, "count=%d, esperaba 3", vma_table_count(&t));
        CHECK(vma_table_prot(&t, 0x10000 + 4 * P) == RW, "antes de la partida");
        CHECK(vma_table_prot(&t, 0x10000 + 5 * P) == RD, "LA pagina");
        CHECK(vma_table_prot(&t, 0x10000 + 6 * P) == RW, "despues de la partida");
    }

    /* ---- 3 · recorte por izquierda ----------------------------------- */
    {
        vma_table_t t; memset(&t, 0, sizeof(t));
        vma_table_set(&t, 0x2000, 0x6000, RW);
        vma_table_set(&t, 0x1000, 0x3000, RD);
        CHECK(vma_table_prot(&t, 0x2FFF) == RD, "la parte pisada");
        CHECK(vma_table_prot(&t, 0x3000) == RW, "la parte que sobrevive");
    }

    /* ---- 4 · recorte por derecha ------------------------------------- */
    {
        vma_table_t t; memset(&t, 0, sizeof(t));
        vma_table_set(&t, 0x2000, 0x6000, RW);
        vma_table_set(&t, 0x5000, 0x8000, RD);
        CHECK(vma_table_prot(&t, 0x4FFF) == RW, "la parte que sobrevive");
        CHECK(vma_table_prot(&t, 0x5000) == RD, "la parte pisada");
    }

    /* ---- 5 · cubrir entero · reemplaza, no duplica -------------------- */
    {
        vma_table_t t; memset(&t, 0, sizeof(t));
        vma_table_set(&t, 0x2000, 0x4000, RW);
        vma_table_set(&t, 0x1000, 0x8000, RD);
        CHECK(vma_table_count(&t) == 1, "count=%d, esperaba 1", vma_table_count(&t));
        CHECK(vma_table_prot(&t, 0x3000) == RD, "prot final");
    }

    /* ---- 6 · munmap del medio · deja dos rangos ---------------------- */
    {
        vma_table_t t; memset(&t, 0, sizeof(t));
        vma_table_set(&t, 0x10000, 0x10000 + 10 * P, RW);
        vma_table_clear(&t, 0x10000 + 5 * P, 0x10000 + 6 * P);
        CHECK(vma_table_count(&t) == 2, "count=%d, esperaba 2", vma_table_count(&t));
        CHECK(vma_table_prot(&t, 0x10000 + 5 * P) == VMA_PROT_DESCONOCIDO,
              "la pagina sacada sigue registrada");
        CHECK(vma_table_prot(&t, 0x10000 + 4 * P) == RW, "el rango de antes");
        CHECK(vma_table_prot(&t, 0x10000 + 6 * P) == RW, "el rango de despues");
    }

    /* ---- 7 · PROT_NONE es un prot, no una ausencia -------------------- *
     * Distinguirlo de DESCONOCIDO importa: fork tiene que mapear una pagina
     * PROT_NONE como inaccesible, no como "no se, mapeala RW".              */
    {
        vma_table_t t; memset(&t, 0, sizeof(t));
        vma_table_set(&t, 0x3000, 0x4000, NONE);
        CHECK(vma_table_prot(&t, 0x3000) == NONE, "PROT_NONE se perdio");
        CHECK(vma_table_prot(&t, 0x3000) != VMA_PROT_DESCONOCIDO,
              "PROT_NONE se confunde con DESCONOCIDO");
    }

    /* ---- 8 · tabla llena · devuelve -1 y no corrompe ------------------ */
    {
        vma_table_t t; memset(&t, 0, sizeof(t));
        int i = 0;
        for (; i < VMA_TABLE_MAX; ++i)
            if (vma_table_set(&t, 0x100000 + i * 2 * P, 0x100000 + i * 2 * P + P, RW) != 0)
                break;
        CHECK(i == VMA_TABLE_MAX, "solo entraron %d de %d", i, VMA_TABLE_MAX);
        CHECK(vma_table_set(&t, 0x900000, 0x901000, RW) == -1,
              "la tabla llena acepto una mas");
        CHECK(vma_table_prot(&t, 0x100000) == RW, "la tabla llena se corrompio");
    }

    /* ---- 9 · ¿esta ocupado? · lo que pregunta MAP_FIXED_NOREPLACE ---- */
    {
        vma_table_t t; memset(&t, 0, sizeof(t));
        CHECK(vma_table_set(&t, 0x30001000, 0x30002000, NONE) == 0, "set");
        CHECK(vma_table_any(&t, 0x30001000, 0x30002000) == 1, "exacto");
        CHECK(vma_table_any(&t, 0x30000000, 0x30002000) == 1, "solape parcial");
        CHECK(vma_table_any(&t, 0x30001FFF, 0x30003000) == 1, "un byte alcanza");
        CHECK(vma_table_any(&t, 0x30000000, 0x30001000) == 0, "justo antes");
        CHECK(vma_table_any(&t, 0x30002000, 0x30003000) == 0, "justo despues");
        CHECK(vma_table_any(&t, 0x40000000, 0x40001000) == 0, "lejos");
    }

    if (fallos == 0) printf("vma_unit · OK · 9 grupos\n");
    else             printf("vma_unit · %d FALLO(S)\n", fallos);
    return fallos != 0;
}

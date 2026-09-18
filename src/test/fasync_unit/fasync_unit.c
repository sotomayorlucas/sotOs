/*
 * sotOs · test de host de la tabla fasync.
 *
 * Corre con cc en el host, en un segundo, sin bootear nada.  Existe porque el
 * defecto que cubre — la clave de la tabla indexada por descriptor en vez de
 * por archivo — tardo DOS corridas de oraculo de ~50 minutos en aparecer, y se
 * detecta con las veinte lineas de main().
 *
 * Los casos replican las expectativas de los tests de gVisor que lo
 * encontraron, citadas al lado de cada uno.  No los aproximan: cada assert es
 * la linea EXPECT_EQ correspondiente traducida.
 */

#include <lucas/fasync_table.h>
#include <stdio.h>
#include <string.h>

static int fallos;

#define CHECK(cond, ...) do {                                                 \
    if (!(cond)) { printf("FALLO · " __VA_ARGS__); printf("\n"); ++fallos; }   \
} while (0)

/* Identidades de archivo · el valor no importa, solo que sean distintas. */
static char pipe_a, pipe_b;

#define SIGIO_   29
#define SIGUSR1_ 10
#define SIGUSR2_ 12
#define READ_END 1
#define PID      43465

int main(void)
{
    /* ---- 1 · un registro simple ------------------------------------- */
    {
        fasync_table_t t; memset(&t, 0, sizeof(t));
        int nueva = -1;
        int i = fasync_table_set(&t, &pipe_a, READ_END, 3, PID, SIGUSR1_, 0, &nueva);
        CHECK(i >= 0,            "el registro devolvio %d", i);
        CHECK(nueva == 1,        "la primera vez tiene que ser nueva");
        CHECK(t.e[i].fd == 3,    "fa_fd=%d, esperaba 3", t.e[i].fd);
        CHECK(t.e[i].signum == SIGUSR1_, "signum=%d", t.e[i].signum);
    }

    /* ---- 2 · SetSigDupBothRegistered -------------------------------- *
     * RegisterFD(fd=3, SIGUSR1); dup -> fd=30; RegisterFD(fd=30, SIGUSR2);
     *   ASSERT_EQ(num_signals_received_, 1);      UNA entrada, no dos
     *   EXPECT_EQ(sig.num,        SIGUSR2);       la señal NUEVA
     *   EXPECT_EQ(sig.info.si_fd, pipe_read_fd_); el fd VIEJO              */
    {
        fasync_table_t t; memset(&t, 0, sizeof(t));
        int nueva = -1;
        fasync_table_set(&t, &pipe_a, READ_END, 3,  PID, SIGUSR1_, 0, &nueva);
        int i = fasync_table_set(&t, &pipe_a, READ_END, 30, PID, SIGUSR2_, 0, &nueva);

        CHECK(nueva == 0, "el segundo fd del MISMO archivo no crea entrada nueva");
        int usadas = 0;
        for (int k = 0; k < FASYNC_TABLE_MAX; ++k) if (t.e[k].file) ++usadas;
        CHECK(usadas == 1, "hay %d entradas, tiene que haber 1", usadas);
        CHECK(t.e[i].signum == SIGUSR2_, "signum=%d, esperaba SIGUSR2", t.e[i].signum);
        CHECK(t.e[i].fd == 3, "fa_fd=%d, esperaba 3 (el fd VIEJO)", t.e[i].fd);
    }

    /* ---- 3 · SetSigDupThenCloseOld ---------------------------------- *
     * El fd original se cierra y la señal TODAVIA llega con su numero.  Acá
     * eso es: cerrar un descriptor no toca la entrada, y el fa_fd sigue
     * siendo el del registro.                                               */
    {
        fasync_table_t t; memset(&t, 0, sizeof(t));
        fasync_table_set(&t, &pipe_a, READ_END, 3, PID, SIGUSR1_, 0, NULL);
        /* cerrar fd=3 no es una operacion de esta tabla · el archivo sigue
         * abierto por el dup, asi que no hay unset. */
        int i = fasync_table_find(&t, &pipe_a, READ_END);
        CHECK(i >= 0, "la entrada no sobrevivio al cierre del fd original");
        CHECK(t.e[i].fd == 3, "fa_fd=%d, esperaba 3 (el fd ya cerrado)", t.e[i].fd);
    }

    /* ---- 4 · SetSigDupUnregisterNew -------------------------------- *
     * RegisterFD(dup, 0) vuelve a SIGIO · F_SETSIG 0 por CUALQUIER fd del
     * archivo baja la señal a la default.                                   */
    {
        fasync_table_t t; memset(&t, 0, sizeof(t));
        fasync_table_set(&t, &pipe_a, READ_END, 3,  PID, SIGUSR1_, 0, NULL);
        fasync_table_set(&t, &pipe_a, READ_END, 30, PID, SIGUSR2_, 0, NULL);
        int hubo = fasync_table_refresh(&t, &pipe_a, READ_END, PID, 0);
        CHECK(hubo == 1, "refresh no encontro la entrada");
        int i = fasync_table_find(&t, &pipe_a, READ_END);
        CHECK(t.e[i].signum == 0, "signum=%d, esperaba 0 (= SIGIO)", t.e[i].signum);
        CHECK(t.e[i].fd == 3, "el refresh movio el fa_fd a %d", t.e[i].fd);
    }

    /* ---- 5 · los dos extremos del mismo pipe son entradas distintas -- */
    {
        fasync_table_t t; memset(&t, 0, sizeof(t));
        fasync_table_set(&t, &pipe_a, READ_END, 3, PID, SIGUSR1_, 0, NULL);
        int nueva = -1;
        fasync_table_set(&t, &pipe_a, 0 /*write*/, 4, PID, SIGUSR2_, 0, &nueva);
        CHECK(nueva == 1, "el extremo de escritura tiene que ser entrada propia");
        CHECK(fasync_table_find(&t, &pipe_a, READ_END) !=
              fasync_table_find(&t, &pipe_a, 0), "los dos extremos colisionaron");
    }

    /* ---- 6 · archivos distintos no se pisan ------------------------- */
    {
        fasync_table_t t; memset(&t, 0, sizeof(t));
        fasync_table_set(&t, &pipe_a, READ_END, 3, PID, SIGUSR1_, 0, NULL);
        int nueva = -1;
        fasync_table_set(&t, &pipe_b, READ_END, 3, PID, SIGUSR2_, 0, &nueva);
        CHECK(nueva == 1, "otro archivo con el MISMO fd tiene que ser entrada propia");
    }

    /* ---- 7 · el pool recicla · forget borra los dos extremos -------- *
     * Sin esto un pipe nuevo hereda los registros del anterior y le manda
     * señales a un pid que ya no existe.                                    */
    {
        fasync_table_t t; memset(&t, 0, sizeof(t));
        fasync_table_set(&t, &pipe_a, READ_END, 3, PID, SIGUSR1_, 0, NULL);
        fasync_table_set(&t, &pipe_a, 0,        4, PID, SIGUSR2_, 0, NULL);
        fasync_table_set(&t, &pipe_b, READ_END, 5, PID, SIGUSR1_, 0, NULL);
        fasync_table_forget_file(&t, &pipe_a);
        CHECK(fasync_table_find(&t, &pipe_a, READ_END) < 0, "quedo el extremo de lectura");
        CHECK(fasync_table_find(&t, &pipe_a, 0)        < 0, "quedo el extremo de escritura");
        CHECK(fasync_table_find(&t, &pipe_b, READ_END) >= 0, "forget se llevo otro archivo");
    }

    /* ---- 8 · unset borra la entrada entera, no solo la clave -------- */
    {
        fasync_table_t t; memset(&t, 0, sizeof(t));
        int i = fasync_table_set(&t, &pipe_a, READ_END, 3, PID, SIGUSR1_, 7, NULL);
        CHECK(fasync_table_unset(&t, &pipe_a, READ_END) == 1, "unset no borro nada");
        CHECK(t.e[i].fd == 0 && t.e[i].signum == 0 && t.e[i].slot == 0,
              "unset dejo residuo: fd=%d sig=%d slot=%d",
              t.e[i].fd, t.e[i].signum, t.e[i].slot);
    }

    /* ---- 9 · tabla llena · devuelve -1, no pisa nada ---------------- */
    {
        static char archivos[FASYNC_TABLE_MAX + 1];
        fasync_table_t t; memset(&t, 0, sizeof(t));
        for (int k = 0; k < FASYNC_TABLE_MAX; ++k)
            CHECK(fasync_table_set(&t, &archivos[k], READ_END, k, PID, SIGIO_, 0, NULL) >= 0,
                  "la entrada %d no entro", k);
        CHECK(fasync_table_set(&t, &archivos[FASYNC_TABLE_MAX], READ_END,
                               99, PID, SIGIO_, 0, NULL) == -1,
              "la tabla llena acepto una entrada mas");
    }

    if (fallos == 0) printf("fasync_unit · OK · 9 grupos\n");
    else             printf("fasync_unit · %d FALLO(S)\n", fallos);
    return fallos != 0;
}

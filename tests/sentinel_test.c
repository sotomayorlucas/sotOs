/*
 * sotOs · prueba del centinela.
 *
 * Lo que se verifica no es que guarde renglones —eso es trivial— sino que los
 * TRES campos sirvan para contestar la pregunta que importa: en que se esta
 * mintiendo.  Por eso se prueba que las divergencias se cuenten bien, que el
 * anillo pierda lo VIEJO y no lo nuevo, y que el orden de lectura sea el de
 * llegada aunque haya dado la vuelta.
 */
#include "../persona/sentinel.h"
#include <stdio.h>
#include <string.h>

static int total, passed;
static void ck(const char *q, int ok)
{
    ++total; if (ok) ++passed;
    printf("  %-52s %s\n", q, ok ? "ok" : "FALLA");
}

int main(void)
{
    sentinel_reset();

    /* Un hecho que se pasa tal cual. */
    sentinel_note(SENTINEL_QUERY, 42, "identidad",
                  "prod-db-01", "prod-db-01", "consulta del sistema");
    /* Un hecho donde lo mostrado NO es lo que hay debajo. */
    sentinel_note(SENTINEL_QUERY, 42, "tiempo",
                  "encendida hace 3 minutos", "encendida hace 2 dias",
                  "contador de encendido");
    /* Un señuelo tocado. */
    sentinel_note(SENTINEL_DECOY_TOUCHED, 42,
                  "/home/deploy/Documents/credentials.txt",
                  "señuelo", "archivo comun", "lectura");

    ck("guarda los tres renglones", sentinel_count() == 3);
    /* DOS, no una.  El señuelo tambien diverge —la verdad es «señuelo» y lo
     * mostrado es «archivo comun»— y eso es justo lo que lo hace un señuelo.
     * Mi primera expectativa fue 1 y la prueba me corrigio a mi. */
    ck("cuenta DOS divergencias (la del tiempo y la del señuelo)",
       sentinel_divergences() == 2);
    ck("el primero es el mas viejo",
       strcmp(sentinel_at(0)->domain, "identidad") == 0);
    ck("el señuelo queda marcado como tal",
       sentinel_at(2)->kind == SENTINEL_DECOY_TOUCHED);
    ck("la verdad y lo mostrado se guardan por separado",
       strcmp(sentinel_at(1)->ground_truth, "encendida hace 3 minutos") == 0 &&
       strcmp(sentinel_at(1)->presented,    "encendida hace 2 dias") == 0);

    /* El anillo pierde lo VIEJO · perder el principio de una sesion larga es
     * preferible a dejar de anotar lo que esta pasando ahora. */
    sentinel_reset();
    for (int i = 0; i < SENTINEL_MAX_EV + 10; ++i) {
        char d[32]; snprintf(d, sizeof d, "q%d", i);
        sentinel_note(SENTINEL_QUERY, i, d, "x", "x", "y");
    }
    ck("el anillo no crece mas alla de su tope",
       sentinel_count() == SENTINEL_MAX_EV);
    /* Los indices se DERIVAN del tope · escritos a mano se rompen el dia que
     * el tope cambia, y a mi me paso: la prueba fallo por su propia constante
     * vieja, no por el codigo. */
    {
        char primero[32], ultimo[32];
        snprintf(primero, sizeof primero, "q%d", 10);
        snprintf(ultimo,  sizeof ultimo,  "q%d", SENTINEL_MAX_EV + 10 - 1);
        ck("lo que sobrevive es lo NUEVO, no lo viejo",
           strcmp(sentinel_at(0)->domain, primero) == 0 &&
           strcmp(sentinel_at(SENTINEL_MAX_EV - 1)->domain, ultimo) == 0);
    }

    printf("\n%d checks, %d passed, %d failed\n", total, passed, total - passed);
    return passed == total ? 0 : 1;
}

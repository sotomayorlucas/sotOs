/*
 * sotOs · Persona · EL CATALOGO Y CUAL ESTA PUESTA AHORA.
 *
 * Un catalogo chico: se cargan las personas conocidas, se elige una por su
 * nombre, y quien necesite un hecho pregunta por la que esta puesta.
 *
 * Que la eleccion viva aqui y no en cada consumidor es el punto: si cada capa
 * eligiera por su cuenta, dos capas podrian estar proyectando personas
 * distintas al mismo tiempo — y esa contradiccion es justo lo que un
 * reconocimiento cruzado encuentra primero.
 *
 * Una persona que no valida NO se carga.  Aceptar hechos incoherentes y
 * proyectarlos igual seria construir el defecto en vez de impedirlo.
 */
#include "persona.h"

#define PERSONA_REG_MAX 6   /* CUATRO Linux (alpine+debian+fedora+suse), UNA Windows y UNA diseñada fuera del arbol · una septima se rechaza en voz alta */

static Persona  g_reg[PERSONA_REG_MAX];
static int      s_eq(const char *a, const char *b);
static int      g_n;
static int      g_active = -1;
static int      g_pref = -1;     /* la diseñada por quien despliega · gana en select y en windows */

/* Carga una persona desde su texto.  Devuelve 0 si entro, negativo si no.
 * -1 sin lugar · -2 no se pudo leer · -3 los hechos no cierran. */
int persona_load(const char *text, uint32_t len)
{
    if (g_n >= PERSONA_REG_MAX) return -1;
    Persona *p = &g_reg[g_n];
    if (persona_parse(text, len, p) != 0) return -2;
    if (persona_validate(p) != PERSONA_OK) return -3;
    ++g_n;
    /* la primera LINUX que entra queda puesta · la Windows no se proyecta en una sesion de shell */
    if (g_active < 0 && !s_eq(p->os, "windows")) g_active = g_n - 1;
    return 0;
}

static int s_eq(const char *a, const char *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return *a == 0 && *b == 0;
}

/* LA QUE ELIGIO QUIEN DESPLIEGA · se carga como cualquier otra (mismas reglas: una que no cierra no entra) y queda puesta.  Si es
 * Windows, es la Windows; si comparte nombre o maquina con una del arbol, gana ella al elegir. */
int persona_load_preferred(const char *text, uint32_t len)
{
    int rc = persona_load(text, len);
    if (rc != 0) return rc;
    g_pref = g_n - 1;
    if (!s_eq(g_reg[g_pref].os, "windows")) g_active = g_pref;
    return 0;
}

const Persona *persona_preferred(void) { return (g_pref >= 0) ? &g_reg[g_pref] : 0; }

/* Elige por nombre de persona o por nombre de maquina · 0 si la encontro. */
int persona_select(const char *name)
{
    if (!name || !name[0]) return -1;
    if (g_pref >= 0 && (s_eq(g_reg[g_pref].name, name) || s_eq(g_reg[g_pref].hostname, name))) { g_active = g_pref; return 0; }
    for (int i = 0; i < g_n; ++i)
        if (s_eq(g_reg[i].name, name) || s_eq(g_reg[i].hostname, name)) {
            g_active = i;
            return 0;
        }
    return -1;
}

const Persona *persona_active(void)
{
    return (g_active >= 0) ? &g_reg[g_active] : 0;
}

const Persona *persona_windows(void)
{
    if (g_pref >= 0 && s_eq(g_reg[g_pref].os, "windows")) return &g_reg[g_pref];
    for (int i = 0; i < g_n; ++i) if (s_eq(g_reg[i].os, "windows")) return &g_reg[i];
    return 0;
}

int persona_count(void) { return g_n; }

const Persona *persona_at(int i)
{
    return (i >= 0 && i < g_n) ? &g_reg[i] : 0;
}

/* El motivo por el que una persona no puede proyectarse · para que quien la
 * rechace pueda DECIRLO en vez de seguir con una por defecto en silencio. */
const char *persona_load_err(int rc)
{
    switch (rc) {
    case  0: return "cargada";
    case -1: return "no hay lugar en el catalogo";
    case -2: return "el texto no se pudo leer";
    case -3: return "los hechos no cierran entre si";
    default: return "motivo desconocido";
    }
}

/*
 * sotOs · Persona · LO QUE NO PUEDE SER CIERTO A LA VEZ.
 *
 * Una persona no se valida contra un esquema —«tiene todos los campos»— sino
 * contra la COHERENCIA de lo que afirma.  Un archivo con todos los campos
 * llenos puede describir una maquina imposible, y una maquina imposible es
 * exactamente lo que un adversario busca: no necesita que le mientan mal,
 * necesita que dos respuestas no cierren entre si.
 *
 * Cada regla de aqui corresponde a una pregunta que alguien puede hacer por
 * dos caminos distintos.  Si los hechos no cierran, las dos respuestas no van
 * a cerrar tampoco, y no hay proyeccion que lo arregle despues.
 */
#include "persona.h"

/* ── una direccion v4 en texto → entero, 0 si no se pudo ────────────────── */
static int parse_v4(const char *s, uint32_t *out)
{
    uint32_t v = 0; int part = 0, digits = 0, val = 0;
    for (;; ++s) {
        if (*s >= '0' && *s <= '9') {
            val = val * 10 + (*s - '0'); ++digits;
            if (val > 255 || digits > 3) return 0;
        } else if (*s == '.' || *s == 0) {
            if (!digits) return 0;
            v = (v << 8) | (uint32_t)val;
            ++part; val = 0; digits = 0;
            if (*s == 0) break;
            if (part > 3) return 0;
        } else return 0;
    }
    if (part != 4) return 0;
    *out = v;
    return 1;
}

static int s_eq(const char *a, const char *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return *a == 0 && *b == 0;
}

/* ¿`path` es el hogar, o cuelga de el? */
static int under(const char *path, const char *home)
{
    int i = 0;
    if (!home[0]) return 0;
    while (home[i] && path[i] == home[i]) ++i;
    if (home[i]) return 0;
    return path[i] == 0 || path[i] == '/';
}

static int popcount64(uint64_t x)
{
    int n = 0;
    while (x) { n += (int)(x & 1u); x >>= 1; }
    return n;
}

PersonaVerdict persona_validate(const Persona *p)
{
    if (!p) return PERSONA_ERR_EMPTY;

    /* 0 · sin nombre de maquina o sin usuario no hay persona que proyectar. */
    if (!p->hostname[0] || !p->user[0]) return PERSONA_ERR_EMPTY;

    /* 0b · el nombre de maquina cabe en lo que una maquina Linux puede llamarse.
     *     `uname -n` contesta desde un campo de 65 bytes; el lector de personas
     *     admite hasta 95.  Un nombre de 65 o mas no lo tiene ninguna maquina
     *     real, y copiado a ese campo escribia fuera de el. */
#ifndef MUT_PERSONA_HOSTNAME_UNBOUNDED
    {
        int n = 0;
        while (n < PERSONA_STR_MAX && p->hostname[n]) ++n;
        if (n > PERSONA_HOSTNAME_MAX) return PERSONA_ERR_HOSTNAME_LONG;
    }
#endif

    /* 1 · el reloj.  Una maquina no puede haber arrancado en el futuro.
     *     Se pregunta por dos caminos —«que hora es» y «hace cuanto que
     *     arranco»— y la resta tiene que dar positiva. */
    if (p->boot_time > p->wall_clock) return PERSONA_ERR_CLOCK_ORDER;

    /* 2 · ningun programa arranco antes que la maquina.
     *     Se ve restando el arranque del programa contra el de la maquina, y
     *     cualquiera puede hacer esa resta. */
    for (int i = 0; i < p->n_proc; ++i)
        if (p->proc[i].start_time < p->boot_time) return PERSONA_ERR_PROC_BEFORE_BOOT;

    /* 3 · ningun archivo fue modificado despues de ahora.
     *     Un mtime en el futuro es de las incoherencias mas baratas de ver:
     *     basta listar un directorio y mirar la fecha. */
    for (int i = 0; i < p->n_file; ++i)
        if (p->file[i].mtime > p->wall_clock) return PERSONA_ERR_FILE_IN_FUTURE;
    for (int i = 0; i < p->n_decoy; ++i)
        if (p->decoy[i].mtime > p->wall_clock) return PERSONA_ERR_FILE_IN_FUTURE;

    /* 4 · el hogar del usuario, y lo que cuelga de el, es DEL usuario.
     *     Un hogar ajeno lo delata un listado largo sin buscarlo. */
    for (int i = 0; i < p->n_file; ++i)
        if (under(p->file[i].path, p->home) && !s_eq(p->file[i].owner, p->user))
            return PERSONA_ERR_OWNER_MISMATCH;
    for (int i = 0; i < p->n_decoy; ++i)
        if (under(p->decoy[i].path, p->home) && !s_eq(p->decoy[i].owner, p->user))
            return PERSONA_ERR_OWNER_MISMATCH;

    /* 5 · la salida y el resolutor estan EN la red de la interfaz.
     *     Quien mira la tabla de rutas y la configuracion del resolutor ve dos
     *     numeros que tienen que caer en la misma red que su propia direccion. */
    for (int i = 0; i < p->n_iface; ++i) {
        uint32_t ip, gw, mask, dns;
        if (!parse_v4(p->iface[i].ip, &ip))        return PERSONA_ERR_NET_SPLIT;
        if (!parse_v4(p->iface[i].netmask, &mask)) return PERSONA_ERR_NET_SPLIT;
        if (p->iface[i].gw[0]) {
            if (!parse_v4(p->iface[i].gw, &gw))    return PERSONA_ERR_NET_SPLIT;
            if ((ip & mask) != (gw & mask))        return PERSONA_ERR_NET_SPLIT;
        }
        /* El resolutor PUEDE estar afuera en la vida real, pero entonces tiene
         * que alcanzarse por la salida.  Aca se exige que este en la red: es
         * mas estricto y no genera una incoherencia observable. */
        if (p->iface[i].dns[0]) {
            if (!parse_v4(p->iface[i].dns, &dns))  return PERSONA_ERR_NET_SPLIT;
            if ((ip & mask) != (dns & mask))       return PERSONA_ERR_NET_SPLIT;
        }
    }

    /* 6 · la cuenta de procesadores y la mascara dicen lo mismo.
     *     Se pregunta por dos caminos —cuantos hay, y cuales estan permitidos—
     *     y la cantidad de bits encendidos tiene que ser esa cuenta. */
    if (p->ncpu <= 0) return PERSONA_ERR_CPU_MASK;
    if (popcount64(p->affinity_mask) != p->ncpu) return PERSONA_ERR_CPU_MASK;

    return PERSONA_OK;
}

const char *persona_verdict_str(PersonaVerdict v)
{
    switch (v) {
    case PERSONA_OK:                    return "coherente";
    case PERSONA_ERR_PROC_BEFORE_BOOT:  return "un programa arranco antes que la maquina";
    case PERSONA_ERR_FILE_IN_FUTURE:    return "un archivo fue modificado en el futuro";
    case PERSONA_ERR_OWNER_MISMATCH:    return "el hogar del usuario es de otro";
    case PERSONA_ERR_NET_SPLIT:         return "salida o resolutor fuera de la propia red";
    case PERSONA_ERR_CPU_MASK:          return "la cuenta de procesadores no coincide con la mascara";
    case PERSONA_ERR_CLOCK_ORDER:       return "la maquina arranco despues de ahora";
    case PERSONA_ERR_EMPTY:             return "sin nombre de maquina o sin usuario";
    case PERSONA_ERR_HOSTNAME_LONG:     return "nombre de maquina de mas de 64 bytes";
    default:                            return "motivo desconocido";
    }
}

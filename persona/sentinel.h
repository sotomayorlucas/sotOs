/*
 * sotOs · Sentinel · LO QUE ES, LO QUE SE MOSTRO, Y LO QUE SE PREGUNTO.
 *
 * Cada vez que alguien consulta un hecho, aqui queda un renglon con TRES
 * campos, y los tres importan por separado:
 *
 *   ground_truth   lo que la maquina de abajo sabe · el dato real
 *   presented      lo que se le mostro a quien pregunto
 *   observation    por donde pregunto y que recibio
 *
 * Guardar solo el ultimo seria un registro de actividad.  Guardar los tres es
 * lo que permite contestar la pregunta que importa: EN QUE SE ESTA MINTIENDO,
 * y por lo tanto que tendria que ser coherente con que otra cosa.
 *
 * Un renglon donde los dos primeros campos coinciden no es ruido: dice que ese
 * hecho se paso tal cual, y eso tambien es informacion — la mayoria de los
 * hechos de una caja creible son ciertos.
 */
#ifndef SOTOS_SENTINEL_H
#define SOTOS_SENTINEL_H

#include <stdint.h>

#define SENTINEL_STR_MAX  64
#define SENTINEL_MAX_EV   64   /* el anillo pierde lo viejo · ver sentinel.c */

typedef enum {
    SENTINEL_QUERY = 0,      /* alguien consulto un hecho          */
    SENTINEL_DECOY_TOUCHED,  /* alguien toco un archivo señuelo    */
    SENTINEL_MISMATCH        /* dos vias al mismo hecho no cerraron */
} SentinelKind;

typedef struct {
    uint8_t  kind;
    int32_t  pid;                              /* quien pregunto */
    char     domain[SENTINEL_STR_MAX];         /* de que se trata */
    char     ground_truth[SENTINEL_STR_MAX];
    char     presented[SENTINEL_STR_MAX];
    char     observation[SENTINEL_STR_MAX];
} SentinelEvent;

/* Anota un renglon.  Nunca falla: si el anillo esta lleno, el mas viejo cae —
 * perder el principio de una sesion larga es preferible a dejar de anotar lo
 * que esta pasando ahora. */
void sentinel_note(SentinelKind kind, int32_t pid, const char *domain,
                   const char *ground_truth, const char *presented,
                   const char *observation);

int                  sentinel_count(void);        /* los que SOBREVIVEN en el anillo */
const SentinelEvent *sentinel_at(int i);
void                 sentinel_reset(void);

/* Cuantos renglones del ANILLO tienen la verdad y lo mostrado DISTINTOS. */
int sentinel_divergences(void);

/* ── Y CUANTOS HUBO EN TOTAL ──────────────────────────────────────────────
 *
 * El anillo pierde lo viejo, asi que `sentinel_count` contesta «cuantos me
 * quedan», no «cuantos hubo».  Mientras solo se anotaban dos cosas eso daba
 * igual; desde que queda anotada cada consulta del sistema, una sesion activa
 * desborda las 64 entradas y el mismo numero pasa a significar otra cosa sin
 * avisar — un instrumento que informa de menos y no lo dice.
 *
 * Estos dos contadores NO se pierden.  La diferencia contra los de arriba es
 * exactamente lo que el anillo se comio, y por eso el volcado la imprime. */
uint32_t sentinel_total(void);
uint32_t sentinel_total_divergences(void);

/* ── Y CUANTOS POR DOMINIO ────────────────────────────────────────────────
 *
 * Contar renglones del volcado para saber que se cubrio mide la CAPACIDAD DEL
 * ANILLO, no lo que paso: con el anillo lleno, las cuentas por dominio suman
 * siempre 64 y se reparten segun que llego ultimo.  Paso tal cual —una
 * medicion daba `archivos 47` y `tiempo 1` sobre una sesion donde el tiempo
 * se consulto tres veces.
 *
 * Estos contadores no viven en el anillo.  Los dominios se descubren solos:
 * no hay una lista escrita a mano que haya que acordarse de ampliar. */
#define SENTINEL_MAX_DOM 12
int         sentinel_domain_count(void);
const char *sentinel_domain_name(int i);
uint32_t    sentinel_domain_events(int i);

#endif /* SOTOS_SENTINEL_H */

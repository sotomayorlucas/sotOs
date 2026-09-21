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

int                  sentinel_count(void);
const SentinelEvent *sentinel_at(int i);
void                 sentinel_reset(void);

/* Cuantos renglones tienen la verdad y lo mostrado DISTINTOS. */
int sentinel_divergences(void);

#endif /* SOTOS_SENTINEL_H */

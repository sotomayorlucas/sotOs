/*
 * sotOs · TESTIMONIO · que se le contesto ya a quien, y que mentira cabe todavia.
 *
 * Ley 1 del ADR 0013: todo lo que se le respondio a un proceso, junto, lo tiene que
 * poder explicar una sola maquina honesta.  Este indice guarda, por (quien, objeto),
 * lo que esas respuestas dejaron fijo del archivo:
 *
 *   el tamaño       un intervalo [min, max].  Un stat lo cierra; leer n bytes en off
 *                   sube el minimo; un read que da 0 en off baja el maximo.
 *   el contenido    tramos (off, largo, resumen).  Lo que leyo y lo que escribio.
 *   opaco           lo vio por una via que no se puede volver a comprobar (un mapeo,
 *                   mas tramos de los que entran).  Cuenta como que lo sabe TODO.
 *
 * NO BUSCA UN MUNDO FALSO.  Contesta si un señuelo CONCRETO respeta esas
 * proyecciones.  Si las respeta, el pasado del proceso es tambien el pasado de una
 * maquina que siempre tuvo el señuelo.  Si no, el objeto esta congelado: se sirve lo
 * de siempre o se deniega.
 *
 * LA REGLA QUE LO HACE SEGURO: lo que no se puede comprobar cuenta como sabido.  El
 * anillo del centinela pierde lo viejo y no pasa nada, porque solo se mira despues.
 * Aca un olvido seria permiso para contradecirse, asi que un indice lleno marca a ese
 * `quien` como perdido y desde ahi todo le queda congelado.
 *
 * `quien` es un grupo de cierre (ley 3): todos los que pueden comparar notas llevan el
 * mismo numero.  El modulo no sabe armar ese grupo; se lo dicen.
 *
 * Puro · sin malloc, sin llamadas al sistema, sin reloj.
 */
#ifndef LUCAS_TESTIMONY_H
#define LUCAS_TESTIMONY_H

#include <stddef.h>
#include <stdint.h>

/* 152 bytes por objeto.  Cada byte estatico de orch es un marco al arrancar (ver
 * SOTFS_HANDLE_POOL), asi que el numero es chico y quedarse corto es seguro. */
#define TESTIMONY_OBJECTS 256
#define TESTIMONY_SPANS   6

typedef enum {
    TESTIMONY_NEW = 0,      /* nada de lo dicho antes toca esto                      */
    TESTIMONY_AGREES,       /* repite lo ya dicho                                    */
    TESTIMONY_UNDECIDED,    /* toca lo ya dicho y no hay con que compararlo          */
    TESTIMONY_CONTRADICTS   /* ninguna maquina honesta contesta las dos cosas        */
} testimony_answer_t;

typedef enum {
    TESTIMONY_FREE = 0,     /* no sabe nada del objeto: cualquier señuelo sirve      */
    TESTIMONY_FITS,         /* sabe algo, y este señuelo lo respeta                  */
    TESTIMONY_FROZEN        /* no se puede sustituir                                 */
} testimony_room_t;

/* ── Lo que se le contesto ────────────────────────────────────────────────
 * Cada una compara con lo anterior, devuelve el veredicto y deja anotado lo nuevo.
 * Despues de una contradiccion vale lo ultimo que se dijo: cada una se cuenta una
 * vez. */
testimony_answer_t testimony_saw_size (uint32_t who, const char *obj, uint64_t size);
testimony_answer_t testimony_saw_bytes(uint32_t who, const char *obj, uint64_t off,
                                       const void *bytes, uint32_t n);
testimony_answer_t testimony_saw_end  (uint32_t who, const char *obj, uint64_t off);
void               testimony_saw_all  (uint32_t who, const char *obj);
/* Lo puede cambiar sin avisar (un mapeo compartido con escritura): queda congelado y
 * no se vuelve a comparar, porque una relectura distinta ya no contradice nada. */
void               testimony_untrack  (uint32_t who, const char *obj);

/* ── Lo que el hizo y se le acepto · aceptar un write es prometer su relectura ── */
void testimony_did_write   (uint32_t who, const char *obj, uint64_t off,
                            const void *bytes, uint32_t n);
void testimony_did_truncate(uint32_t who, const char *obj, uint64_t len);

/* El objeto cambio DE VERDAD, o dejo de existir con ese nombre: lo dicho a los demas
 * ya no obliga.  `except` conserva lo suyo; 0 = nadie. */
void testimony_truth_moved(const char *obj, uint32_t except);

/* ¿Se le puede servir `bytes`/`len` como contenido entero de `obj` desde ahora? */
testimony_room_t testimony_room(uint32_t who, const char *obj,
                                const void *bytes, uint64_t len);

/* Olvidar es permiso para mentir.  `forget`: el grupo dejo de existir.  `reset`: el
 * arranque y las pruebas.  Poner en cero las cuentas del operador no olvida nada. */
void testimony_forget(uint32_t who);
void testimony_reset(void);
void testimony_zero_counters(void);

/* Con la tabla llena se sueltan los grupos sin nadie vivo antes de perder a uno.
 * NULL = todos vivos. */
void testimony_set_alive(int (*alive)(uint32_t who));

typedef struct {
    uint32_t objects;       /* entradas en uso                       */
    uint32_t opaque;        /* de ellas, las que no se pueden rehacer */
    uint32_t lost;          /* grupos perdidos por falta de lugar    */
    uint32_t answers;       /* respuestas comparadas                 */
    uint32_t agreed, undecided, contradicted;
} testimony_stats_t;
void testimony_stats(testimony_stats_t *out);

#endif /* LUCAS_TESTIMONY_H */
